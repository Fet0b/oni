package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Fet0b/oni/internal/domain"
)

// AlertStore implementa domain.AlertStore sobre PostgreSQL com ingestão idempotente.
type AlertStore struct {
	pool *pgxpool.Pool
}

// NewAlertStore cria o repositório PostgreSQL de alertas.
func NewAlertStore(pool *pgxpool.Pool) *AlertStore {
	return &AlertStore{pool: pool}
}

// SaveIdempotent grava o alerta usando ON CONFLICT (id) DO NOTHING.
// Retorna inserted=true apenas se o alerta era inédito, permitindo que o caso
// de uso evite enviar notificações repetidas ao Telegram em retries da fila offline.
func (s *AlertStore) SaveIdempotent(ctx context.Context, alert domain.SecurityAlert) (bool, error) {
	ruleIDsJSON, err := json.Marshal(alert.RuleIDs)
	if err != nil {
		return false, fmt.Errorf("marshal rule_ids: %w", err)
	}

	tag, err := s.pool.Exec(ctx, `
		INSERT INTO alerts (
			id, occurred_at, username, hostname, url, policy_version, rule_ids, action, masked_snippet, raw_secret
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10)
		ON CONFLICT (id) DO NOTHING
	`,
		alert.ID,
		alert.Timestamp.UTC(),
		alert.Username,
		alert.Hostname,
		alert.URL,
		alert.PolicyVersion,
		string(ruleIDsJSON),
		string(alert.Action),
		alert.MaskedSnippet,
		alert.RawSecret,
	)
	if err != nil {
		return false, fmt.Errorf("insert alert %q: %w", alert.ID, err)
	}

	return tag.RowsAffected() == 1, nil
}

// Query consulta alertas centralizados com filtros parametrizados (protegidos contra SQLi).
func (s *AlertStore) Query(ctx context.Context, filter domain.AlertFilter) ([]domain.SecurityAlert, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	var conditions []string
	var args []any

	if filter.Hostname != "" {
		args = append(args, filter.Hostname)
		conditions = append(conditions, fmt.Sprintf("hostname = $%d", len(args)))
	}
	if filter.Username != "" {
		args = append(args, filter.Username)
		conditions = append(conditions, fmt.Sprintf("username = $%d", len(args)))
	}
	if filter.Action != "" {
		args = append(args, string(filter.Action))
		conditions = append(conditions, fmt.Sprintf("action = $%d", len(args)))
	}
	if filter.Since != nil {
		args = append(args, filter.Since.UTC())
		conditions = append(conditions, fmt.Sprintf("occurred_at >= $%d", len(args)))
	}

	var qb strings.Builder
	qb.WriteString(`SELECT ` + alertColumns + ` FROM alerts`)
	if len(conditions) > 0 {
		qb.WriteString(" WHERE ")
		qb.WriteString(strings.Join(conditions, " AND "))
	}
	args = append(args, limit)
	qb.WriteString(fmt.Sprintf(" ORDER BY occurred_at DESC LIMIT $%d", len(args)))

	rows, err := s.pool.Query(ctx, qb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("query alerts: %w", err)
	}
	defer rows.Close()

	results := make([]domain.SecurityAlert, 0)
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate alert rows: %w", err)
	}
	return results, nil
}

// alertColumns lista as colunas lidas (inclui raw_secret; a API de listagem o projeta como has_raw_secret).
const alertColumns = `id, occurred_at, username, hostname, url, policy_version, rule_ids, action, masked_snippet, raw_secret`

// GetByID busca um alerta pelo ID (consulta parametrizada) para revelação sob demanda.
func (s *AlertStore) GetByID(ctx context.Context, id string) (*domain.SecurityAlert, error) {
	a, err := scanAlert(s.pool.QueryRow(ctx, `SELECT `+alertColumns+` FROM alerts WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrAlertNotFound
		}
		return nil, err
	}
	return &a, nil
}

// rowScanner é satisfeita implicitamente por pgx.Row e pgx.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanAlert(row rowScanner) (domain.SecurityAlert, error) {
	var (
		a           domain.SecurityAlert
		ruleIDsRaw  []byte
		actionValue string
	)
	if err := row.Scan(
		&a.ID,
		&a.Timestamp,
		&a.Username,
		&a.Hostname,
		&a.URL,
		&a.PolicyVersion,
		&ruleIDsRaw,
		&actionValue,
		&a.MaskedSnippet,
		&a.RawSecret,
	); err != nil {
		return domain.SecurityAlert{}, fmt.Errorf("scan alert row: %w", err)
	}
	if err := json.Unmarshal(ruleIDsRaw, &a.RuleIDs); err != nil {
		return domain.SecurityAlert{}, fmt.Errorf("unmarshal alert rule_ids: %w", err)
	}
	a.Action = domain.DecisionAction(actionValue)
	a.Timestamp = a.Timestamp.UTC()
	return a, nil
}
