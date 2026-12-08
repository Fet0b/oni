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
			id, occurred_at, username, hostname, url, policy_version, rule_ids, action, masked_snippet, raw_secret, sanitized_context, context_truncated
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12)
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
		alert.SanitizedContext,
		alert.ContextTruncated,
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

	columns := alertListColumns
	if filter.IncludeContext {
		columns = alertFullColumns
	}

	var qb strings.Builder
	qb.WriteString(`SELECT ` + columns + ` FROM alerts`)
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
		var (
			a   domain.SecurityAlert
			err error
		)
		if filter.IncludeContext {
			a, err = scanAlertFull(rows)
		} else {
			a, err = scanAlertListItem(rows)
		}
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

// Projeção completa usada sob demanda em GetByID e na exportação auditada (IncludeContext == true).
const alertFullColumns = `id, occurred_at, username, hostname, url, policy_version, rule_ids, action, masked_snippet, raw_secret, sanitized_context, context_truncated`

// Projeção leve usada na listagem GET /api/v1/alerts (IncludeContext == false):
// evita trafegar colunas TEXT (raw_secret e sanitized_context) até 500x pela rede.
const alertListColumns = `id, occurred_at, username, hostname, url, policy_version, rule_ids, action, masked_snippet, (raw_secret <> '') AS has_raw_secret, (sanitized_context <> '') AS has_context, context_truncated`

// GetByID busca um alerta completo pelo ID (consulta parametrizada) para detalhe sob demanda e revelação.
func (s *AlertStore) GetByID(ctx context.Context, id string) (*domain.SecurityAlert, error) {
	a, err := scanAlertFull(s.pool.QueryRow(ctx, `SELECT `+alertFullColumns+` FROM alerts WHERE id = $1`, id))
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

func scanAlertFull(row rowScanner) (domain.SecurityAlert, error) {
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
		&a.SanitizedContext,
		&a.ContextTruncated,
	); err != nil {
		return domain.SecurityAlert{}, fmt.Errorf("scan alert row: %w", err)
	}
	if err := json.Unmarshal(ruleIDsRaw, &a.RuleIDs); err != nil {
		return domain.SecurityAlert{}, fmt.Errorf("unmarshal alert rule_ids: %w", err)
	}
	a.Action = domain.DecisionAction(actionValue)
	a.Timestamp = a.Timestamp.UTC()
	a.HasRawSecret = a.RawSecret != ""
	a.HasContext = a.SanitizedContext != ""
	return a, nil
}

func scanAlertListItem(row rowScanner) (domain.SecurityAlert, error) {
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
		&a.HasRawSecret,
		&a.HasContext,
		&a.ContextTruncated,
	); err != nil {
		return domain.SecurityAlert{}, fmt.Errorf("scan lightweight alert row: %w", err)
	}
	if err := json.Unmarshal(ruleIDsRaw, &a.RuleIDs); err != nil {
		return domain.SecurityAlert{}, fmt.Errorf("unmarshal alert rule_ids: %w", err)
	}
	a.Action = domain.DecisionAction(actionValue)
	a.Timestamp = a.Timestamp.UTC()
	return a, nil
}
