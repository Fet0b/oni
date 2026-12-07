package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Fet0b/anjo/internal/domain"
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
			id, occurred_at, username, hostname, url, policy_version, rule_ids, action, masked_snippet
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)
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
	qb.WriteString(`SELECT id, occurred_at, username, hostname, url, policy_version, rule_ids, action, masked_snippet FROM alerts`)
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
			a           domain.SecurityAlert
			ruleIDsRaw  []byte
			actionValue string
		)
		if err := rows.Scan(
			&a.ID,
			&a.Timestamp,
			&a.Username,
			&a.Hostname,
			&a.URL,
			&a.PolicyVersion,
			&ruleIDsRaw,
			&actionValue,
			&a.MaskedSnippet,
		); err != nil {
			return nil, fmt.Errorf("scan alert row: %w", err)
		}
		if err := json.Unmarshal(ruleIDsRaw, &a.RuleIDs); err != nil {
			return nil, fmt.Errorf("unmarshal alert rule_ids: %w", err)
		}
		a.Action = domain.DecisionAction(actionValue)
		a.Timestamp = a.Timestamp.UTC()
		results = append(results, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate alert rows: %w", err)
	}
	return results, nil
}
