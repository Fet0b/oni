package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Fet0b/oni/internal/domain"
)

// AuditStore implementa domain.AuditStore sobre PostgreSQL (tabela audit_logs).
// Camada Infrastructure: o domínio só conhece a interface; aqui fica o SQL.
// Só expõe Record (INSERT) e Query (SELECT) — registros de auditoria são imutáveis.
type AuditStore struct {
	pool *pgxpool.Pool
}

// NewAuditStore cria o repositório PostgreSQL de Logs de Auditoria.
func NewAuditStore(pool *pgxpool.Pool) *AuditStore {
	return &AuditStore{pool: pool}
}

// Record grava o evento. Consulta 100% parametrizada.
func (s *AuditStore) Record(ctx context.Context, e domain.AuditEvent) error {
	details := e.Details
	if details == nil {
		details = map[string]any{}
	}
	detailsJSON, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("marshal audit details: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO audit_logs (id, occurred_at, actor, action, target_type, target_id, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
	`, e.ID, e.OccurredAt.UTC(), e.Actor, string(e.Action), e.TargetType, e.TargetID, string(detailsJSON)); err != nil {
		return fmt.Errorf("insert audit log %q: %w", e.ID, err)
	}
	return nil
}

// Query consulta eventos de auditoria com filtros parametrizados (mais recentes primeiro).
func (s *AuditStore) Query(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error) {
	f, err := filter.Normalize()
	if err != nil {
		return nil, err
	}

	var conds []string
	var args []any
	if f.Action != "" {
		args = append(args, string(f.Action))
		conds = append(conds, fmt.Sprintf("action = $%d", len(args)))
	}
	if f.TargetType != "" {
		args = append(args, f.TargetType)
		conds = append(conds, fmt.Sprintf("target_type = $%d", len(args)))
	}
	if f.TargetID != "" {
		args = append(args, f.TargetID)
		conds = append(conds, fmt.Sprintf("target_id = $%d", len(args)))
	}

	var qb strings.Builder
	qb.WriteString(`SELECT id, occurred_at, actor, action, target_type, target_id, details FROM audit_logs`)
	if len(conds) > 0 {
		qb.WriteString(" WHERE " + strings.Join(conds, " AND "))
	}
	args = append(args, f.Limit)
	qb.WriteString(fmt.Sprintf(" ORDER BY occurred_at DESC LIMIT $%d", len(args)))

	rows, err := s.pool.Query(ctx, qb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("query audit logs: %w", err)
	}
	defer rows.Close()

	out := make([]domain.AuditEvent, 0)
	for rows.Next() {
		var (
			e          domain.AuditEvent
			action     string
			detailsRaw []byte
		)
		if err := rows.Scan(&e.ID, &e.OccurredAt, &e.Actor, &action, &e.TargetType, &e.TargetID, &detailsRaw); err != nil {
			return nil, fmt.Errorf("scan audit row: %w", err)
		}
		e.Action = domain.AuditAction(action)
		e.OccurredAt = e.OccurredAt.UTC()
		if err := json.Unmarshal(detailsRaw, &e.Details); err != nil {
			return nil, fmt.Errorf("unmarshal audit details: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit rows: %w", err)
	}
	return out, nil
}
