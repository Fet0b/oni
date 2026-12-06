package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/storage"
)

// PolicyStore implementa domain.PolicyRepository persistindo histórico e política
// ativa no PostgreSQL. Deve ser envolvido por cache.CachedPolicyStore no C2 para
// evitar queries em todo polling dos agentes.
type PolicyStore struct {
	pool *pgxpool.Pool
}

// NewPolicyStore cria o repositório PostgreSQL de políticas.
func NewPolicyStore(pool *pgxpool.Pool) *PolicyStore {
	return &PolicyStore{pool: pool}
}

// LoadActive consulta a política ativa atual no PostgreSQL (ou nil, nil se ainda não houver).
func (s *PolicyStore) LoadActive(ctx context.Context) (*domain.Policy, error) {
	var payload []byte
	err := s.pool.QueryRow(ctx, `SELECT payload FROM policies WHERE is_active = TRUE LIMIT 1`).Scan(&payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query active policy: %w", err)
	}
	return storage.ParsePolicyJSON(payload)
}

// GetActive satisfaz domain.PolicyRepository usando timeout curto de contexto.
func (s *PolicyStore) GetActive() *domain.Policy {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, err := s.LoadActive(ctx)
	if err != nil {
		return nil
	}
	return p
}

// Save persiste uma nova versão como ativa e desativa a anterior atomicamente.
func (s *PolicyStore) Save(p *domain.Policy) error {
	if p == nil {
		return errors.New("cannot save nil policy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.SaveContext(ctx, p)
}

// SaveContext persiste uma nova política ativa dentro de uma transação PostgreSQL.
func (s *PolicyStore) SaveContext(ctx context.Context, p *domain.Policy) error {
	if p == nil {
		return errors.New("cannot save nil policy")
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal policy payload: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin policy save tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `UPDATE policies SET is_active = FALSE WHERE is_active = TRUE`); err != nil {
		return fmt.Errorf("deactivate prior active policy: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO policies (version, mode, payload, is_active)
		VALUES ($1, $2, $3::jsonb, TRUE)
		ON CONFLICT (version) DO UPDATE SET
			mode = EXCLUDED.mode,
			payload = EXCLUDED.payload,
			is_active = TRUE
	`, p.Version, string(p.Mode), string(payload)); err != nil {
		return fmt.Errorf("upsert active policy %q: %w", p.Version, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit policy save tx: %w", err)
	}
	return nil
}
