package cache

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/Fet0b/anjo/internal/domain"
)

// CachedPolicyStore implementa um cache de leitura write-through em RAM (sync.RWMutex)
// sobre um PolicyRepository persistente (ex.: PostgreSQL).
// Leituras de agentes (GET /api/v1/policy) recebem o JSON pré-serializado e o ETag
// diretamente da memória, sem tocar o banco de dados.
type CachedPolicyStore struct {
	mu      sync.RWMutex
	backing domain.PolicyRepository
	active  *domain.Policy
	rawJSON []byte
	etag    string
}

// NewCachedPolicyStore inicializa o decorador write-through aquecendo a RAM com initial.
func NewCachedPolicyStore(backing domain.PolicyRepository, initial *domain.Policy) (*CachedPolicyStore, error) {
	store := &CachedPolicyStore{backing: backing}
	if initial != nil {
		raw, err := json.Marshal(initial)
		if err != nil {
			return nil, fmt.Errorf("marshal initial policy: %w", err)
		}
		store.active = initial
		store.rawJSON = raw
		store.etag = initial.Version
	}
	return store, nil
}

// GetActive retorna a política ativa atual diretamente da RAM.
func (c *CachedPolicyStore) GetActive() *domain.Policy {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.active
}

// GetSnapshot retorna política, JSON pré-serializado e ETag atomicamente em uma única leitura.
func (c *CachedPolicyStore) GetSnapshot() (*domain.Policy, []byte, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.active, c.rawJSON, c.etag
}

// Save persiste primeiro no repositório subjacente (write-through) e só então
// atualiza o snapshot pré-serializado em memória sob Lock exclusivo.
func (c *CachedPolicyStore) Save(p *domain.Policy) error {
	if p == nil {
		return errors.New("cannot save nil policy")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal policy: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.backing != nil {
		if err := c.backing.Save(p); err != nil {
			return err
		}
	}

	c.active = p
	c.rawJSON = raw
	c.etag = p.Version
	return nil
}
