// Package cache implementa caches em memória thread-safe que satisfazem
// as portas de repositório definidas em internal/domain.
package cache

import (
	"errors"
	"sync"

	"github.com/Fet0b/anjo/internal/domain"
)

// MemoryPolicyRepository mantém a política ativa em RAM protegida por sync.RWMutex.
// Múltiplas goroutines do Data Plane podem chamar GetActive() simultaneamente com RLock,
// enquanto atualizações de política (Save) adquirem Lock exclusivo para troca atômica do ponteiro.
type MemoryPolicyRepository struct {
	mu     sync.RWMutex
	active *domain.Policy
}

// NewMemoryPolicyRepository cria o cache em memória opcionalmente inicializado com uma política.
func NewMemoryPolicyRepository(initial *domain.Policy) *MemoryPolicyRepository {
	return &MemoryPolicyRepository{active: initial}
}

// GetActive retorna o ponteiro da política ativa atual sem bloquear leitores concorrentes.
func (r *MemoryPolicyRepository) GetActive() *domain.Policy {
	r.mu.RLock()
	defer r.mu.RUnlock() // defer garante liberação do lock em qualquer caminho de retorno.
	return r.active
}

// Save substitui atomicamente a política ativa em memória.
func (r *MemoryPolicyRepository) Save(p *domain.Policy) error {
	if p == nil {
		return errors.New("cannot save nil policy")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = p
	return nil
}
