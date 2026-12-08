package application

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

// ErrAuditUnavailable: sem AuditStore configurado a API nega revelação/exportação (fail-closed).
var ErrAuditUnavailable = errors.New("audit store unavailable")

// AuditUseCase registra e consulta Logs de Auditoria de ações administrativas sensíveis.
// Camada Application: depende só da porta domain.AuditStore (Inversão de Dependência).
type AuditUseCase struct {
	store domain.AuditStore
	seq   atomic.Uint64 // Contador lock-free para IDs únicos mesmo em goroutines concorrentes.
	now   func() time.Time
}

// NewAuditUseCase cria o caso de uso de auditoria.
func NewAuditUseCase(store domain.AuditStore) *AuditUseCase {
	return &AuditUseCase{store: store, now: time.Now}
}

// Record valida e persiste o evento. Chamadores de revelação/exportação tratam erro como
// fail-closed: sem registro de auditoria, o segredo não é devolvido.
// details NUNCA deve conter segredos nem tokens.
func (uc *AuditUseCase) Record(ctx context.Context, actor string, action domain.AuditAction, targetType, targetID string, details map[string]any) error {
	if uc == nil || uc.store == nil {
		return ErrAuditUnavailable
	}
	now := uc.now()
	id := fmt.Sprintf("aud-%d-%d", now.UnixNano(), uc.seq.Add(1))
	event, err := domain.NewAuditEvent(id, actor, action, targetType, targetID, details, now)
	if err != nil {
		return err
	}
	return uc.store.Record(ctx, event)
}

// Query lista eventos de auditoria (sem UI dedicada nesta entrega).
func (uc *AuditUseCase) Query(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error) {
	if uc == nil || uc.store == nil {
		return nil, ErrAuditUnavailable
	}
	return uc.store.Query(ctx, filter)
}
