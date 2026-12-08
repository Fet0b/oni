package domain

import (
	"context"
	"time"
)

// Em Go, interfaces são satisfeitas implicitamente: qualquer struct em
// internal/infrastructure que implemente estes métodos satisfaz a porta do domínio
// sem precisar declarar "implements" nem importar infrastructure no domínio.

// PolicyRepository provê leitura concorrente em memória (Data Plane) e atualização atômica.
type PolicyRepository interface {
	GetActive() *Policy
	Save(p *Policy) error
}

// LocalPolicyStore persiste na estação a última política válida sincronizada do C2.
type LocalPolicyStore interface {
	LoadLastValid() (*Policy, error)
	SaveLastValid(p *Policy) error
}

// PolicyFetcher consulta atualizações de política no Plano de Controle (C2) com ETag.
type PolicyFetcher interface {
	Fetch(ctx context.Context, currentVersion string) (policy *Policy, changed bool, err error)
}

// AlertDispatcher recebe alertas do Data Plane de forma não-bloqueante.
type AlertDispatcher interface {
	Enqueue(alert SecurityAlert) bool
}

// OutboxItem representa um alerta pendente na fila local store-and-forward.
type OutboxItem struct {
	Seq   uint64
	Alert SecurityAlert
}

// AlertOutbox define o contrato da fila transacional persistente na estação.
type AlertOutbox interface {
	Append(alert SecurityAlert) error
	PeekBatch(limit int) ([]OutboxItem, error)
	Acknowledge(seq uint64) error
	PendingCount() (int, error)
}

// AlertSink entrega alertas para um destino externo (Agente -> C2 ou C2 -> Telegram).
type AlertSink interface {
	Send(ctx context.Context, alert SecurityAlert) error
}

// AlertFilter define parâmetros de consulta centralizada de incidentes no C2.
type AlertFilter struct {
	Limit          int
	Hostname       string
	Username       string
	Action         DecisionAction
	Since          *time.Time
	IncludeContext bool
}

// AlertStore persiste e consulta alertas centralizados no Plano de Controle.
type AlertStore interface {
	SaveIdempotent(ctx context.Context, alert SecurityAlert) (inserted bool, err error)
	Query(ctx context.Context, filter AlertFilter) ([]SecurityAlert, error)
	// GetByID usado pela revelação sob demanda; retorna ErrAlertNotFound quando inexistente.
	GetByID(ctx context.Context, id string) (*SecurityAlert, error)
}

// AuditStore persiste Logs de Auditoria imutáveis (somente Record e Query; sem update/delete).
type AuditStore interface {
	Record(ctx context.Context, event AuditEvent) error
	Query(ctx context.Context, filter AuditFilter) ([]AuditEvent, error)
}

// IdentityResolver resolve usuário corporativo ativo e hostname da estação.
type IdentityResolver interface {
	CurrentUser() string
	Hostname() string
}
