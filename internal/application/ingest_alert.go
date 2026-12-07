package application

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/Fet0b/anjo/internal/domain"
)

// ErrInvalidAlert indica que um evento enviado ao C2 não atende ao contrato mínimo.
var ErrInvalidAlert = errors.New("invalid security alert payload")

// IngestAlertUseCase persiste alertas recebidos dos agentes de forma idempotente
// no repositório central e notifica o sink SOC (Telegram) apenas para alertas inéditos.
type IngestAlertUseCase struct {
	store    domain.AlertStore
	sink     domain.AlertSink
	notifyCh chan domain.SecurityAlert
	async    bool
	logger   *slog.Logger
}

// NewIngestAlertUseCase cria o caso de uso de ingestão/consulta de alertas.
// Quando notifyBuffer > 0, notificações ao sink são despachadas por um worker
// em background (Run) sem segurar a resposta HTTP 202 ao agente.
func NewIngestAlertUseCase(
	store domain.AlertStore,
	sink domain.AlertSink,
	notifyBuffer int,
	logger *slog.Logger,
) *IngestAlertUseCase {
	if logger == nil {
		logger = slog.Default()
	}
	uc := &IngestAlertUseCase{
		store:  store,
		sink:   sink,
		logger: logger,
	}
	if notifyBuffer > 0 {
		uc.notifyCh = make(chan domain.SecurityAlert, notifyBuffer)
		uc.async = true
	}
	return uc
}

// Ingest valida, grava idempotentemente e agenda notificação se o evento for inédito.
func (uc *IngestAlertUseCase) Ingest(ctx context.Context, alert domain.SecurityAlert) (bool, error) {
	if err := validateAlert(&alert); err != nil {
		return false, err
	}

	inserted, err := uc.store.SaveIdempotent(ctx, alert)
	if err != nil {
		return false, err
	}

	// Idempotência: retries vindos da fila offline (bbolt) não disparam alertas duplicados no SOC.
	if inserted && uc.sink != nil {
		if uc.async {
			select {
			case uc.notifyCh <- alert:
			default:
				uc.logger.Warn("telegram notification buffer full; dropping alert notification", "alert_id", alert.ID)
			}
		} else {
			if err := uc.sink.Send(ctx, alert); err != nil {
				// Alerta já está persistido com segurança no PostgreSQL; loga falha de notificação.
				uc.logger.Warn("failed sending alert notification", "alert_id", alert.ID, "err", err)
			}
		}
	}

	return inserted, nil
}

// Query consulta alertas armazenados respeitando os filtros e limite seguro.
func (uc *IngestAlertUseCase) Query(ctx context.Context, filter domain.AlertFilter) ([]domain.SecurityAlert, error) {
	if filter.Limit <= 0 {
		filter.Limit = 50
	}
	if filter.Limit > 500 {
		filter.Limit = 500
	}
	return uc.store.Query(ctx, filter)
}

// Run consome a fila em memória de notificações ao SOC até o cancelamento de ctx.
func (uc *IngestAlertUseCase) Run(ctx context.Context) {
	if !uc.async || uc.sink == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case alert := <-uc.notifyCh:
					sendCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					if err := uc.sink.Send(sendCtx, alert); err != nil {
						uc.logger.Warn("failed draining telegram alert on shutdown", "alert_id", alert.ID, "err", err)
					}
					cancel()
				default:
					return
				}
			}
		case alert := <-uc.notifyCh:
			sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := uc.sink.Send(sendCtx, alert); err != nil {
				uc.logger.Warn("failed delivering alert to SOC sink", "alert_id", alert.ID, "err", err)
			}
			cancel()
		}
	}
}

func validateAlert(a *domain.SecurityAlert) error {
	if strings.TrimSpace(a.ID) == "" {
		return ErrInvalidAlert
	}
	if strings.TrimSpace(a.Hostname) == "" || strings.TrimSpace(a.URL) == "" {
		return ErrInvalidAlert
	}
	if strings.TrimSpace(a.PolicyVersion) == "" || strings.TrimSpace(a.MaskedSnippet) == "" {
		return ErrInvalidAlert
	}
	if len(a.RuleIDs) == 0 {
		return ErrInvalidAlert
	}
	if a.Action != domain.DecisionBlock && a.Action != domain.DecisionAlertOnly {
		return ErrInvalidAlert
	}
	if a.Username == "" {
		a.Username = "unknown"
	}
	if a.Timestamp.IsZero() {
		a.Timestamp = time.Now().UTC()
	} else {
		a.Timestamp = a.Timestamp.UTC()
	}
	return nil
}
