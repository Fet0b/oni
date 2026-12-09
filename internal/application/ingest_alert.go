package application

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

// ErrInvalidAlert indica que um evento enviado ao C2 não atende ao contrato mínimo.
var ErrInvalidAlert = errors.New("invalid security alert payload")

// ErrRawSecretUnavailable: alerta legado, sem segredo em texto claro armazenado.
var ErrRawSecretUnavailable = errors.New("raw secret unavailable for this alert")

// ErrInvalidExportFormat: formato de exportação diferente de csv/json.
var ErrInvalidExportFormat = errors.New("export format must be csv or json")

// IngestAlertUseCase persiste alertas recebidos dos agentes de forma idempotente
// no repositório central e notifica o sink SOC (Telegram) apenas para alertas inéditos.
type IngestAlertUseCase struct {
	store     domain.AlertStore
	sink      domain.AlertSink
	notifyCh  chan domain.SecurityAlert
	async     bool
	logger    *slog.Logger
	audit     *AuditUseCase
	extractor domain.PromptExtractor
}

// AlertDetail agrupa o alerta completo carregado para o painel e o resultado da
// extração opcional de prompt (específico -> genérico -> fallback bruto).
type AlertDetail struct {
	Alert  *domain.SecurityAlert
	Parsed domain.PromptParseResult
}

// WithAudit habilita revelação e exportação auditadas (sem audit, ambas falham fechadas).
func (uc *IngestAlertUseCase) WithAudit(audit *AuditUseCase) *IngestAlertUseCase {
	uc.audit = audit
	return uc
}

// WithPromptExtractor injeta o orquestrador de parsing por site usado exclusivamente
// ao consultar os detalhes do alerta no Painel de Controle.
func (uc *IngestAlertUseCase) WithPromptExtractor(extractor domain.PromptExtractor) *IngestAlertUseCase {
	uc.extractor = extractor
	return uc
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
	filter.Limit = normalizeAlertLimit(filter.Limit)
	return uc.store.Query(ctx, filter)
}

// GetByID busca um alerta completo pelo ID para carregamento sob demanda do contexto
// sanitizado (GET /api/v1/alerts/{id}); não expõe segredos nem altera auditoria.
func (uc *IngestAlertUseCase) GetByID(ctx context.Context, id string) (*domain.SecurityAlert, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return nil, domain.ErrAlertNotFound
	}
	alert, err := uc.store.GetByID(ctx, trimmed)
	if err != nil {
		return nil, err
	}
	if alert == nil {
		return nil, domain.ErrAlertNotFound
	}
	return alert, nil
}

// GetDetail carrega o alerta pelo ID e executa o parsing de prompt sob demanda sobre
// SanitizedContext usando a URL obrigatória de origem. Mantém GetByID intacto para
// fluxos que não precisam de parsing (ex.: RevealAlert).
func (uc *IngestAlertUseCase) GetDetail(ctx context.Context, id string) (*AlertDetail, error) {
	alert, err := uc.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	parsed := domain.PromptParseResult{Mode: domain.ParseModeRaw}
	if uc.extractor != nil && strings.TrimSpace(alert.SanitizedContext) != "" {
		parsed = uc.extractor.Extract(domain.PromptParseInput{
			URL:     alert.URL,
			Payload: alert.SanitizedContext,
		})
		if parsed.Mode == "" {
			parsed.Mode = domain.ParseModeRaw
		}
	}
	return &AlertDetail{
		Alert:  alert,
		Parsed: parsed,
	}, nil
}

func normalizeAlertLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 500 {
		return 500
	}
	return limit
}

// RevealAlert devolve o alerta com o segredo em texto claro, mas só depois de gravar
// o evento `reveal_secret` em audit_logs (fail-closed: falha de auditoria => sem segredo).
func (uc *IngestAlertUseCase) RevealAlert(ctx context.Context, actor, id string) (*domain.SecurityAlert, error) {
	alert, err := uc.store.GetByID(ctx, strings.TrimSpace(id))
	if err != nil {
		return nil, err
	}
	if alert == nil {
		return nil, domain.ErrAlertNotFound
	}
	if alert.RawSecret == "" {
		return nil, ErrRawSecretUnavailable
	}
	if err := uc.audit.Record(ctx, actor, domain.AuditRevealSecret, domain.AuditTargetAlert, alert.ID, map[string]any{
		"rule_ids": alert.RuleIDs,
	}); err != nil {
		return nil, fmt.Errorf("record reveal audit: %w", err)
	}
	return alert, nil
}

// ExportAlerts consulta os alertas (com raw_secret) e registra `export_alerts` antes de devolver.
// format (csv|json) é apenas metadado de auditoria: a serialização ocorre no cliente.
func (uc *IngestAlertUseCase) ExportAlerts(ctx context.Context, actor string, filter domain.AlertFilter, format string) ([]domain.SecurityAlert, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "json"
	}
	if format != "csv" && format != "json" {
		return nil, ErrInvalidExportFormat
	}
	filter.Limit = normalizeAlertLimit(filter.Limit)
	filter.IncludeContext = true
	alerts, err := uc.Query(ctx, filter)
	if err != nil {
		return nil, err
	}
	filters := map[string]any{"limit": filter.Limit}
	if filter.Hostname != "" {
		filters["hostname"] = filter.Hostname
	}
	if filter.Username != "" {
		filters["username"] = filter.Username
	}
	if filter.Action != "" {
		filters["action"] = string(filter.Action)
	}
	if err := uc.audit.Record(ctx, actor, domain.AuditExportAlerts, domain.AuditTargetAlertExport, "query", map[string]any{
		"format":  format,
		"count":   len(alerts),
		"filters": filters,
	}); err != nil {
		return nil, fmt.Errorf("record export audit: %w", err)
	}
	return alerts, nil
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
	if a.Action != domain.DecisionBlock && a.Action != domain.DecisionReplace && a.Action != domain.DecisionAlertOnly {
		return ErrInvalidAlert
	}
	if len(a.SanitizedContext) > domain.MaxAllowedContextBytes {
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
