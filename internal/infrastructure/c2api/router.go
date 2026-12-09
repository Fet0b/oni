package c2api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
	"github.com/Fet0b/oni/internal/infrastructure/storage"
)

// RouterConfig agrupa dependências da camada de aplicação e cache para a API REST do C2.
type RouterConfig struct {
	Auth         AuthConfig
	PolicyCache  *cache.CachedPolicyStore
	ManagePolicy *application.ManagePolicyUseCase
	IngestAlert  *application.IngestAlertUseCase
	// Audit registra publish_policy; revelação/exportação usam o audit injetado em IngestAlert.
	Audit  *application.AuditUseCase
	Logger *slog.Logger
}

// adminActor identifica o ator nos Logs de Auditoria sem expor o token Bearer.
const adminActor = "c2-admin"

// NewRouter monta os endpoints HTTP REST v1 usando o roteador nativo do Go 1.22+.
func NewRouter(cfg RouterConfig) http.Handler {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	mux := http.NewServeMux()
	h := &handler{
		policyCache:  cfg.PolicyCache,
		managePolicy: cfg.ManagePolicy,
		ingestAlert:  cfg.IngestAlert,
		audit:        cfg.Audit,
		logger:       cfg.Logger,
	}

	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("GET /api/v1/policy", cfg.Auth.RequireAgentOrAdmin(h.handleGetPolicy))
	mux.HandleFunc("PUT /api/v1/policy", cfg.Auth.RequireAdmin(h.handlePutPolicy))
	mux.HandleFunc("POST /api/v1/alerts", cfg.Auth.RequireAgent(h.handlePostAlert))
	mux.HandleFunc("GET /api/v1/alerts", cfg.Auth.RequireAdmin(h.handleGetAlerts))
	mux.HandleFunc("GET /api/v1/alerts/export", cfg.Auth.RequireAdmin(h.handleExportAlerts))
	mux.HandleFunc("GET /api/v1/alerts/{id}", cfg.Auth.RequireAdmin(h.handleGetAlertDetail))
	mux.HandleFunc("POST /api/v1/alerts/{id}/reveal", cfg.Auth.RequireAdmin(h.handleRevealAlert))

	return mux
}

type handler struct {
	policyCache  *cache.CachedPolicyStore
	managePolicy *application.ManagePolicyUseCase
	ingestAlert  *application.IngestAlertUseCase
	audit        *application.AuditUseCase
	logger       *slog.Logger
}

func (h *handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	var version string
	if h.policyCache != nil {
		if p := h.policyCache.GetActive(); p != nil {
			version = p.Version
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":         "ok",
		"policy_version": version,
	})
}

func (h *handler) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	if h.policyCache == nil {
		writeError(w, http.StatusServiceUnavailable, "policy cache not initialized")
		return
	}

	p, raw, etag := h.policyCache.GetSnapshot()
	if p == nil || len(raw) == 0 {
		writeError(w, http.StatusNotFound, "no active policy available")
		return
	}

	quotedETag := `"` + etag + `"`
	w.Header().Set("ETag", quotedETag)

	if matchesETag(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (h *handler) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed reading request body")
		return
	}

	parsed, err := storage.ParsePolicyJSON(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := h.managePolicy.ReplacePolicy(parsed)
	if err != nil {
		if isDomainPolicyError(err) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.logger.Error("failed saving policy", "err", err)
		writeError(w, http.StatusInternalServerError, "failed persisting policy")
		return
	}

	// Publicação de política é ação administrativa sensível: gera Log de Auditoria (FR-016).
	// A política já está ativa; se a auditoria falhar apenas registramos o erro técnico.
	if h.audit != nil {
		if err := h.audit.Record(r.Context(), adminActor, domain.AuditPublishPolicy, domain.AuditTargetPolicy, updated.Version, map[string]any{
			"mode":              string(updated.Mode),
			"rules_count":       len(updated.RegexRules),
			"monitored_domains": len(updated.MonitoredDomains),
		}); err != nil {
			h.logger.Error("failed recording publish_policy audit", "version", updated.Version, "err", err)
		}
	}

	w.Header().Set("ETag", `"`+updated.Version+`"`)
	writeJSON(w, http.StatusOK, updated)
}

func (h *handler) handlePostAlert(w http.ResponseWriter, r *http.Request) {
	var alert domain.SecurityAlert
	dec := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024))
	if err := dec.Decode(&alert); err != nil {
		writeError(w, http.StatusBadRequest, "malformed alert json")
		return
	}

	if _, err := h.ingestAlert.Ingest(r.Context(), alert); err != nil {
		if errors.Is(err, application.ErrInvalidAlert) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.logger.Error("failed persisting ingested alert", "alert_id", alert.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "failed storing alert")
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *handler) handleGetAlerts(w http.ResponseWriter, r *http.Request) {
	filter, ok := parseAlertFilter(w, r)
	if !ok {
		return
	}

	alerts, err := h.ingestAlert.Query(r.Context(), filter)
	if err != nil {
		h.logger.Error("failed querying alerts", "err", err)
		writeError(w, http.StatusInternalServerError, "failed querying alerts")
		return
	}

	// Projeção segura: a listagem nunca expõe raw_secret nem sanitized_context,
	// devolvendo apenas sinalizadores booleanos de disponibilidade (FR-006).
	items := make([]alertListItem, 0, len(alerts))
	for _, a := range alerts {
		items = append(items, alertListItem{
			ID:               a.ID,
			Timestamp:        a.Timestamp,
			Username:         a.Username,
			Hostname:         a.Hostname,
			URL:              a.URL,
			PolicyVersion:    a.PolicyVersion,
			RuleIDs:          a.RuleIDs,
			Action:           a.Action,
			MaskedSnippet:    a.MaskedSnippet,
			HasRawSecret:     a.HasRawSecret || a.RawSecret != "",
			HasContext:       a.HasContext || a.SanitizedContext != "",
			ContextTruncated: a.ContextTruncated,
		})
	}
	writeJSON(w, http.StatusOK, items)
}

// alertListItem é o DTO da listagem: omite raw_secret e sanitized_context para manter leveza.
type alertListItem struct {
	ID               string                `json:"id"`
	Timestamp        time.Time             `json:"timestamp"`
	Username         string                `json:"username"`
	Hostname         string                `json:"hostname"`
	URL              string                `json:"url"`
	PolicyVersion    string                `json:"policy_version"`
	RuleIDs          []string              `json:"rule_ids"`
	Action           domain.DecisionAction `json:"action"`
	MaskedSnippet    string                `json:"masked_snippet"`
	HasRawSecret     bool                  `json:"has_raw_secret"`
	HasContext       bool                  `json:"has_context"`
	ContextTruncated bool                  `json:"context_truncated"`
}

// alertDetailResponse é o DTO carregado sob demanda ao abrir o modal de um alerta.
// Mantém raw_secret estritamente omitido (exclusivo de POST /reveal) e expõe o
// resultado do parsing por site ao lado de sanitized_context (usado pelo botão "Ver bruto").
type alertDetailResponse struct {
	ID               string                 `json:"id"`
	Timestamp        time.Time              `json:"timestamp"`
	Username         string                 `json:"username"`
	Hostname         string                 `json:"hostname"`
	URL              string                 `json:"url"`
	PolicyVersion    string                 `json:"policy_version"`
	RuleIDs          []string               `json:"rule_ids"`
	Action           domain.DecisionAction  `json:"action"`
	MaskedSnippet    string                 `json:"masked_snippet"`
	HasRawSecret     bool                   `json:"has_raw_secret"`
	HasContext       bool                   `json:"has_context"`
	SanitizedContext string                 `json:"sanitized_context,omitempty"`
	ParsedPrompt     string                 `json:"parsed_prompt,omitempty"`
	ParseMode        domain.PromptParseMode `json:"parse_mode"`
	ParserName       string                 `json:"parser_name,omitempty"`
	ContextTruncated bool                   `json:"context_truncated"`
}

// handleGetAlertDetail devolve o contexto já sanitizado sob demanda (Cache-Control: no-store).
func (h *handler) handleGetAlertDetail(w http.ResponseWriter, r *http.Request) {
	detail, err := h.ingestAlert.GetDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, domain.ErrAlertNotFound) {
			writeError(w, http.StatusNotFound, "alert not found")
			return
		}
		h.logger.Error("failed loading alert detail", "err", err)
		writeError(w, http.StatusInternalServerError, "failed loading alert detail")
		return
	}

	alert := detail.Alert
	parseMode := detail.Parsed.Mode
	if parseMode == "" {
		parseMode = domain.ParseModeRaw
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, alertDetailResponse{
		ID:               alert.ID,
		Timestamp:        alert.Timestamp,
		Username:         alert.Username,
		Hostname:         alert.Hostname,
		URL:              alert.URL,
		PolicyVersion:    alert.PolicyVersion,
		RuleIDs:          alert.RuleIDs,
		Action:           alert.Action,
		MaskedSnippet:    alert.MaskedSnippet,
		HasRawSecret:     alert.HasRawSecret || alert.RawSecret != "",
		HasContext:       alert.HasContext || alert.SanitizedContext != "",
		SanitizedContext: alert.SanitizedContext,
		ParsedPrompt:     detail.Parsed.Text,
		ParseMode:        parseMode,
		ParserName:       detail.Parsed.ParserName,
		ContextTruncated: alert.ContextTruncated,
	})
}

// handleRevealAlert devolve o segredo em texto claro somente após gravar auditoria (fail-closed).
func (h *handler) handleRevealAlert(w http.ResponseWriter, r *http.Request) {
	alert, err := h.ingestAlert.RevealAlert(r.Context(), adminActor, r.PathValue("id"))
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrAlertNotFound), errors.Is(err, application.ErrRawSecretUnavailable):
			writeError(w, http.StatusNotFound, "alert not found or cleartext secret unavailable")
		default:
			h.logger.Error("failed revealing alert secret", "err", err)
			writeError(w, http.StatusInternalServerError, "failed revealing alert secret")
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{
		"alert_id":       alert.ID,
		"masked_snippet": alert.MaskedSnippet,
		"raw_secret":     alert.RawSecret,
	})
}

// handleExportAlerts devolve os alertas com raw_secret após registrar `export_alerts` em audit_logs.
func (h *handler) handleExportAlerts(w http.ResponseWriter, r *http.Request) {
	filter, ok := parseAlertFilter(w, r)
	if !ok {
		return
	}
	alerts, err := h.ingestAlert.ExportAlerts(r.Context(), adminActor, filter, r.URL.Query().Get("format"))
	if err != nil {
		if errors.Is(err, application.ErrInvalidExportFormat) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.logger.Error("failed exporting alerts", "err", err)
		writeError(w, http.StatusInternalServerError, "failed exporting alerts")
		return
	}
	if alerts == nil {
		alerts = []domain.SecurityAlert{}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, alerts)
}

// parseAlertFilter lê e valida hostname, username, limit e action; escreve 400 se inválido.
func parseAlertFilter(w http.ResponseWriter, r *http.Request) (domain.AlertFilter, bool) {
	q := r.URL.Query()
	filter := domain.AlertFilter{
		Hostname: strings.TrimSpace(q.Get("hostname")),
		Username: strings.TrimSpace(q.Get("username")),
	}

	if limitStr := strings.TrimSpace(q.Get("limit")); limitStr != "" {
		limit, err := strconv.Atoi(limitStr)
		if err != nil || limit < 1 || limit > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return filter, false
		}
		filter.Limit = limit
	}

	if actionStr := strings.TrimSpace(q.Get("action")); actionStr != "" {
		action := domain.DecisionAction(actionStr)
		if action != domain.DecisionBlock && action != domain.DecisionReplace && action != domain.DecisionAlertOnly {
			writeError(w, http.StatusBadRequest, "action must be block, replace or alert_only")
			return filter, false
		}
		filter.Action = action
	}
	return filter, true
}

func matchesETag(headerVal, etag string) bool {
	if headerVal == "" || etag == "" {
		return false
	}
	for _, part := range strings.Split(headerVal, ",") {
		candidate := strings.TrimSpace(part)
		candidate = strings.TrimPrefix(candidate, "W/")
		candidate = strings.Trim(candidate, `"`)
		if candidate == etag || candidate == "*" {
			return true
		}
	}
	return false
}

func isDomainPolicyError(err error) bool {
	return errors.Is(err, domain.ErrEmptyPolicyVersion) ||
		errors.Is(err, domain.ErrInvalidPolicyMode) ||
		errors.Is(err, domain.ErrEmptyRuleID) ||
		errors.Is(err, domain.ErrDuplicateRuleID) ||
		errors.Is(err, domain.ErrEmptyRulePattern) ||
		errors.Is(err, domain.ErrInvalidRuleRegex) ||
		errors.Is(err, domain.ErrInvalidRuleAction) ||
		errors.Is(err, domain.ErrEmptyRuleReplacement) ||
		errors.Is(err, domain.ErrInvalidMaxContextBytes)
}
