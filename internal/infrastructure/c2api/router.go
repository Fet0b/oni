package c2api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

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
	Logger       *slog.Logger
}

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
		logger:       cfg.Logger,
	}

	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("GET /api/v1/policy", cfg.Auth.RequireAgentOrAdmin(h.handleGetPolicy))
	mux.HandleFunc("PUT /api/v1/policy", cfg.Auth.RequireAdmin(h.handlePutPolicy))
	mux.HandleFunc("POST /api/v1/alerts", cfg.Auth.RequireAgent(h.handlePostAlert))
	mux.HandleFunc("GET /api/v1/alerts", cfg.Auth.RequireAdmin(h.handleGetAlerts))

	return mux
}

type handler struct {
	policyCache  *cache.CachedPolicyStore
	managePolicy *application.ManagePolicyUseCase
	ingestAlert  *application.IngestAlertUseCase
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
	q := r.URL.Query()
	filter := domain.AlertFilter{
		Hostname: strings.TrimSpace(q.Get("hostname")),
		Username: strings.TrimSpace(q.Get("username")),
	}

	if limitStr := strings.TrimSpace(q.Get("limit")); limitStr != "" {
		limit, err := strconv.Atoi(limitStr)
		if err != nil || limit < 1 || limit > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		filter.Limit = limit
	}

	if actionStr := strings.TrimSpace(q.Get("action")); actionStr != "" {
		action := domain.DecisionAction(actionStr)
		if action != domain.DecisionBlock && action != domain.DecisionAlertOnly {
			writeError(w, http.StatusBadRequest, "action must be block or alert_only")
			return
		}
		filter.Action = action
	}

	alerts, err := h.ingestAlert.Query(r.Context(), filter)
	if err != nil {
		h.logger.Error("failed querying alerts", "err", err)
		writeError(w, http.StatusInternalServerError, "failed querying alerts")
		return
	}
	if alerts == nil {
		alerts = []domain.SecurityAlert{}
	}
	writeJSON(w, http.StatusOK, alerts)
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
		errors.Is(err, domain.ErrInvalidRuleAction)
}
