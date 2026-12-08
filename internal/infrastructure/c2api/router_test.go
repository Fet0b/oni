package c2api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
)

type stubAlertStore struct {
	mu    sync.Mutex
	items map[string]domain.SecurityAlert
	order []string
}

func newStubAlertStore() *stubAlertStore {
	return &stubAlertStore{items: make(map[string]domain.SecurityAlert)}
}

func (s *stubAlertStore) SaveIdempotent(_ context.Context, a domain.SecurityAlert) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[a.ID]; ok {
		return false, nil
	}
	s.items[a.ID] = a
	s.order = append(s.order, a.ID)
	return true, nil
}

func (s *stubAlertStore) Query(_ context.Context, filter domain.AlertFilter) ([]domain.SecurityAlert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.SecurityAlert, 0)
	for i := len(s.order) - 1; i >= 0; i-- {
		a := s.items[s.order[i]]
		if filter.Hostname != "" && a.Hostname != filter.Hostname {
			continue
		}
		if filter.Username != "" && a.Username != filter.Username {
			continue
		}
		if filter.Action != "" && a.Action != filter.Action {
			continue
		}
		out = append(out, a)
		if filter.Limit > 0 && len(out) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (s *stubAlertStore) GetByID(_ context.Context, id string) (*domain.SecurityAlert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.items[id]
	if !ok {
		return nil, domain.ErrAlertNotFound
	}
	return &a, nil
}

type stubTelegramSink struct {
	mu     sync.Mutex
	alerts []domain.SecurityAlert
}

func (s *stubTelegramSink) Send(_ context.Context, a domain.SecurityAlert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, a)
	return nil
}

func TestC2APIRouterContract(t *testing.T) {
	initial, _ := domain.NewPolicy("v1", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, nil)
	cached, err := cache.NewCachedPolicyStore(cache.NewMemoryPolicyRepository(initial), initial)
	if err != nil {
		t.Fatalf("NewCachedPolicyStore error: %v", err)
	}

	manageUC := application.NewManagePolicyUseCase(cached)
	alertStore := newStubAlertStore()
	sink := &stubTelegramSink{}
	ingestUC := application.NewIngestAlertUseCase(alertStore, sink, 0, nil)

	router := NewRouter(RouterConfig{
		Auth: AuthConfig{
			AgentToken: "agent-secret-token",
			AdminToken: "soc-admin-token",
		},
		PolicyCache:  cached,
		ManagePolicy: manageUC,
		IngestAlert:  ingestUC,
	})
	srv := httptest.NewServer(router)
	defer srv.Close()

	// 1. /healthz público retorna ok + policy_version.
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz = (%v, %v)", resp, err)
	}
	resp.Body.Close()

	// 2. GET /api/v1/policy sem token -> 401.
	resp, _ = http.Get(srv.URL + "/api/v1/policy")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /policy = %d, want 401", resp.StatusCode)
	}
	resp.Body.Close()

	// 3. GET /api/v1/policy com AgentToken -> 200 + ETag; segundo com If-None-Match -> 304.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/policy", nil)
	req.Header.Set("Authorization", "Bearer agent-secret-token")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") != `"v1"` {
		t.Fatalf("GET /policy = (%d, etag=%q)", resp.StatusCode, resp.Header.Get("ETag"))
	}
	resp.Body.Close()

	req304, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/policy", nil)
	req304.Header.Set("Authorization", "Bearer agent-secret-token")
	req304.Header.Set("If-None-Match", `"v1"`)
	resp, _ = http.DefaultClient.Do(req304)
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("GET /policy If-None-Match = %d, want 304", resp.StatusCode)
	}
	resp.Body.Close()

	// 4. PUT /api/v1/policy com AgentToken -> 403 Forbidden.
	validBody := `{"version":"v2","mode":"alert_only","monitored_domains":["httpbin.org"],"bypass_tls_domains":[],"regex_rules":[{"id":"R1","pattern":"AKIA[0-9A-Z]{16}","action":"block"}]}`
	reqForbidden, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/policy", bytes.NewBufferString(validBody))
	reqForbidden.Header.Set("Authorization", "Bearer agent-secret-token")
	resp, _ = http.DefaultClient.Do(reqForbidden)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT /policy with agent token = %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()

	// 5. PUT /api/v1/policy com AdminToken e regex inválida -> 400 Bad Request.
	badBody := `{"version":"v2","mode":"block","monitored_domains":[],"bypass_tls_domains":[],"regex_rules":[{"id":"BAD","pattern":"[","action":"block"}]}`
	reqBad, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/policy", bytes.NewBufferString(badBody))
	reqBad.Header.Set("Authorization", "Bearer soc-admin-token")
	resp, _ = http.DefaultClient.Do(reqBad)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT /policy invalid regex = %d, want 400", resp.StatusCode)
	}
	resp.Body.Close()

	// 6. PUT /api/v1/policy com AdminToken válido -> 200 OK + atualiza cache.
	reqPut, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/policy", bytes.NewBufferString(validBody))
	reqPut.Header.Set("Authorization", "Bearer soc-admin-token")
	resp, _ = http.DefaultClient.Do(reqPut)
	if resp.StatusCode != http.StatusOK || cached.GetActive().Version != "v2" {
		t.Fatalf("PUT /policy valid = %d, version=%s", resp.StatusCode, cached.GetActive().Version)
	}
	resp.Body.Close()

	// 7. POST /api/v1/alerts idempotente -> 202 duas vezes, mas 1 notificação no sink.
	alertBytes, _ := json.Marshal(domain.SecurityAlert{
		ID:            "evt-1",
		Timestamp:     time.Now().UTC(),
		Username:      `CORP\joao`,
		Hostname:      "WKS-FIN-042",
		URL:           "https://pastebin.com/api",
		PolicyVersion: "v2",
		RuleIDs:       []string{"R1"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
	})
	for i := 0; i < 2; i++ {
		reqAlert, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/alerts", bytes.NewReader(alertBytes))
		reqAlert.Header.Set("Authorization", "Bearer agent-secret-token")
		resp, _ = http.DefaultClient.Do(reqAlert)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST /alerts try %d = %d, want 202", i, resp.StatusCode)
		}
		resp.Body.Close()
	}
	if len(sink.alerts) != 1 {
		t.Fatalf("expected 1 sink alert on duplicate POST, got %d", len(sink.alerts))
	}

	// 8. GET /api/v1/alerts bloqueado para agente (403) e filtrado para admin (200).
	reqAlertsAgent, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/alerts", nil)
	reqAlertsAgent.Header.Set("Authorization", "Bearer agent-secret-token")
	resp, _ = http.DefaultClient.Do(reqAlertsAgent)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET /alerts with agent token = %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()

	reqAlertsAdmin, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/alerts?hostname=WKS-FIN-042&action=block&limit=10", nil)
	reqAlertsAdmin.Header.Set("Authorization", "Bearer soc-admin-token")
	resp, _ = http.DefaultClient.Do(reqAlertsAdmin)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /alerts admin = %d, want 200", resp.StatusCode)
	}
	var gotAlerts []domain.SecurityAlert
	_ = json.NewDecoder(resp.Body).Decode(&gotAlerts)
	resp.Body.Close()
	if len(gotAlerts) != 1 || gotAlerts[0].ID != "evt-1" {
		t.Fatalf("unexpected GET /alerts response: %+v", gotAlerts)
	}
}

type stubAuditStore struct {
	mu        sync.Mutex
	events    []domain.AuditEvent
	recordErr error
}

func (s *stubAuditStore) Record(_ context.Context, ev domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recordErr != nil {
		return s.recordErr
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *stubAuditStore) Query(_ context.Context, _ domain.AuditFilter) ([]domain.AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]domain.AuditEvent(nil), s.events...), nil
}

func (s *stubAuditStore) SetRecordError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordErr = err
}

func (s *stubAuditStore) Events() []domain.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]domain.AuditEvent(nil), s.events...)
}

func TestC2APIReplaceRevealExportAndAudit(t *testing.T) {
	initial, _ := domain.NewPolicy("v1", domain.PolicyModeBlock, []string{"api.openai.com"}, nil, nil)
	cached, err := cache.NewCachedPolicyStore(cache.NewMemoryPolicyRepository(initial), initial)
	if err != nil {
		t.Fatalf("NewCachedPolicyStore error: %v", err)
	}

	manageUC := application.NewManagePolicyUseCase(cached)
	alertStore := newStubAlertStore()
	auditStore := &stubAuditStore{}
	auditUC := application.NewAuditUseCase(auditStore)
	ingestUC := application.NewIngestAlertUseCase(alertStore, nil, 0, nil).WithAudit(auditUC)

	router := NewRouter(RouterConfig{
		Auth: AuthConfig{
			AgentToken: "agent-secret-token",
			AdminToken: "soc-admin-token",
		},
		PolicyCache:  cached,
		ManagePolicy: manageUC,
		IngestAlert:  ingestUC,
		Audit:        auditUC,
	})
	srv := httptest.NewServer(router)
	defer srv.Close()

	doReq := func(method, path, token, body string) *http.Response {
		t.Helper()
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, bodyReader)
		if err != nil {
			t.Fatalf("NewRequest(%s %s): %v", method, path, err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", method, path, err)
		}
		return resp
	}

	// 1. PUT /policy com regra replace sem replacement -> 400.
	badReplace := `{"version":"v2","mode":"alert_only","monitored_domains":["api.openai.com"],"bypass_tls_domains":[],"regex_rules":[{"id":"OPENAI","pattern":"sk-[a-z]+","action":"replace","replacement":"   "}]}`
	resp := doReq(http.MethodPut, "/api/v1/policy", "soc-admin-token", badReplace)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT invalid replace policy = %d, want 400", resp.StatusCode)
	}

	// 2. PUT /policy válido com replace -> 200 + grava publish_policy em audit_logs.
	goodReplace := `{"version":"v2","mode":"alert_only","monitored_domains":["api.openai.com"],"bypass_tls_domains":[],"regex_rules":[{"id":"OPENAI","pattern":"sk-[a-zA-Z0-9]+","action":"replace","replacement":"[REMOVIDO]"}]}`
	resp = doReq(http.MethodPut, "/api/v1/policy", "soc-admin-token", goodReplace)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT valid replace policy = %d, want 200", resp.StatusCode)
	}
	evs := auditStore.Events()
	if len(evs) != 1 || evs[0].Action != domain.AuditPublishPolicy || evs[0].TargetID != "v2" {
		t.Fatalf("expected publish_policy audit event, got %+v", evs)
	}

	// 3. Agente envia alerta replace com raw_secret e alerta legado sem raw_secret.
	const rawSecret = "sk-projSecretValue123456"
	newAlert, _ := json.Marshal(domain.SecurityAlert{
		ID:            "evt-replace-1",
		Timestamp:     time.Now().UTC(),
		Username:      `CORP\ana`,
		Hostname:      "WKS-AI-01",
		URL:           "https://api.openai.com/v1/chat",
		PolicyVersion: "v2",
		RuleIDs:       []string{"OPENAI"},
		Action:        domain.DecisionReplace,
		MaskedSnippet: "sk-p********************",
		RawSecret:     rawSecret,
	})
	legacyAlert, _ := json.Marshal(domain.SecurityAlert{
		ID:            "evt-legacy-1",
		Timestamp:     time.Now().UTC().Add(-time.Minute),
		Username:      `CORP\old`,
		Hostname:      "WKS-OLD-01",
		URL:           "https://pastebin.com/old",
		PolicyVersion: "v1",
		RuleIDs:       []string{"AWS_KEY"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
	})
	for _, payload := range [][]byte{newAlert, legacyAlert} {
		r := doReq(http.MethodPost, "/api/v1/alerts", "agent-secret-token", string(payload))
		r.Body.Close()
		if r.StatusCode != http.StatusAccepted {
			t.Fatalf("POST /alerts = %d, want 202", r.StatusCode)
		}
	}

	// 4. GET /api/v1/alerts omite raw_secret e expõe has_raw_secret.
	resp = doReq(http.MethodGet, "/api/v1/alerts", "soc-admin-token", "")
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /alerts = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(string(bodyBytes), "raw_secret") && !strings.Contains(string(bodyBytes), "has_raw_secret") {
		t.Fatalf("unexpected raw_secret field in GET /alerts")
	}
	if strings.Contains(string(bodyBytes), rawSecret) {
		t.Fatalf("GET /alerts leaked raw secret value in list response")
	}
	var listed []map[string]any
	if err := json.Unmarshal(bodyBytes, &listed); err != nil {
		t.Fatalf("unmarshal GET /alerts: %v", err)
	}
	for _, item := range listed {
		if _, leaked := item["raw_secret"]; leaked {
			t.Fatalf("GET /alerts must omit raw_secret key: %+v", item)
		}
		if item["id"] == "evt-replace-1" && item["has_raw_secret"] != true {
			t.Fatalf("expected has_raw_secret=true for evt-replace-1: %+v", item)
		}
		if item["id"] == "evt-legacy-1" && item["has_raw_secret"] != false {
			t.Fatalf("expected has_raw_secret=false for evt-legacy-1: %+v", item)
		}
	}

	// Filtro action=replace retorna apenas evt-replace-1.
	resp = doReq(http.MethodGet, "/api/v1/alerts?action=replace", "soc-admin-token", "")
	var replaceList []alertListItem
	_ = json.NewDecoder(resp.Body).Decode(&replaceList)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(replaceList) != 1 || replaceList[0].ID != "evt-replace-1" {
		t.Fatalf("GET /alerts?action=replace = (%d, %+v)", resp.StatusCode, replaceList)
	}

	// 5. POST /api/v1/alerts/{id}/reveal: auth, 404, 200 + Cache-Control: no-store, fail-closed 500.
	if r := doReq(http.MethodPost, "/api/v1/alerts/evt-replace-1/reveal", "", ""); r.StatusCode != http.StatusUnauthorized {
		r.Body.Close()
		t.Fatalf("reveal unauth = %d, want 401", r.StatusCode)
	} else {
		r.Body.Close()
	}
	if r := doReq(http.MethodPost, "/api/v1/alerts/evt-replace-1/reveal", "agent-secret-token", ""); r.StatusCode != http.StatusForbidden {
		r.Body.Close()
		t.Fatalf("reveal agent token = %d, want 403", r.StatusCode)
	} else {
		r.Body.Close()
	}
	if r := doReq(http.MethodPost, "/api/v1/alerts/evt-missing/reveal", "soc-admin-token", ""); r.StatusCode != http.StatusNotFound {
		r.Body.Close()
		t.Fatalf("reveal missing = %d, want 404", r.StatusCode)
	} else {
		r.Body.Close()
	}
	if r := doReq(http.MethodPost, "/api/v1/alerts/evt-legacy-1/reveal", "soc-admin-token", ""); r.StatusCode != http.StatusNotFound {
		r.Body.Close()
		t.Fatalf("reveal legacy = %d, want 404", r.StatusCode)
	} else {
		r.Body.Close()
	}

	resp = doReq(http.MethodPost, "/api/v1/alerts/evt-replace-1/reveal", "soc-admin-token", "")
	revealBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("reveal valid = (%d, Cache-Control=%q)", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	var rev map[string]string
	_ = json.Unmarshal(revealBody, &rev)
	if rev["alert_id"] != "evt-replace-1" || rev["raw_secret"] != rawSecret || rev["masked_snippet"] != "sk-p********************" {
		t.Fatalf("unexpected reveal payload: %+v", rev)
	}

	auditStore.SetRecordError(errors.New("audit db offline"))
	resp = doReq(http.MethodPost, "/api/v1/alerts/evt-replace-1/reveal", "soc-admin-token", "")
	failRevealBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || strings.Contains(string(failRevealBody), rawSecret) {
		t.Fatalf("reveal fail-closed = (%d, %q)", resp.StatusCode, string(failRevealBody))
	}

	// 6. GET /api/v1/alerts/export: fail-closed 500, 401/403, 400, 200 csv/json + audit.
	resp = doReq(http.MethodGet, "/api/v1/alerts/export?format=json", "soc-admin-token", "")
	failExportBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || strings.Contains(string(failExportBody), rawSecret) {
		t.Fatalf("export fail-closed = (%d, %q)", resp.StatusCode, string(failExportBody))
	}

	auditStore.SetRecordError(nil)
	if r := doReq(http.MethodGet, "/api/v1/alerts/export", "", ""); r.StatusCode != http.StatusUnauthorized {
		r.Body.Close()
		t.Fatalf("export unauth = %d, want 401", r.StatusCode)
	} else {
		r.Body.Close()
	}
	if r := doReq(http.MethodGet, "/api/v1/alerts/export", "agent-secret-token", ""); r.StatusCode != http.StatusForbidden {
		r.Body.Close()
		t.Fatalf("export agent = %d, want 403", r.StatusCode)
	} else {
		r.Body.Close()
	}
	if r := doReq(http.MethodGet, "/api/v1/alerts/export?format=xml", "soc-admin-token", ""); r.StatusCode != http.StatusBadRequest {
		r.Body.Close()
		t.Fatalf("export invalid format = %d, want 400", r.StatusCode)
	} else {
		r.Body.Close()
	}

	resp = doReq(http.MethodGet, "/api/v1/alerts/export?hostname=WKS-AI-01&action=replace&format=csv", "soc-admin-token", "")
	exportBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("export valid = (%d, Cache-Control=%q)", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	var exported []domain.SecurityAlert
	if err := json.Unmarshal(exportBytes, &exported); err != nil {
		t.Fatalf("unmarshal export JSON: %v", err)
	}
	if len(exported) != 1 || exported[0].RawSecret != rawSecret {
		t.Fatalf("unexpected export payload: %+v", exported)
	}

	allEvents := auditStore.Events()
	if len(allEvents) != 3 {
		t.Fatalf("expected 3 audit events (publish, reveal, export), got %d: %+v", len(allEvents), allEvents)
	}
	if allEvents[1].Action != domain.AuditRevealSecret || allEvents[2].Action != domain.AuditExportAlerts {
		t.Fatalf("unexpected audit action sequence: %+v", allEvents)
	}
}
