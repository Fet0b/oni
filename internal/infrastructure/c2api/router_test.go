package c2api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Fet0b/anjo/internal/application"
	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/cache"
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
