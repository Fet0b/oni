package c2api_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/c2api"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
	"github.com/Fet0b/oni/internal/infrastructure/proxy"
	"github.com/Fet0b/oni/internal/infrastructure/storage"
	"github.com/Fet0b/oni/internal/infrastructure/telegram"
	"github.com/Fet0b/oni/internal/infrastructure/telemetry"
)

type e2eAlertStore struct {
	mu    sync.Mutex
	items map[string]domain.SecurityAlert
	order []string
}

func newE2EAlertStore() *e2eAlertStore {
	return &e2eAlertStore{items: make(map[string]domain.SecurityAlert)}
}

func (s *e2eAlertStore) SaveIdempotent(_ context.Context, a domain.SecurityAlert) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[a.ID]; ok {
		return false, nil
	}
	s.items[a.ID] = a
	s.order = append(s.order, a.ID)
	return true, nil
}

func (s *e2eAlertStore) Query(_ context.Context, filter domain.AlertFilter) ([]domain.SecurityAlert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.SecurityAlert, 0)
	for i := len(s.order) - 1; i >= 0; i-- {
		a := s.items[s.order[i]]
		if filter.Action != "" && a.Action != filter.Action {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *e2eAlertStore) GetByID(_ context.Context, id string) (*domain.SecurityAlert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.items[id]
	if !ok {
		return nil, domain.ErrAlertNotFound
	}
	return &a, nil
}

type e2eIdentity struct{}

func (e2eIdentity) CurrentUser() string { return `CORP\e2e.user` }
func (e2eIdentity) Hostname() string    { return "WKS-E2E-01" }

func TestPhase2EndToEndMITMToBBoltToC2AndTelegram(t *testing.T) {
	// 1. Mock da Telegram Bot API capturando alertas mascarados recebidos pelo SOC.
	var tgMu sync.Mutex
	var tgMessages []string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		tgMu.Lock()
		tgMessages = append(tgMessages, body.Text)
		tgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	// 2. Subimos o servidor C2 completo com cache write-through, auth e sink Telegram.
	c2Initial, _ := domain.NewPolicy("c2-v1", domain.PolicyModeBlock, nil, nil, nil)
	c2Cache, err := cache.NewCachedPolicyStore(cache.NewMemoryPolicyRepository(c2Initial), c2Initial)
	if err != nil {
		t.Fatalf("NewCachedPolicyStore error: %v", err)
	}
	c2AlertStore := newE2EAlertStore()
	tgClient := telegram.NewClient("tg-test-token", []int64{4242}, tgSrv.URL)
	ingestUC := application.NewIngestAlertUseCase(c2AlertStore, tgClient, 0, nil)
	manageUC := application.NewManagePolicyUseCase(c2Cache)

	var c2Offline atomic.Bool
	c2Router := c2api.NewRouter(c2api.RouterConfig{
		Auth: c2api.AuthConfig{
			AgentToken: "agent-secret-token",
			AdminToken: "soc-admin-token",
		},
		PolicyCache:  c2Cache,
		ManagePolicy: manageUC,
		IngestAlert:  ingestUC,
	})
	c2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c2Offline.Load() {
			http.Error(w, "c2 maintenance", http.StatusServiceUnavailable)
			return
		}
		c2Router.ServeHTTP(w, r)
	}))
	defer c2Srv.Close()

	// 3. Subimos o agente: bbolt local, SyncPolicy, AsyncDispatcher e Proxy MITM HTTPS.
	stateDBPath := filepath.Join(t.TempDir(), "agent-state.db")
	bboltStore, err := storage.OpenBBoltStore(stateDBPath, 1000)
	if err != nil {
		t.Fatalf("OpenBBoltStore error: %v", err)
	}
	defer bboltStore.Close()

	agentInitial, _ := domain.NewPolicy("local-v0", domain.PolicyModeBlock, nil, nil, nil)
	agentRepo := cache.NewMemoryPolicyRepository(agentInitial)
	c2Client := telemetry.NewC2Client(c2Srv.URL, "agent-secret-token", 5*time.Second)
	syncUC := application.NewSyncPolicyUseCase(c2Client, agentRepo, bboltStore, nil)

	dispatcher := telemetry.NewAsyncDispatcher(telemetry.DispatcherConfig{
		Outbox:         bboltStore,
		Sink:           c2Client,
		BufferSize:     64,
		BatchSize:      10,
		InitialBackoff: 20 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
		PollInterval:   25 * time.Millisecond,
	})
	dispCtx, dispCancel := context.WithCancel(context.Background())
	dispDone := make(chan struct{})
	go func() {
		dispatcher.Run(dispCtx)
		close(dispDone)
	}()
	defer func() {
		dispCancel()
		<-dispDone
	}()

	// Upstream HTTPS alvo + Root CA efêmera do agente.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	caCertPEM, caKeyPEM, _ := proxy.GenerateSelfSignedCA("Oni E2E CA")
	ca, _ := proxy.NewCertAuthority(caCertPEM, caKeyPEM)
	proxyPool := x509.NewCertPool()
	proxyPool.AddCert(ca.RootCert())
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	inspectUC := application.NewInspectRequestUseCase(agentRepo, dispatcher, e2eIdentity{})
	proxySrv, err := proxy.NewServer(proxy.Config{
		CA:        ca,
		Policies:  agentRepo,
		Inspector: inspectUC,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: upstreamPool, ServerName: "127.0.0.1"},
		},
	})
	if err != nil {
		t.Fatalf("proxy.NewServer error: %v", err)
	}
	proxyHTTP := httptest.NewServer(proxySrv)
	defer proxyHTTP.Close()
	proxyURL, _ := url.Parse(proxyHTTP.URL)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: proxyPool},
		},
	}

	// Passo A: Admin publica política v2 com regra AWS_KEY no C2 e agente sincroniza.
	policyV2 := `{"version":"c2-v2","mode":"block","monitored_domains":[],"bypass_tls_domains":[],"regex_rules":[{"id":"AWS_KEY","pattern":"AKIA[0-9A-Z]{16}","action":"block"}]}`
	putReq, _ := http.NewRequest(http.MethodPut, c2Srv.URL+"/api/v1/policy", strings.NewReader(policyV2))
	putReq.Header.Set("Authorization", "Bearer soc-admin-token")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/v1/policy failed: (%v, %v)", putResp, err)
	}
	putResp.Body.Close()

	changed, err := syncUC.SyncOnce(context.Background())
	if err != nil || !changed || agentRepo.GetActive().Version != "c2-v2" {
		t.Fatalf("SyncOnce v2 = (%v, %v, ver=%s)", changed, err, agentRepo.GetActive().Version)
	}
	// Segunda chamada recebe 304 Not Modified (changed=false).
	changedAgain, err := syncUC.SyncOnce(context.Background())
	if err != nil || changedAgain {
		t.Fatalf("SyncOnce 304 = (%v, %v), want (false, nil)", changedAgain, err)
	}

	// Passo B: C2 cai (simulação offline); agente continua bloqueando 403 e retém 3 alertas no bbolt.
	c2Offline.Store(true)
	for i := 0; i < 3; i++ {
		resp, err := client.Post(upstream.URL+"/leak", "text/plain", bytes.NewBufferString("key=AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("proxy POST while C2 offline error: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden while C2 offline, got %d", resp.StatusCode)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cnt, _ := bboltStore.PendingCount()
		if cnt == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cnt, _ := bboltStore.PendingCount(); cnt != 3 {
		t.Fatalf("expected 3 alerts buffered in bbolt while C2 offline, got %d", cnt)
	}

	// Passo C: C2 volta online -> AsyncDispatcher drena bbolt -> DELETE pós-202 -> Telegram e AlertStore recebem 3 eventos mascarados.
	c2Offline.Store(false)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cnt, _ := bboltStore.PendingCount()
		tgMu.Lock()
		tgCount := len(tgMessages)
		tgMu.Unlock()
		if cnt == 0 && tgCount == 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if cnt, _ := bboltStore.PendingCount(); cnt != 0 {
		t.Fatalf("expected bbolt queue cleaned after 202 Accepted, got %d", cnt)
	}

	tgMu.Lock()
	if len(tgMessages) != 3 {
		tgMu.Unlock()
		t.Fatalf("expected 3 Telegram alerts, got %d", len(tgMessages))
	}
	for _, msg := range tgMessages {
		if !strings.Contains(msg, "AKIA****************") || strings.Contains(msg, "AKIAIOSFODNN7EXAMPLE") {
			tgMu.Unlock()
			t.Fatalf("Telegram message leaked unmasked secret or missing mask: %q", msg)
		}
	}
	tgMu.Unlock()

	stored, _ := c2AlertStore.Query(context.Background(), domain.AlertFilter{Action: domain.DecisionBlock})
	if len(stored) != 3 {
		t.Fatalf("expected 3 stored alerts in C2, got %d", len(stored))
	}
}
