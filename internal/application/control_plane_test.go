package application

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

type stubFetcher struct {
	policy  *domain.Policy
	changed bool
	err     error
}

func (f *stubFetcher) Fetch(_ context.Context, _ string) (*domain.Policy, bool, error) {
	return f.policy, f.changed, f.err
}

type stubLocalPolicyStore struct {
	saved []*domain.Policy
	err   error
}

func (s *stubLocalPolicyStore) LoadLastValid() (*domain.Policy, error) {
	if len(s.saved) == 0 {
		return nil, nil
	}
	return s.saved[len(s.saved)-1], nil
}

func (s *stubLocalPolicyStore) SaveLastValid(p *domain.Policy) error {
	if s.err != nil {
		return s.err
	}
	s.saved = append(s.saved, p)
	return nil
}

type memPolicyRepoSafe struct {
	mu     sync.RWMutex
	policy *domain.Policy
}

func (r *memPolicyRepoSafe) GetActive() *domain.Policy {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.policy
}

func (r *memPolicyRepoSafe) Save(p *domain.Policy) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.policy = p
	return nil
}

type memAlertStore struct {
	mu     sync.Mutex
	items  map[string]domain.SecurityAlert
	order  []string
	filter domain.AlertFilter
}

func newMemAlertStore() *memAlertStore {
	return &memAlertStore{items: make(map[string]domain.SecurityAlert)}
}

func (s *memAlertStore) SaveIdempotent(_ context.Context, a domain.SecurityAlert) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.items[a.ID]; exists {
		return false, nil
	}
	s.items[a.ID] = a
	s.order = append(s.order, a.ID)
	return true, nil
}

func (s *memAlertStore) Query(_ context.Context, filter domain.AlertFilter) ([]domain.SecurityAlert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.filter = filter
	out := make([]domain.SecurityAlert, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.items[id])
	}
	return out, nil
}

func (s *memAlertStore) GetByID(_ context.Context, id string) (*domain.SecurityAlert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.items[id]
	if !ok {
		return nil, domain.ErrAlertNotFound
	}
	return &a, nil
}

type captureAlertSink struct {
	mu     sync.Mutex
	alerts []domain.SecurityAlert
}

func (c *captureAlertSink) Send(_ context.Context, a domain.SecurityAlert) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.alerts = append(c.alerts, a)
	return nil
}

func TestSyncPolicyUseCase(t *testing.T) {
	initial, err := domain.NewPolicy("v1", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, nil)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}

	t.Run("304 Not Modified keeps active policy untouched", func(t *testing.T) {
		repo := &memPolicyRepoSafe{policy: initial}
		local := &stubLocalPolicyStore{}
		uc := NewSyncPolicyUseCase(&stubFetcher{changed: false}, repo, local, nil)

		changed, err := uc.SyncOnce(context.Background())
		if err != nil || changed {
			t.Fatalf("got (%v, %v), want (false, nil)", changed, err)
		}
		if repo.GetActive().Version != "v1" || len(local.saved) != 0 {
			t.Fatalf("expected no update on 304")
		}
	})

	t.Run("offline error preserves active policy", func(t *testing.T) {
		repo := &memPolicyRepoSafe{policy: initial}
		uc := NewSyncPolicyUseCase(&stubFetcher{err: errors.New("connection refused")}, repo, nil, nil)

		changed, err := uc.SyncOnce(context.Background())
		if err == nil || changed {
			t.Fatalf("expected error and changed=false, got (%v, %v)", changed, err)
		}
		if repo.GetActive().Version != "v1" {
			t.Fatalf("active policy changed unexpectedly: %v", repo.GetActive().Version)
		}
	})

	t.Run("invalid regex from C2 is rejected before replacing RAM", func(t *testing.T) {
		repo := &memPolicyRepoSafe{policy: initial}
		local := &stubLocalPolicyStore{}
		badFetched := &domain.Policy{
			Version:    "v2-bad",
			Mode:       domain.PolicyModeBlock,
			RegexRules: []domain.RegexRule{{ID: "BAD", Pattern: "[unclosed", Action: domain.RuleActionBlock}},
		}
		uc := NewSyncPolicyUseCase(&stubFetcher{policy: badFetched, changed: true}, repo, local, nil)

		changed, err := uc.SyncOnce(context.Background())
		if !errors.Is(err, domain.ErrInvalidRuleRegex) || changed {
			t.Fatalf("expected ErrInvalidRuleRegex, got (%v, %v)", changed, err)
		}
		if repo.GetActive().Version != "v1" || len(local.saved) != 0 {
			t.Fatalf("expected v1 preserved")
		}
	})

	t.Run("valid update swaps RAM and persists locally", func(t *testing.T) {
		repo := &memPolicyRepoSafe{policy: initial}
		local := &stubLocalPolicyStore{}
		v2 := &domain.Policy{
			Version:          "v2",
			Mode:             domain.PolicyModeAlertOnly,
			MonitoredDomains: []string{"httpbin.org"},
			RegexRules:       []domain.RegexRule{{ID: "R1", Pattern: "secret", Action: domain.RuleActionBlock}},
		}
		uc := NewSyncPolicyUseCase(&stubFetcher{policy: v2, changed: true}, repo, local, nil)

		changed, err := uc.SyncOnce(context.Background())
		if err != nil || !changed {
			t.Fatalf("got (%v, %v), want (true, nil)", changed, err)
		}
		if repo.GetActive().Version != "v2" || len(local.saved) != 1 || local.saved[0].Version != "v2" {
			t.Fatalf("expected v2 saved in repo and local store")
		}
	})
}

func TestManagePolicyUseCase(t *testing.T) {
	initial, _ := domain.NewPolicy("v1", domain.PolicyModeBlock, []string{"pastebin.com"}, []string{"banco.com.br"}, nil)
	repo := &memPolicyRepoSafe{policy: initial}
	uc := NewManagePolicyUseCase(repo)

	if _, err := uc.SetMode(domain.PolicyModeAlertOnly); err != nil {
		t.Fatalf("SetMode error: %v", err)
	}
	if repo.GetActive().Mode != domain.PolicyModeAlertOnly {
		t.Fatalf("mode = %s, want alert_only", repo.GetActive().Mode)
	}

	if _, err := uc.AddMonitoredDomain("*.transfer.sh"); err != nil {
		t.Fatalf("AddMonitoredDomain error: %v", err)
	}
	if _, err := uc.RemoveMonitoredDomain("pastebin.com"); err != nil {
		t.Fatalf("RemoveMonitoredDomain error: %v", err)
	}
	if len(repo.GetActive().MonitoredDomains) != 1 || repo.GetActive().MonitoredDomains[0] != "*.transfer.sh" {
		t.Fatalf("unexpected monitored domains: %v", repo.GetActive().MonitoredDomains)
	}

	// Rejeita regex inválida sem corromper política ativa.
	prevVersion := repo.GetActive().Version
	if _, err := uc.AddRule(domain.RegexRule{ID: "BROKEN", Pattern: "(unclosed", Action: domain.RuleActionBlock}); !errors.Is(err, domain.ErrInvalidRuleRegex) {
		t.Fatalf("expected ErrInvalidRuleRegex, got %v", err)
	}
	if repo.GetActive().Version != prevVersion {
		t.Fatalf("policy version changed after invalid rule")
	}

	if _, err := uc.AddRule(domain.RegexRule{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock}); err != nil {
		t.Fatalf("AddRule error: %v", err)
	}
	if _, err := uc.RemoveRule("AWS_KEY"); err != nil {
		t.Fatalf("RemoveRule error: %v", err)
	}
	if _, err := uc.RemoveRule("MISSING"); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("expected ErrRuleNotFound, got %v", err)
	}

	// Mutações concorrentes sob -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_, _ = uc.SetMode(domain.PolicyModeBlock)
			} else {
				_, _ = uc.SetMode(domain.PolicyModeAlertOnly)
			}
		}(i)
	}
	wg.Wait()
}

func TestIngestAlertUseCaseIdempotencyAndValidation(t *testing.T) {
	store := newMemAlertStore()
	sink := &captureAlertSink{}
	uc := NewIngestAlertUseCase(store, sink, 0, nil)

	alert := domain.SecurityAlert{
		ID:            "evt-100",
		Timestamp:     time.Now().UTC(),
		Username:      `CORP\alice`,
		Hostname:      "WKS-01",
		URL:           "https://pastebin.com/api",
		PolicyVersion: "v1",
		RuleIDs:       []string{"AWS_KEY"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
	}

	inserted, err := uc.Ingest(context.Background(), alert)
	if err != nil || !inserted {
		t.Fatalf("first Ingest = (%v, %v), want (true, nil)", inserted, err)
	}

	// Retry duplicado (ex.: reenvio após queda TCP): persiste idempotente e NÃO reenvia ao sink.
	insertedDup, err := uc.Ingest(context.Background(), alert)
	if err != nil || insertedDup {
		t.Fatalf("duplicate Ingest = (%v, %v), want (false, nil)", insertedDup, err)
	}
	if len(sink.alerts) != 1 {
		t.Fatalf("expected exactly 1 Telegram notification, got %d", len(sink.alerts))
	}

	// Rejeita payload inválido.
	if _, err := uc.Ingest(context.Background(), domain.SecurityAlert{ID: ""}); !errors.Is(err, ErrInvalidAlert) {
		t.Fatalf("expected ErrInvalidAlert, got %v", err)
	}

	// Query ajusta limite padrão/máximo.
	if _, err := uc.Query(context.Background(), domain.AlertFilter{Limit: 9999}); err != nil {
		t.Fatalf("Query error: %v", err)
	}
	if store.filter.Limit != 500 {
		t.Fatalf("Query clamped limit = %d, want 500", store.filter.Limit)
	}
}

func TestManagePolicyPreservesAndValidatesContextConfig(t *testing.T) {
	disabled := false
	initial, err := domain.NewPolicy("v1", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if err := initial.ConfigureContext(&disabled, 4096); err != nil {
		t.Fatalf("ConfigureContext: %v", err)
	}
	repo := &memPolicyRepoSafe{policy: initial}
	uc := NewManagePolicyUseCase(repo)

	assertPreserved := func(step string, p *domain.Policy) {
		t.Helper()
		if p == nil || p.ContextCaptureEnabled() || p.EffectiveMaxContextBytes() != 4096 {
			t.Fatalf("%s lost context config: enabled=%v max=%d", step, p.ContextCaptureEnabled(), p.EffectiveMaxContextBytes())
		}
	}

	// ReplacePolicy valida MaxContextBytes e preserva quando válido.
	bad := &domain.Policy{Version: "v2-bad", Mode: domain.PolicyModeBlock, MaxContextBytes: 65536}
	if _, err := uc.ReplacePolicy(bad); !errors.Is(err, domain.ErrInvalidMaxContextBytes) {
		t.Fatalf("ReplacePolicy invalid max = %v, want ErrInvalidMaxContextBytes", err)
	}
	good := &domain.Policy{
		Version:         "v2",
		Mode:            domain.PolicyModeBlock,
		CaptureContext:  &disabled,
		MaxContextBytes: 4096,
	}
	p, err := uc.ReplacePolicy(good)
	if err != nil {
		t.Fatalf("ReplacePolicy valid error: %v", err)
	}
	assertPreserved("ReplacePolicy", p)

	if p, err = uc.SetMode(domain.PolicyModeAlertOnly); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	assertPreserved("SetMode", p)

	if p, err = uc.AddMonitoredDomain("api.openai.com"); err != nil {
		t.Fatalf("AddMonitoredDomain: %v", err)
	}
	assertPreserved("AddMonitoredDomain", p)

	if p, err = uc.RemoveMonitoredDomain("api.openai.com"); err != nil {
		t.Fatalf("RemoveMonitoredDomain: %v", err)
	}
	assertPreserved("RemoveMonitoredDomain", p)

	if p, err = uc.AddRule(domain.RegexRule{ID: "AWS", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	assertPreserved("AddRule", p)

	if p, err = uc.RemoveRule("AWS"); err != nil {
		t.Fatalf("RemoveRule: %v", err)
	}
	assertPreserved("RemoveRule", p)
}

type stubPromptExtractor struct {
	calls int
	last  domain.PromptParseInput
	res   domain.PromptParseResult
}

func (s *stubPromptExtractor) Extract(in domain.PromptParseInput) domain.PromptParseResult {
	s.calls++
	s.last = in
	return s.res
}

func TestIngestAlertUseCaseGetDetail(t *testing.T) {
	store := newMemAlertStore()
	_, _ = store.SaveIdempotent(context.Background(), domain.SecurityAlert{
		ID:               "evt-chatgpt",
		URL:              "https://chatgpt.com/backend-api/f/conversation",
		Hostname:         "WKS-01",
		PolicyVersion:    "v1",
		RuleIDs:          []string{"AWS"},
		Action:           domain.DecisionBlock,
		MaskedSnippet:    "AKIA****************",
		SanitizedContext: `{"prompt":"texto"}`,
	})
	_, _ = store.SaveIdempotent(context.Background(), domain.SecurityAlert{
		ID:            "evt-legacy",
		URL:           "https://pastebin.com/raw/1",
		Hostname:      "WKS-01",
		PolicyVersion: "v1",
		RuleIDs:       []string{"AWS"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
	})

	t.Run("extracts prompt when extractor configured and context present", func(t *testing.T) {
		ext := &stubPromptExtractor{
			res: domain.PromptParseResult{
				Text:       "texto",
				Mode:       domain.ParseModeSpecific,
				ParserName: "chatgpt.com",
			},
		}
		uc := NewIngestAlertUseCase(store, nil, 0, nil).WithPromptExtractor(ext)
		detail, err := uc.GetDetail(context.Background(), "evt-chatgpt")
		if err != nil {
			t.Fatalf("GetDetail error: %v", err)
		}
		if ext.calls != 1 || ext.last.URL != "https://chatgpt.com/backend-api/f/conversation" {
			t.Fatalf("extractor called %d times with %+v", ext.calls, ext.last)
		}
		if detail.Parsed.Mode != domain.ParseModeSpecific || detail.Parsed.ParserName != "chatgpt.com" || detail.Parsed.Text != "texto" {
			t.Fatalf("unexpected detail.Parsed: %+v", detail.Parsed)
		}
	})

	t.Run("nil extractor falls back to raw mode without error", func(t *testing.T) {
		uc := NewIngestAlertUseCase(store, nil, 0, nil)
		detail, err := uc.GetDetail(context.Background(), "evt-chatgpt")
		if err != nil {
			t.Fatalf("GetDetail error: %v", err)
		}
		if detail.Parsed.Mode != domain.ParseModeRaw || detail.Parsed.Text != "" {
			t.Fatalf("expected raw mode, got %+v", detail.Parsed)
		}
	})

	t.Run("legacy alert without SanitizedContext skips extractor and returns raw", func(t *testing.T) {
		ext := &stubPromptExtractor{res: domain.PromptParseResult{Mode: domain.ParseModeGeneric, Text: "should-not-run"}}
		uc := NewIngestAlertUseCase(store, nil, 0, nil).WithPromptExtractor(ext)
		detail, err := uc.GetDetail(context.Background(), "evt-legacy")
		if err != nil {
			t.Fatalf("GetDetail legacy error: %v", err)
		}
		if ext.calls != 0 || detail.Parsed.Mode != domain.ParseModeRaw {
			t.Fatalf("expected 0 extractor calls and raw mode, calls=%d parsed=%+v", ext.calls, detail.Parsed)
		}
	})

	t.Run("unknown ID returns ErrAlertNotFound", func(t *testing.T) {
		uc := NewIngestAlertUseCase(store, nil, 0, nil)
		if _, err := uc.GetDetail(context.Background(), "missing"); !errors.Is(err, domain.ErrAlertNotFound) {
			t.Fatalf("expected ErrAlertNotFound, got %v", err)
		}
	})
}
