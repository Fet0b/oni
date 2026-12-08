package application

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

type revealMemAlertStore struct {
	mu    sync.Mutex
	items map[string]domain.SecurityAlert
}

func newRevealMemAlertStore(seed ...domain.SecurityAlert) *revealMemAlertStore {
	m := &revealMemAlertStore{items: make(map[string]domain.SecurityAlert)}
	for _, a := range seed {
		m.items[a.ID] = a
	}
	return m
}

func (m *revealMemAlertStore) SaveIdempotent(_ context.Context, a domain.SecurityAlert) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.items[a.ID]; exists {
		return false, nil
	}
	m.items[a.ID] = a
	return true, nil
}

func (m *revealMemAlertStore) Query(_ context.Context, _ domain.AlertFilter) ([]domain.SecurityAlert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.SecurityAlert, 0, len(m.items))
	for _, a := range m.items {
		out = append(out, a)
	}
	return out, nil
}

func (m *revealMemAlertStore) GetByID(_ context.Context, id string) (*domain.SecurityAlert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.items[id]
	if !ok {
		return nil, domain.ErrAlertNotFound
	}
	return &a, nil
}

type memAuditStore struct {
	mu        sync.Mutex
	events    []domain.AuditEvent
	recordErr error
	queryErr  error
}

func (s *memAuditStore) Record(_ context.Context, ev domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recordErr != nil {
		return s.recordErr
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *memAuditStore) Query(_ context.Context, _ domain.AuditFilter) ([]domain.AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.queryErr != nil {
		return nil, s.queryErr
	}
	return append([]domain.AuditEvent(nil), s.events...), nil
}

func TestInspectRequestPopulatesOrderedUniqueRawSecret(t *testing.T) {
	rules := []domain.RegexRule{
		{ID: "OPENAI_KEY", Pattern: `sk-[A-Za-z0-9]{12,}`, Action: domain.RuleActionReplace, Replacement: "[REMOVED]"},
	}
	pol, err := domain.NewPolicy("v1", domain.PolicyModeAlertOnly, []string{"api.openai.com"}, nil, rules)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	disp := &stubDispatcher{accept: true}
	uc := NewInspectRequestUseCase(&stubPolicyRepo{policy: pol}, disp, stubIdentity{user: `CORP\ana`, host: "WKS-09"})

	dec := uc.Execute(domain.InspectionRequest{
		Host:       "api.openai.com",
		Method:     "POST",
		URL:        "https://api.openai.com/chat?k=sk-first12345678",
		BodySample: []byte("second sk-second1234567 and dup sk-first12345678"),
	})

	if dec.Action != domain.DecisionReplace {
		t.Fatalf("Action = %s, want replace", dec.Action)
	}
	if len(disp.alerts) != 1 {
		t.Fatalf("expected 1 enqueued alert, got %d", len(disp.alerts))
	}
	got := disp.alerts[0]
	if got.Action != domain.DecisionReplace {
		t.Fatalf("alert Action = %s, want replace", got.Action)
	}
	if got.RawSecret != "sk-first12345678\nsk-second1234567" {
		t.Fatalf("alert RawSecret = %q", got.RawSecret)
	}
	if got.MaskedSnippet != "sk-f************" {
		t.Fatalf("alert MaskedSnippet = %q", got.MaskedSnippet)
	}
}

func TestRevealAlertAuditedAndFailClosed(t *testing.T) {
	withSecret := domain.SecurityAlert{
		ID:            "evt-secret-1",
		Timestamp:     time.Now().UTC(),
		Username:      `CORP\alice`,
		Hostname:      "WKS-01",
		URL:           "https://api.openai.com/v1/chat",
		PolicyVersion: "v1",
		RuleIDs:       []string{"OPENAI_KEY"},
		Action:        domain.DecisionReplace,
		MaskedSnippet: "sk-p************",
		RawSecret:     "sk-projSecret123456",
	}
	legacy := withSecret
	legacy.ID = "evt-legacy-1"
	legacy.RawSecret = ""

	store := newRevealMemAlertStore(withSecret, legacy)
	ctx := context.Background()

	t.Run("happy path records reveal_secret and returns cleartext", func(t *testing.T) {
		auditStore := &memAuditStore{}
		uc := NewIngestAlertUseCase(store, nil, 0, nil).WithAudit(NewAuditUseCase(auditStore))

		got, err := uc.RevealAlert(ctx, "c2-admin", withSecret.ID)
		if err != nil {
			t.Fatalf("RevealAlert error: %v", err)
		}
		if got.RawSecret != withSecret.RawSecret {
			t.Fatalf("RawSecret = %q, want %q", got.RawSecret, withSecret.RawSecret)
		}
		if len(auditStore.events) != 1 || auditStore.events[0].Action != domain.AuditRevealSecret || auditStore.events[0].TargetID != withSecret.ID {
			t.Fatalf("unexpected audit events: %+v", auditStore.events)
		}
	})

	t.Run("missing alert returns ErrAlertNotFound without audit", func(t *testing.T) {
		auditStore := &memAuditStore{}
		uc := NewIngestAlertUseCase(store, nil, 0, nil).WithAudit(NewAuditUseCase(auditStore))

		if _, err := uc.RevealAlert(ctx, "c2-admin", "evt-missing"); !errors.Is(err, domain.ErrAlertNotFound) {
			t.Fatalf("err = %v, want ErrAlertNotFound", err)
		}
		if len(auditStore.events) != 0 {
			t.Fatalf("expected 0 audit events, got %d", len(auditStore.events))
		}
	})

	t.Run("legacy alert without raw_secret returns ErrRawSecretUnavailable without audit", func(t *testing.T) {
		auditStore := &memAuditStore{}
		uc := NewIngestAlertUseCase(store, nil, 0, nil).WithAudit(NewAuditUseCase(auditStore))

		if _, err := uc.RevealAlert(ctx, "c2-admin", legacy.ID); !errors.Is(err, ErrRawSecretUnavailable) {
			t.Fatalf("err = %v, want ErrRawSecretUnavailable", err)
		}
		if len(auditStore.events) != 0 {
			t.Fatalf("expected 0 audit events, got %d", len(auditStore.events))
		}
	})

	t.Run("fails closed when audit store fails or is nil", func(t *testing.T) {
		boom := errors.New("db write error")
		failingAudit := &memAuditStore{recordErr: boom}
		ucFail := NewIngestAlertUseCase(store, nil, 0, nil).WithAudit(NewAuditUseCase(failingAudit))

		got, err := ucFail.RevealAlert(ctx, "c2-admin", withSecret.ID)
		if !errors.Is(err, boom) || got != nil {
			t.Fatalf("expected fail-closed error wrapping boom and nil alert, got (%+v, %v)", got, err)
		}

		ucNil := NewIngestAlertUseCase(store, nil, 0, nil)
		gotNil, errNil := ucNil.RevealAlert(ctx, "c2-admin", withSecret.ID)
		if !errors.Is(errNil, ErrAuditUnavailable) || gotNil != nil {
			t.Fatalf("expected ErrAuditUnavailable and nil alert, got (%+v, %v)", gotNil, errNil)
		}
	})
}

func TestExportAlertsAuditedAndFailClosed(t *testing.T) {
	store := newRevealMemAlertStore(domain.SecurityAlert{
		ID:            "evt-1",
		Timestamp:     time.Now().UTC(),
		Username:      `CORP\bob`,
		Hostname:      "WKS-02",
		URL:           "https://pastebin.com/raw",
		PolicyVersion: "v1",
		RuleIDs:       []string{"AWS_KEY"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
		RawSecret:     "AKIAIOSFODNN7EXAMPLE",
	})
	ctx := context.Background()

	t.Run("exports csv and json recording normalized filters in audit", func(t *testing.T) {
		auditStore := &memAuditStore{}
		uc := NewIngestAlertUseCase(store, nil, 0, nil).WithAudit(NewAuditUseCase(auditStore))

		items, err := uc.ExportAlerts(ctx, "c2-admin", domain.AlertFilter{Hostname: "WKS-02"}, "csv")
		if err != nil || len(items) != 1 || items[0].RawSecret != "AKIAIOSFODNN7EXAMPLE" {
			t.Fatalf("ExportAlerts csv = (%+v, %v)", items, err)
		}
		ev := auditStore.events[0]
		if ev.Action != domain.AuditExportAlerts || ev.Details["format"] != "csv" || ev.Details["count"] != 1 {
			t.Fatalf("unexpected export audit details: %+v", ev)
		}
		filters, _ := ev.Details["filters"].(map[string]any)
		if filters["limit"] != 50 || filters["hostname"] != "WKS-02" {
			t.Fatalf("expected normalized limit=50 in audit filters, got %+v", filters)
		}

		if _, err := uc.ExportAlerts(ctx, "c2-admin", domain.AlertFilter{Limit: 900}, ""); err != nil {
			t.Fatalf("ExportAlerts default format error: %v", err)
		}
		ev2 := auditStore.events[1]
		f2, _ := ev2.Details["filters"].(map[string]any)
		if ev2.Details["format"] != "json" || f2["limit"] != 500 {
			t.Fatalf("unexpected default export audit details: %+v", ev2)
		}
	})

	t.Run("rejects invalid export format without auditing", func(t *testing.T) {
		auditStore := &memAuditStore{}
		uc := NewIngestAlertUseCase(store, nil, 0, nil).WithAudit(NewAuditUseCase(auditStore))

		if _, err := uc.ExportAlerts(ctx, "c2-admin", domain.AlertFilter{}, "xml"); !errors.Is(err, ErrInvalidExportFormat) {
			t.Fatalf("err = %v, want ErrInvalidExportFormat", err)
		}
		if len(auditStore.events) != 0 {
			t.Fatalf("expected 0 audit events, got %d", len(auditStore.events))
		}
	})

	t.Run("fails closed when audit fails or store is nil", func(t *testing.T) {
		boom := errors.New("audit down")
		ucFail := NewIngestAlertUseCase(store, nil, 0, nil).WithAudit(NewAuditUseCase(&memAuditStore{recordErr: boom}))
		items, err := ucFail.ExportAlerts(ctx, "c2-admin", domain.AlertFilter{}, "json")
		if !errors.Is(err, boom) || items != nil {
			t.Fatalf("expected fail-closed error and nil slice, got (%+v, %v)", items, err)
		}

		auditNil := NewAuditUseCase(nil)
		if err := auditNil.Record(ctx, "c2-admin", domain.AuditRevealSecret, domain.AuditTargetAlert, "evt-1", nil); !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("AuditUseCase.Record nil store = %v, want ErrAuditUnavailable", err)
		}
		if _, err := auditNil.Query(ctx, domain.AuditFilter{}); !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("AuditUseCase.Query nil store = %v, want ErrAuditUnavailable", err)
		}
	})
}

func TestIngestAndGetByIDPromptContextValidation(t *testing.T) {
	store := newRevealMemAlertStore()
	uc := NewIngestAlertUseCase(store, nil, 0, nil)
	ctx := context.Background()

	valid := domain.SecurityAlert{
		ID:               "evt-ctx-ok",
		Timestamp:        time.Now().UTC(),
		Username:         `CORP\alice`,
		Hostname:         "WKS-01",
		URL:              "https://api.openai.com/chat",
		PolicyVersion:    "v1",
		RuleIDs:          []string{"OPENAI_KEY"},
		Action:           domain.DecisionReplace,
		MaskedSnippet:    "sk-p************",
		SanitizedContext: "prompt com [CREDENCIAL_REMOVIDA]",
		ContextTruncated: true,
	}
	inserted, err := uc.Ingest(ctx, valid)
	if err != nil || !inserted {
		t.Fatalf("Ingest valid = (%v, %v), want (true, nil)", inserted, err)
	}

	got, err := uc.GetByID(ctx, valid.ID)
	if err != nil {
		t.Fatalf("GetByID error: %v", err)
	}
	if got.SanitizedContext != valid.SanitizedContext || !got.ContextTruncated {
		t.Fatalf("GetByID = %+v", got)
	}
	if _, err := uc.GetByID(ctx, "evt-not-found"); !errors.Is(err, domain.ErrAlertNotFound) {
		t.Fatalf("GetByID missing = %v, want ErrAlertNotFound", err)
	}

	oversized := valid
	oversized.ID = "evt-ctx-huge"
	oversized.SanitizedContext = string(make([]byte, domain.MaxAllowedContextBytes+1))
	if _, err := uc.Ingest(ctx, oversized); !errors.Is(err, ErrInvalidAlert) {
		t.Fatalf("Ingest oversized context = %v, want ErrInvalidAlert", err)
	}
}
