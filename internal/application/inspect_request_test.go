package application

import (
	"testing"

	"github.com/Fet0b/oni/internal/domain"
)

type stubPolicyRepo struct {
	policy *domain.Policy
}

func (s *stubPolicyRepo) GetActive() *domain.Policy   { return s.policy }
func (s *stubPolicyRepo) Save(p *domain.Policy) error { s.policy = p; return nil }

type stubDispatcher struct {
	accept bool
	alerts []domain.SecurityAlert
}

func (d *stubDispatcher) Enqueue(alert domain.SecurityAlert) bool {
	if !d.accept {
		return false
	}
	d.alerts = append(d.alerts, alert)
	return true
}

type stubIdentity struct {
	user string
	host string
}

func (i stubIdentity) CurrentUser() string { return i.user }
func (i stubIdentity) Hostname() string    { return i.host }

func TestInspectRequestUseCase(t *testing.T) {
	rules := []domain.RegexRule{
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock},
		{ID: "CORP_PASS", Pattern: `MinhaEmpresa@[0-9]{4}`, Action: domain.RuleActionAlertOnly},
	}
	policy, err := domain.NewPolicy("2026-12-06-v1", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, rules)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}

	tests := []struct {
		name           string
		policy         *domain.Policy
		acceptQueue    bool
		req            domain.InspectionRequest
		wantAction     domain.DecisionAction
		wantAlertCount int
		wantSnippet    string
		wantMaskedURL  string
	}{
		{
			name:        "nil policy fails open as allow",
			policy:      nil,
			acceptQueue: true,
			req: domain.InspectionRequest{
				Host:       "pastebin.com",
				URL:        "https://pastebin.com",
				BodySample: []byte("AKIAIOSFODNN7EXAMPLE"),
			},
			wantAction:     domain.DecisionAllow,
			wantAlertCount: 0,
		},
		{
			name:        "block rule masks snippet and URL in enqueued alert",
			policy:      policy,
			acceptQueue: true,
			req: domain.InspectionRequest{
				Host:       "pastebin.com:443",
				Method:     "POST",
				URL:        "https://pastebin.com/api?k=AKIAIOSFODNN7EXAMPLE",
				BodySample: []byte("ok"),
			},
			wantAction:     domain.DecisionBlock,
			wantAlertCount: 1,
			wantSnippet:    "AKIA****************",
			wantMaskedURL:  "https://pastebin.com/api?k=AKIA****************",
		},
		{
			name:        "alert_only rule enqueues masked alert and allows traffic",
			policy:      policy,
			acceptQueue: true,
			req: domain.InspectionRequest{
				Host:       "pastebin.com",
				Method:     "POST",
				URL:        "https://pastebin.com/post",
				BodySample: []byte("pass=MinhaEmpresa@2026"),
			},
			wantAction:     domain.DecisionAlertOnly,
			wantAlertCount: 1,
			wantSnippet:    "Minh*************",
			wantMaskedURL:  "https://pastebin.com/post",
		},
		{
			name:        "full telemetry queue never blocks data plane decision",
			policy:      policy,
			acceptQueue: false,
			req: domain.InspectionRequest{
				Host:       "pastebin.com",
				Method:     "POST",
				URL:        "https://pastebin.com/post",
				BodySample: []byte("AKIAIOSFODNN7EXAMPLE"),
			},
			wantAction:     domain.DecisionBlock,
			wantAlertCount: 0,
		},
		{
			name:        "passthrough host generates no alert",
			policy:      policy,
			acceptQueue: true,
			req: domain.InspectionRequest{
				Host:       "intranet.local",
				URL:        "https://intranet.local",
				BodySample: []byte("AKIAIOSFODNN7EXAMPLE"),
			},
			wantAction:     domain.DecisionAllow,
			wantAlertCount: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			disp := &stubDispatcher{accept: tc.acceptQueue}
			uc := NewInspectRequestUseCase(
				&stubPolicyRepo{policy: tc.policy},
				disp,
				stubIdentity{user: `CORP\joao.silva`, host: "WKS-FIN-042"},
			)

			dec := uc.Execute(tc.req)
			if dec.Action != tc.wantAction {
				t.Fatalf("Action = %s, want %s", dec.Action, tc.wantAction)
			}
			if len(disp.alerts) != tc.wantAlertCount {
				t.Fatalf("alerts len = %d, want %d", len(disp.alerts), tc.wantAlertCount)
			}
			if tc.wantAlertCount > 0 {
				a := disp.alerts[0]
				if a.Username != `CORP\joao.silva` || a.Hostname != "WKS-FIN-042" {
					t.Fatalf("identity mismatch: %+v", a)
				}
				if a.MaskedSnippet != tc.wantSnippet {
					t.Fatalf("MaskedSnippet = %q, want %q", a.MaskedSnippet, tc.wantSnippet)
				}
				if a.URL != tc.wantMaskedURL {
					t.Fatalf("Alert URL = %q, want %q", a.URL, tc.wantMaskedURL)
				}
			}
		})
	}
}

func TestInspectRequestPropagatesSanitizedContext(t *testing.T) {
	rules := []domain.RegexRule{
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock},
	}
	pol, err := domain.NewPolicy("v1", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, rules)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if err := pol.ConfigureContext(nil, 256); err != nil {
		t.Fatalf("ConfigureContext: %v", err)
	}

	disp := &stubDispatcher{accept: true}
	uc := NewInspectRequestUseCase(&stubPolicyRepo{policy: pol}, disp, stubIdentity{user: `CORP\ana`, host: "WKS-10"})

	longPrefix := ""
	for i := 0; i < 30; i++ {
		longPrefix += "0123456789"
	}
	dec := uc.Execute(domain.InspectionRequest{
		Host:        "pastebin.com",
		Method:      "POST",
		URL:         "https://pastebin.com/raw",
		BodySample:  []byte(longPrefix + " AKIAIOSFODNN7EXAMPLE"),
		BodyTextual: true,
	})
	if dec.Action != domain.DecisionBlock {
		t.Fatalf("Action = %s, want block", dec.Action)
	}
	if len(disp.alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(disp.alerts))
	}
	alert := disp.alerts[0]
	if alert.SanitizedContext == "" || !alert.ContextTruncated {
		t.Fatalf("expected populated truncated SanitizedContext, got (%q, truncated=%v)", alert.SanitizedContext, alert.ContextTruncated)
	}
	if alert.SanitizedContext != dec.SanitizedContext {
		t.Fatalf("alert.SanitizedContext != dec.SanitizedContext")
	}
}
