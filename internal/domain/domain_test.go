package domain

import (
	"errors"
	"testing"
)

func TestNewPolicyValidation(t *testing.T) {
	validRule := RegexRule{
		ID:      "AWS_KEY",
		Pattern: `AKIA[0-9A-Z]{16}`,
		Action:  RuleActionBlock,
	}

	tests := []struct {
		name    string
		version string
		mode    PolicyMode
		rules   []RegexRule
		wantErr error
	}{
		{
			name:    "valid policy",
			version: "v1",
			mode:    PolicyModeBlock,
			rules:   []RegexRule{validRule},
			wantErr: nil,
		},
		{
			name:    "empty version rejected",
			version: "   ",
			mode:    PolicyModeBlock,
			rules:   []RegexRule{validRule},
			wantErr: ErrEmptyPolicyVersion,
		},
		{
			name:    "invalid mode rejected",
			version: "v1",
			mode:    PolicyMode("invalid"),
			rules:   []RegexRule{validRule},
			wantErr: ErrInvalidPolicyMode,
		},
		{
			name:    "invalid regex rejected atomically",
			version: "v1",
			mode:    PolicyModeBlock,
			rules: []RegexRule{
				validRule,
				{ID: "BROKEN", Pattern: "[unclosed(", Action: RuleActionBlock},
			},
			wantErr: ErrInvalidRuleRegex,
		},
		{
			name:    "duplicate rule id rejected",
			version: "v1",
			mode:    PolicyModeBlock,
			rules: []RegexRule{
				validRule,
				{ID: "AWS_KEY", Pattern: "secret", Action: RuleActionAlertOnly},
			},
			wantErr: ErrDuplicateRuleID,
		},
		{
			name:    "invalid rule action rejected",
			version: "v1",
			mode:    PolicyModeBlock,
			rules: []RegexRule{
				{ID: "R1", Pattern: "abc", Action: RuleAction("drop")},
			},
			wantErr: ErrInvalidRuleAction,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewPolicy(tc.version, tc.mode, nil, nil, tc.rules)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error wrapping %v, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p == nil || len(p.RegexRules) != len(tc.rules) {
				t.Fatalf("unexpected policy result: %+v", p)
			}
		})
	}
}

func TestPolicyDecideDomain(t *testing.T) {
	tests := []struct {
		name      string
		monitored []string
		bypass    []string
		host      string
		want      DomainDecision
	}{
		{
			name:      "bypass beats exact monitored domain",
			monitored: []string{"update.microsoft.com", "pastebin.com"},
			bypass:    []string{"update.microsoft.com"},
			host:      "UPDATE.MICROSOFT.COM:443",
			want:      DomainBypassTLS,
		},
		{
			name:      "bypass wildcard beats monitored wildcard",
			monitored: []string{"*.banco.com.br"},
			bypass:    []string{"*.banco.com.br"},
			host:      "api.banco.com.br:443",
			want:      DomainBypassTLS,
		},
		{
			name:      "wildcard matches nested subdomain",
			monitored: []string{"*.transfer.sh"},
			bypass:    nil,
			host:      "a.b.transfer.sh:443",
			want:      DomainInspect,
		},
		{
			name:      "wildcard does not false-match suffix without dot",
			monitored: []string{"*.transfer.sh"},
			bypass:    nil,
			host:      "badtransfer.sh:443",
			want:      DomainPassThrough,
		},
		{
			name:      "empty monitored inspects all non-bypass",
			monitored: nil,
			bypass:    []string{"update.microsoft.com"},
			host:      "any.example.org:443",
			want:      DomainInspect,
		},
		{
			name:      "empty monitored still respects bypass",
			monitored: nil,
			bypass:    []string{"update.microsoft.com"},
			host:      "update.microsoft.com",
			want:      DomainBypassTLS,
		},
		{
			name:      "non-monitored domain passes through",
			monitored: []string{"pastebin.com"},
			bypass:    []string{"update.microsoft.com"},
			host:      "example.com:443",
			want:      DomainPassThrough,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewPolicy("v1", PolicyModeBlock, tc.monitored, tc.bypass, nil)
			if err != nil {
				t.Fatalf("unexpected NewPolicy error: %v", err)
			}
			got := p.DecideDomain(tc.host)
			if got != tc.want {
				t.Fatalf("DecideDomain(%q) = %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

func TestMaskSecretAndURL(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "", want: "****"},
		{input: "a", want: "****"},
		{input: "1234", want: "****"},
		{input: "12345", want: "1234*"},
		{input: "AKIAIOSFODNN7EXAMPLE", want: "AKIA****************"},
		{input: "açãoSecreta", want: "ação*******"},
	}

	for _, tc := range tests {
		if got := MaskSecret(tc.input); got != tc.want {
			t.Errorf("MaskSecret(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}

	rawURL := "https://pastebin.com/post?token=AKIAIOSFODNN7EXAMPLE&ok=1"
	wantURL := "https://pastebin.com/post?token=AKIA****************&ok=1"
	if got := MaskURL(rawURL, []string{"AKIAIOSFODNN7EXAMPLE"}); got != wantURL {
		t.Fatalf("MaskURL() = %q, want %q", got, wantURL)
	}
}

func TestPolicyEvaluateConflictAndLocations(t *testing.T) {
	rules := []RegexRule{
		{ID: "SOFT_PASS", Pattern: `MinhaEmpresa@[0-9]{4}`, Action: RuleActionAlertOnly},
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: RuleActionBlock},
	}

	policyBlock, err := NewPolicy("v1", PolicyModeBlock, []string{"pastebin.com"}, nil, rules)
	if err != nil {
		t.Fatalf("NewPolicy failed: %v", err)
	}

	t.Run("block overrides alert_only when both match", func(t *testing.T) {
		dec := policyBlock.Evaluate(InspectionRequest{
			Host:       "pastebin.com:443",
			Method:     "POST",
			URL:        "https://pastebin.com/api?k=AKIAIOSFODNN7EXAMPLE",
			Headers:    map[string][]string{"X-Note": {"MinhaEmpresa@2026"}},
			BodySample: []byte("plain body"),
		})
		if dec.Action != DecisionBlock {
			t.Fatalf("Action = %s, want %s", dec.Action, DecisionBlock)
		}
		if dec.PrimaryRuleID != "AWS_KEY" {
			t.Fatalf("PrimaryRuleID = %q, want AWS_KEY", dec.PrimaryRuleID)
		}
		if dec.MaskedURL != "https://pastebin.com/api?k=AKIA****************" {
			t.Fatalf("MaskedURL = %q", dec.MaskedURL)
		}
		if len(dec.UniqueRuleIDs()) != 2 {
			t.Fatalf("expected 2 unique rule IDs, got %v", dec.UniqueRuleIDs())
		}
	})

	t.Run("header and body matches trigger alert_only", func(t *testing.T) {
		dec := policyBlock.Evaluate(InspectionRequest{
			Host:       "pastebin.com",
			Method:     "POST",
			URL:        "https://pastebin.com/api",
			BodySample: []byte("pass=MinhaEmpresa@2026"),
		})
		if dec.Action != DecisionAlertOnly {
			t.Fatalf("Action = %s, want %s", dec.Action, DecisionAlertOnly)
		}
		if dec.PrimarySnippet() != "Minh*************" {
			t.Fatalf("PrimarySnippet = %q, want Minh*************", dec.PrimarySnippet())
		}
	})

	t.Run("global policy mode alert_only downgrades block rules", func(t *testing.T) {
		policyAudit, err := NewPolicy("v2", PolicyModeAlertOnly, []string{"pastebin.com"}, nil, rules)
		if err != nil {
			t.Fatalf("NewPolicy failed: %v", err)
		}
		dec := policyAudit.Evaluate(InspectionRequest{
			Host:       "pastebin.com",
			Method:     "POST",
			URL:        "https://pastebin.com/api",
			BodySample: []byte("secret=AKIAIOSFODNN7EXAMPLE"),
		})
		if dec.Action != DecisionAlertOnly {
			t.Fatalf("Action = %s, want %s under alert_only policy mode", dec.Action, DecisionAlertOnly)
		}
	})

	t.Run("passthrough host skips regex evaluation", func(t *testing.T) {
		dec := policyBlock.Evaluate(InspectionRequest{
			Host:       "safe.example.com",
			Method:     "POST",
			URL:        "https://safe.example.com",
			BodySample: []byte("AKIAIOSFODNN7EXAMPLE"),
		})
		if dec.Action != DecisionAllow {
			t.Fatalf("Action = %s, want %s", dec.Action, DecisionAllow)
		}
	})
}
