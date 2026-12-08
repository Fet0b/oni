package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestReplaceRuleValidation(t *testing.T) {
	tests := []struct {
		name        string
		id          string
		pattern     string
		action      RuleAction
		replacement string
		wantErr     error
	}{
		{
			name:        "valid replace rule",
			id:          "OPENAI_KEY",
			pattern:     `sk-[A-Za-z0-9]{20,}`,
			action:      RuleActionReplace,
			replacement: "[CREDENCIAL_REMOVIDA]",
			wantErr:     nil,
		},
		{
			name:        "empty replacement rejected",
			id:          "OPENAI_KEY",
			pattern:     `sk-[A-Za-z0-9]{20,}`,
			action:      RuleActionReplace,
			replacement: "",
			wantErr:     ErrEmptyRuleReplacement,
		},
		{
			name:        "whitespace-only replacement rejected",
			id:          "OPENAI_KEY",
			pattern:     `sk-[A-Za-z0-9]{20,}`,
			action:      RuleActionReplace,
			replacement: "   \t\n ",
			wantErr:     ErrEmptyRuleReplacement,
		},
		{
			name:        "invalid action rejected",
			id:          "BAD_ACT",
			pattern:     `abc`,
			action:      RuleAction("redact"),
			replacement: "[X]",
			wantErr:     ErrInvalidRuleAction,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule := RegexRule{
				ID:          tc.id,
				Pattern:     tc.pattern,
				Action:      tc.action,
				Replacement: tc.replacement,
			}
			_, err := NewPolicy("v1", PolicyModeBlock, nil, nil, []RegexRule{rule})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("NewPolicy error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			r2, err := NewReplaceRule(tc.id, tc.pattern, tc.replacement)
			if err != nil {
				t.Fatalf("NewReplaceRule error: %v", err)
			}
			if r2.Action != RuleActionReplace || r2.Replacement != tc.replacement {
				t.Fatalf("unexpected replace rule: %+v", r2)
			}
		})
	}
}

func TestPolicyEvaluateReplacePrecedenceAndOrder(t *testing.T) {
	openaiRule := RegexRule{
		ID:          "OPENAI_KEY",
		Pattern:     `sk-[A-Za-z0-9]{12,}`,
		Action:      RuleActionReplace,
		Replacement: "[OPENAI_REMOVIDA]",
	}
	githubRule := RegexRule{
		ID:          "GITHUB_PAT",
		Pattern:     `ghp_[A-Za-z0-9]{12,}`,
		Action:      RuleActionReplace,
		Replacement: "[GH_REMOVIDO]",
	}
	awsRule := RegexRule{
		ID:      "AWS_KEY",
		Pattern: `AKIA[0-9A-Z]{16}`,
		Action:  RuleActionBlock,
	}
	softRule := RegexRule{
		ID:      "CORP_PASS",
		Pattern: `MinhaEmpresa@[0-9]{4}`,
		Action:  RuleActionAlertOnly,
	}

	polBlock, err := NewPolicy(
		"v-block",
		PolicyModeBlock,
		[]string{"api.openai.com", "chat.example.com"},
		[]string{"bypass.example.com"},
		[]RegexRule{softRule, openaiRule, githubRule, awsRule},
	)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}

	polAudit, err := NewPolicy(
		"v-audit",
		PolicyModeAlertOnly,
		[]string{"api.openai.com", "chat.example.com"},
		[]string{"bypass.example.com"},
		[]RegexRule{softRule, openaiRule, githubRule, awsRule},
	)
	if err != nil {
		t.Fatalf("NewPolicy audit error: %v", err)
	}

	t.Run("precedence block > replace > alert_only in block mode", func(t *testing.T) {
		dec := polBlock.Evaluate(InspectionRequest{
			Host:       "chat.example.com",
			Method:     "POST",
			URL:        "https://chat.example.com/v1/chat",
			BodySample: []byte("pass MinhaEmpresa@2026 token sk-projToken123456 aws AKIAIOSFODNN7EXAMPLE"),
		})
		if dec.Action != DecisionBlock {
			t.Fatalf("Action = %s, want %s", dec.Action, DecisionBlock)
		}
		if dec.PrimaryRuleID != "AWS_KEY" {
			t.Fatalf("PrimaryRuleID = %q, want AWS_KEY", dec.PrimaryRuleID)
		}
		if dec.BodyModified {
			t.Fatalf("blocked request must not mark BodyModified=true")
		}
	})

	t.Run("global alert_only downgrades block but keeps replace active", func(t *testing.T) {
		dec := polAudit.Evaluate(InspectionRequest{
			Host:       "chat.example.com",
			Method:     "POST",
			URL:        "https://chat.example.com/v1/chat",
			BodySample: []byte("aws AKIAIOSFODNN7EXAMPLE and openai sk-projToken123456"),
		})
		if dec.Action != DecisionReplace {
			t.Fatalf("Action = %s, want %s (replace stays active in alert_only mode)", dec.Action, DecisionReplace)
		}
		if dec.PrimaryRuleID != "OPENAI_KEY" {
			t.Fatalf("PrimaryRuleID = %q, want OPENAI_KEY", dec.PrimaryRuleID)
		}
		wantBody := "aws AKIAIOSFODNN7EXAMPLE and openai [OPENAI_REMOVIDA]"
		if !dec.BodyModified || string(dec.ReplacedBody) != wantBody {
			t.Fatalf("ReplacedBody = (%v, %q), want (true, %q)", dec.BodyModified, string(dec.ReplacedBody), wantBody)
		}
	})

	t.Run("bypass_tls_domains overrides replace completely", func(t *testing.T) {
		dec := polBlock.Evaluate(InspectionRequest{
			Host:       "bypass.example.com:443",
			Method:     "POST",
			URL:        "https://bypass.example.com/upload?k=sk-projToken123456",
			BodySample: []byte("token=sk-projToken123456"),
		})
		if dec.Action != DecisionAllow {
			t.Fatalf("Action = %s, want %s", dec.Action, DecisionAllow)
		}
		if dec.BodyModified || dec.ReplacedBody != nil || dec.ReplacedURL != "" {
			t.Fatalf("bypass request must not modify body or URL: %+v", dec)
		}
	})

	t.Run("preserves strict in-place order across multiple rules and occurrences", func(t *testing.T) {
		input := "Primeiro sk-alpha1234567890, depois ghp_beta1234567890, e enfim sk-gamma1234567890!"
		dec := polBlock.Evaluate(InspectionRequest{
			Host:       "api.openai.com",
			Method:     "POST",
			URL:        "https://api.openai.com/v1/completions",
			BodySample: []byte(input),
		})
		if dec.Action != DecisionReplace {
			t.Fatalf("Action = %s, want %s", dec.Action, DecisionReplace)
		}
		want := "Primeiro [OPENAI_REMOVIDA], depois [GH_REMOVIDO], e enfim [OPENAI_REMOVIDA]!"
		if !dec.BodyModified || string(dec.ReplacedBody) != want {
			t.Fatalf("ReplacedBody = %q, want %q", string(dec.ReplacedBody), want)
		}
	})

	t.Run("literal replacement ignores regex backreferences and escapes JSON/URL safely", func(t *testing.T) {
		specialRule := RegexRule{
			ID:          "SPECIAL",
			Pattern:     `tok_[0-9]{6}`,
			Action:      RuleActionReplace,
			Replacement: `$1 "ok" & a=b\nline`,
		}
		p, err := NewPolicy("v-special", PolicyModeBlock, []string{"ai.example.com"}, nil, []RegexRule{specialRule})
		if err != nil {
			t.Fatalf("NewPolicy error: %v", err)
		}

		decJSON := p.Evaluate(InspectionRequest{
			Host:       "ai.example.com",
			Method:     "POST",
			URL:        "https://ai.example.com/api?q=tok_111111",
			BodySample: []byte(`{"prompt":"use tok_222222 now"}`),
			BodyIsJSON: true,
		})
		if decJSON.Action != DecisionReplace || !decJSON.BodyModified {
			t.Fatalf("expected replace decision for JSON, got %+v", decJSON)
		}
		wantJSON := `{"prompt":"use $1 \"ok\" & a=b\\nline now"}`
		if string(decJSON.ReplacedBody) != wantJSON {
			t.Fatalf("ReplacedBody JSON = %q, want %q", string(decJSON.ReplacedBody), wantJSON)
		}
		if strings.Contains(decJSON.ReplacedURL, "& a=b") {
			t.Fatalf("ReplacedURL did not escape query delimiters: %q", decJSON.ReplacedURL)
		}
		if !strings.Contains(decJSON.ReplacedURL, "%26") || !strings.Contains(decJSON.ReplacedURL, "%3D") {
			t.Fatalf("ReplacedURL missing %%26/%%3D escaping: %q", decJSON.ReplacedURL)
		}
	})

	t.Run("captures unique raw secrets in exact appearance order across URL, headers and body", func(t *testing.T) {
		dec := polBlock.Evaluate(InspectionRequest{
			Host:   "chat.example.com",
			Method: "POST",
			URL:    "https://chat.example.com/post?k=sk-urlSecret1234",
			Headers: map[string][]string{
				"X-Custom": {"hdr ghp_headerSecret1234"},
			},
			BodySample: []byte("body1 sk-bodyFirst1234 dup sk-urlSecret1234 body2 ghp_bodySecond1234"),
		})
		if dec.Action != DecisionReplace {
			t.Fatalf("Action = %s, want %s", dec.Action, DecisionReplace)
		}
		got := dec.CapturedSecrets()
		want := []string{
			"sk-urlSecret1234",
			"ghp_headerSecret1234",
			"sk-bodyFirst1234",
			"ghp_bodySecond1234",
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("CapturedSecrets = %v, want %v", got, want)
		}
		for _, m := range dec.MatchedRules {
			if m.RuleID == "OPENAI_KEY" && m.Location == LocationBody {
				if m.RawSecret != "sk-bodyFirst1234\nsk-urlSecret1234" {
					t.Fatalf("body RuleMatch.RawSecret = %q", m.RawSecret)
				}
			}
		}
	})
}

func TestAuditEventAndFilterValidation(t *testing.T) {
	now := time.Date(2026, 12, 8, 11, 0, 0, 0, time.FixedZone("BRT", -3*3600))

	t.Run("valid AuditEvent converts to UTC and normalizes nil details", func(t *testing.T) {
		ev, err := NewAuditEvent("aud-1", "c2-admin", AuditRevealSecret, AuditTargetAlert, "evt-1", nil, now)
		if err != nil {
			t.Fatalf("NewAuditEvent error: %v", err)
		}
		if ev.OccurredAt.Location() != time.UTC || ev.Details == nil {
			t.Fatalf("unexpected AuditEvent normalization: %+v", ev)
		}
	})

	invalidEvents := []struct {
		name       string
		actor      string
		action     AuditAction
		targetType string
		targetID   string
		wantErr    error
	}{
		{"invalid action", "c2-admin", AuditAction("delete_all"), AuditTargetAlert, "evt-1", ErrInvalidAuditAction},
		{"empty actor", "  ", AuditRevealSecret, AuditTargetAlert, "evt-1", ErrEmptyAuditActor},
		{"empty target type", "c2-admin", AuditExportAlerts, " ", "query", ErrEmptyAuditTarget},
		{"empty target id", "c2-admin", AuditPublishPolicy, AuditTargetPolicy, "", ErrEmptyAuditTarget},
	}
	for _, tc := range invalidEvents {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewAuditEvent("aud-x", tc.actor, tc.action, tc.targetType, tc.targetID, nil, now)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("NewAuditEvent error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("AuditFilter Normalize", func(t *testing.T) {
		f, err := (AuditFilter{TargetType: " alert ", TargetID: " evt-1 ", Limit: 0}).Normalize()
		if err != nil || f.Limit != DefaultAuditLimit || f.TargetType != "alert" || f.TargetID != "evt-1" {
			t.Fatalf("Normalize default = (%+v, %v)", f, err)
		}
		fMax, err := (AuditFilter{Action: AuditPublishPolicy, Limit: 9999}).Normalize()
		if err != nil || fMax.Limit != MaxAuditLimit {
			t.Fatalf("Normalize max = (%+v, %v)", fMax, err)
		}
		if _, err := (AuditFilter{Action: AuditAction("bad")}).Normalize(); !errors.Is(err, ErrInvalidAuditAction) {
			t.Fatalf("expected ErrInvalidAuditAction, got %v", err)
		}
	})
}

func TestEvaluateSanitizedContextUS1(t *testing.T) {
	rules := []RegexRule{
		{ID: "OPENAI_KEY", Pattern: `sk-[A-Za-z0-9]{12,}`, Action: RuleActionReplace, Replacement: "[CREDENCIAL_REMOVIDA]"},
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: RuleActionBlock},
		{ID: "CORP_TAG", Pattern: `CORP-[0-9]{6}`, Action: RuleActionAlertOnly},
	}
	pol, err := NewPolicy("v1", PolicyModeBlock, []string{"api.openai.com"}, []string{"banco.com.br"}, rules)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	tests := []struct {
		name             string
		req              InspectionRequest
		wantAction       DecisionAction
		wantHasContext   bool
		wantContains     []string
		wantNotContains  []string
		wantContextTrunc bool
	}{
		{
			name: "block rule captures sanitized context with 4-char prefix mask",
			req: InspectionRequest{
				Host:        "api.openai.com",
				Method:      "POST",
				URL:         "https://api.openai.com/v1/chat",
				BodySample:  []byte(`{"prompt":"Deploy com AKIAIOSFODNN7EXAMPLE agora"}`),
				BodyTextual: true,
			},
			wantAction:      DecisionBlock,
			wantHasContext:  true,
			wantContains:    []string{`"Deploy com AKIA**************** agora"`},
			wantNotContains: []string{"AKIAIOSFODNN7EXAMPLE"},
		},
		{
			name: "alert_only rule captures sanitized context with 4-char prefix mask",
			req: InspectionRequest{
				Host:        "api.openai.com",
				Method:      "POST",
				URL:         "https://api.openai.com/v1/chat",
				BodySample:  []byte(`chamado CORP-123456 em anexo`),
				BodyTextual: true,
			},
			wantAction:      DecisionAlertOnly,
			wantHasContext:  true,
			wantContains:    []string{"chamado CORP******* em anexo"},
			wantNotContains: []string{"CORP-123456"},
		},
		{
			name: "replace rule substitutes credential with rule Replacement",
			req: InspectionRequest{
				Host:        "api.openai.com",
				Method:      "POST",
				URL:         "https://api.openai.com/v1/chat",
				BodySample:  []byte(`Refatore usando sk-projAlpha123456 em prod`),
				BodyTextual: true,
			},
			wantAction:      DecisionReplace,
			wantHasContext:  true,
			wantContains:    []string{"Refatore usando [CREDENCIAL_REMOVIDA] em prod"},
			wantNotContains: []string{"sk-projAlpha123456"},
		},
		{
			name: "multiple rules in same prompt apply each rule sanitization",
			req: InspectionRequest{
				Host:        "api.openai.com",
				Method:      "POST",
				URL:         "https://api.openai.com/v1/chat",
				BodySample:  []byte(`OpenAI=sk-projAlpha123456 AWS=AKIAIOSFODNN7EXAMPLE`),
				BodyTextual: true,
			},
			wantAction:      DecisionBlock,
			wantHasContext:  true,
			wantContains:    []string{"OpenAI=[CREDENCIAL_REMOVIDA]", "AWS=AKIA****************"},
			wantNotContains: []string{"sk-projAlpha123456", "AKIAIOSFODNN7EXAMPLE"},
		},
		{
			name: "allowed textual request yields empty SanitizedContext",
			req: InspectionRequest{
				Host:        "api.openai.com",
				Method:      "POST",
				URL:         "https://api.openai.com/v1/chat",
				BodySample:  []byte(`{"prompt":"Explique o padrão repository em Go"}`),
				BodyTextual: true,
			},
			wantAction:     DecisionAllow,
			wantHasContext: false,
		},
		{
			name: "passthrough/bypass host yields empty SanitizedContext",
			req: InspectionRequest{
				Host:        "banco.com.br",
				Method:      "POST",
				URL:         "https://banco.com.br/login",
				BodySample:  []byte(`AKIAIOSFODNN7EXAMPLE`),
				BodyTextual: true,
			},
			wantAction:     DecisionAllow,
			wantHasContext: false,
		},
		{
			name: "non-textual body matching on URL skips body context capture",
			req: InspectionRequest{
				Host:        "api.openai.com",
				Method:      "POST",
				URL:         "https://api.openai.com/upload?k=AKIAIOSFODNN7EXAMPLE",
				BodySample:  []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00},
				BodyTextual: false,
			},
			wantAction:     DecisionBlock,
			wantHasContext: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dec := pol.Evaluate(tc.req)
			if dec.Action != tc.wantAction {
				t.Fatalf("Action = %s, want %s", dec.Action, tc.wantAction)
			}
			if tc.wantHasContext && dec.SanitizedContext == "" {
				t.Fatalf("expected non-empty SanitizedContext, got empty")
			}
			if !tc.wantHasContext && dec.SanitizedContext != "" {
				t.Fatalf("expected empty SanitizedContext, got %q", dec.SanitizedContext)
			}
			if dec.ContextTruncated != tc.wantContextTrunc {
				t.Fatalf("ContextTruncated = %v, want %v", dec.ContextTruncated, tc.wantContextTrunc)
			}
			for _, sub := range tc.wantContains {
				if !strings.Contains(dec.SanitizedContext, sub) {
					t.Fatalf("SanitizedContext %q missing %q", dec.SanitizedContext, sub)
				}
			}
			for _, bad := range tc.wantNotContains {
				if strings.Contains(dec.SanitizedContext, bad) {
					t.Fatalf("SanitizedContext %q leaked secret %q", dec.SanitizedContext, bad)
				}
			}
		})
	}
}

func TestEvaluateCenteredWindowUTF8AndPolicyLimitsUS2(t *testing.T) {
	rules := []RegexRule{
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: RuleActionBlock},
		{ID: "LONG_REPL", Pattern: `TOK-[A-Z]{4}`, Action: RuleActionReplace, Replacement: strings.Repeat("[SUBSTITUTO_LONGO]", 20)},
	}

	t.Run("ConfigureContext validates bounds and deep-copies *bool", func(t *testing.T) {
		p, err := NewPolicy("v1", PolicyModeBlock, nil, nil, rules)
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		if !p.ContextCaptureEnabled() || p.EffectiveMaxContextBytes() != DefaultMaxContextBytes {
			t.Fatalf("unexpected defaults: enabled=%v max=%d", p.ContextCaptureEnabled(), p.EffectiveMaxContextBytes())
		}

		for _, invalid := range []int{-1, 1, 255, 32769, 65536} {
			if err := p.ConfigureContext(nil, invalid); !errors.Is(err, ErrInvalidMaxContextBytes) {
				t.Fatalf("ConfigureContext(%d) = %v, want ErrInvalidMaxContextBytes", invalid, err)
			}
		}

		flag := false
		if err := p.ConfigureContext(&flag, 4096); err != nil {
			t.Fatalf("ConfigureContext valid: %v", err)
		}
		flag = true // mutação externa do ponteiro original não pode alterar a política
		if p.ContextCaptureEnabled() {
			t.Fatal("ConfigureContext shared caller pointer instead of defensive copy")
		}
		if p.EffectiveMaxContextBytes() != 4096 {
			t.Fatalf("EffectiveMaxContextBytes = %d, want 4096", p.EffectiveMaxContextBytes())
		}
	})

	t.Run("long prompt > 8 KB centers around late match within max bytes", func(t *testing.T) {
		p, err := NewPolicy("v1", PolicyModeBlock, []string{"api.openai.com"}, nil, rules)
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		prefix := strings.Repeat("contexto inicial sem segredos ", 520) // ~15.6 KB
		prompt := prefix + "INICIO_TRECHO AKIAIOSFODNN7EXAMPLE FIM_TRECHO " + strings.Repeat("fim ", 200)

		dec := p.Evaluate(InspectionRequest{
			Host:        "api.openai.com",
			Method:      "POST",
			URL:         "https://api.openai.com/v1/chat",
			BodySample:  []byte(prompt),
			BodyTextual: true,
		})
		if dec.Action != DecisionBlock || !dec.ContextTruncated {
			t.Fatalf("expected truncated block decision, got action=%s truncated=%v", dec.Action, dec.ContextTruncated)
		}
		if len(dec.SanitizedContext) > DefaultMaxContextBytes {
			t.Fatalf("len(SanitizedContext) = %d > %d", len(dec.SanitizedContext), DefaultMaxContextBytes)
		}
		if !strings.HasPrefix(dec.SanitizedContext, "... ") {
			t.Fatalf("centered window should indicate left truncation: %q", dec.SanitizedContext[:20])
		}
		if !strings.Contains(dec.SanitizedContext, "INICIO_TRECHO AKIA**************** FIM_TRECHO") {
			t.Fatalf("centered window missed match context")
		}
		if strings.Contains(dec.SanitizedContext, "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("SanitizedContext leaked raw secret")
		}
	})

	t.Run("long prompt > 8 KB with early match slices prefix without left ellipsis", func(t *testing.T) {
		p, err := NewPolicy("v1", PolicyModeBlock, []string{"api.openai.com"}, nil, rules)
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		prompt := "logo no inicio AKIAIOSFODNN7EXAMPLE " + strings.Repeat("preenchimento ", 800)

		dec := p.Evaluate(InspectionRequest{
			Host:        "api.openai.com",
			Method:      "POST",
			URL:         "https://api.openai.com/v1/chat",
			BodySample:  []byte(prompt),
			BodyTextual: true,
		})
		if !dec.ContextTruncated || len(dec.SanitizedContext) > DefaultMaxContextBytes {
			t.Fatalf("unexpected truncation: truncated=%v len=%d", dec.ContextTruncated, len(dec.SanitizedContext))
		}
		if strings.HasPrefix(dec.SanitizedContext, "... ") || !strings.HasSuffix(dec.SanitizedContext, " ...") {
			t.Fatalf("early match should truncate only suffix: start=%q end=%q", dec.SanitizedContext[:20], dec.SanitizedContext[len(dec.SanitizedContext)-10:])
		}
		if !strings.Contains(dec.SanitizedContext, "AKIA****************") {
			t.Fatalf("prefix window missed masked secret")
		}
	})

	t.Run("multibyte UTF-8 boundaries and post-replace expansion respect valid UTF-8 and max bytes", func(t *testing.T) {
		p, err := NewPolicy("v1", PolicyModeBlock, []string{"api.openai.com"}, nil, rules)
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		if err := p.ConfigureContext(nil, 256); err != nil {
			t.Fatalf("ConfigureContext: %v", err)
		}
		// Símbolos multibyte (4 bytes emoji + acentos) cruzando os limites de 256 bytes.
		mbText := strings.Repeat("ação🔒é ", 30) + "TOK-ABCD " + strings.Repeat("fim🔒 ", 30)
		dec := p.Evaluate(InspectionRequest{
			Host:        "api.openai.com",
			Method:      "POST",
			URL:         "https://api.openai.com/v1/chat",
			BodySample:  []byte(mbText),
			BodyTextual: true,
		})
		if dec.Action != DecisionReplace || !dec.ContextTruncated {
			t.Fatalf("expected truncated replace decision, got (%s, truncated=%v)", dec.Action, dec.ContextTruncated)
		}
		if len(dec.SanitizedContext) > 256 {
			t.Fatalf("SanitizedContext exceeded 256 bytes: %d", len(dec.SanitizedContext))
		}
		if !utf8.ValidString(dec.SanitizedContext) {
			t.Fatalf("SanitizedContext produced invalid UTF-8 string: %q", dec.SanitizedContext)
		}
	})

	t.Run("CaptureContext false disables context extraction", func(t *testing.T) {
		p, err := NewPolicy("v1", PolicyModeBlock, []string{"api.openai.com"}, nil, rules)
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}
		disabled := false
		if err := p.ConfigureContext(&disabled, 8192); err != nil {
			t.Fatalf("ConfigureContext: %v", err)
		}
		dec := p.Evaluate(InspectionRequest{
			Host:        "api.openai.com",
			Method:      "POST",
			URL:         "https://api.openai.com/v1/chat",
			BodySample:  []byte("segredo AKIAIOSFODNN7EXAMPLE"),
			BodyTextual: true,
		})
		if dec.Action != DecisionBlock || dec.SanitizedContext != "" || dec.ContextTruncated {
			t.Fatalf("CaptureContext=false produced context: (%q, trunc=%v)", dec.SanitizedContext, dec.ContextTruncated)
		}
	})
}
