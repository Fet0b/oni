package storage

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

type jsonSchemaDoc struct {
	Schema     string                     `json:"$schema"`
	Title      string                     `json:"title"`
	Required   []string                   `json:"required"`
	Properties map[string]json.RawMessage `json:"properties"`
}

func loadSchemaDoc(t *testing.T, relPath string) jsonSchemaDoc {
	t.Helper()
	raw, err := os.ReadFile(relPath)
	if err != nil {
		t.Fatalf("read schema %q: %v", relPath, err)
	}
	var doc jsonSchemaDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal schema %q: %v", relPath, err)
	}
	if doc.Schema == "" || doc.Title == "" || len(doc.Required) == 0 {
		t.Fatalf("schema %q missing metadata fields: %+v", relPath, doc)
	}
	return doc
}

func TestJSONSchemasAndExamplePolicyContract(t *testing.T) {
	root := filepath.Join("..", "..", "..")

	ruleSchema := loadSchemaDoc(t, filepath.Join(root, "contracts", "schemas", "rule.schema.json"))
	policySchema := loadSchemaDoc(t, filepath.Join(root, "contracts", "schemas", "policy.schema.json"))
	alertSchema := loadSchemaDoc(t, filepath.Join(root, "contracts", "schemas", "security-alert.schema.json"))

	// Verifica se os campos obrigatórios dos schemas coincidem exatamente com o contrato OpenAPI/domain.
	assertContainsAll := func(t *testing.T, got []string, want ...string) {
		t.Helper()
		set := make(map[string]struct{}, len(got))
		for _, item := range got {
			set[item] = struct{}{}
		}
		for _, w := range want {
			if _, ok := set[w]; !ok {
				t.Fatalf("required list %v missing %q", got, w)
			}
		}
	}

	assertContainsAll(t, ruleSchema.Required, "id", "pattern", "action")
	assertContainsAll(t, policySchema.Required, "version", "mode", "monitored_domains", "bypass_tls_domains", "regex_rules")
	assertContainsAll(t, alertSchema.Required, "id", "timestamp", "username", "hostname", "url", "policy_version", "rule_ids", "action", "masked_snippet")

	// Valida que configs/policy.example.json (incluindo campo $schema) carrega e compila todas as regexes.
	examplePath := filepath.Join(root, "configs", "policy.example.json")
	pol, err := LoadPolicyFromFile(examplePath)
	if err != nil {
		t.Fatalf("LoadPolicyFromFile(%q) error: %v", examplePath, err)
	}
	if pol.Version == "" || len(pol.RegexRules) == 0 {
		t.Fatalf("unexpected parsed example policy: %+v", pol)
	}

	// Valida que a serialização JSON de domain.Policy contém todas as chaves exigidas pelo policy.schema.json.
	polJSON, err := json.Marshal(pol)
	if err != nil {
		t.Fatalf("marshal domain.Policy: %v", err)
	}
	var polMap map[string]any
	if err := json.Unmarshal(polJSON, &polMap); err != nil {
		t.Fatalf("unmarshal marshaled policy: %v", err)
	}
	for _, reqKey := range policySchema.Required {
		if _, ok := polMap[reqKey]; !ok {
			t.Fatalf("serialized domain.Policy missing required contract key %q", reqKey)
		}
	}

	// Valida que a serialização JSON de domain.SecurityAlert contém todas as chaves exigidas pelo security-alert.schema.json.
	alert := domain.SecurityAlert{
		ID:            "evt-1733458000-1",
		Timestamp:     time.Date(2026, 12, 6, 3, 30, 0, 0, time.UTC),
		Username:      `CORP\tester`,
		Hostname:      "WKS-01",
		URL:           "https://pastebin.com/api?k=AKIA****************",
		PolicyVersion: pol.Version,
		RuleIDs:       []string{"AWS_KEY"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
	}
	alertJSON, err := json.Marshal(alert)
	if err != nil {
		t.Fatalf("marshal domain.SecurityAlert: %v", err)
	}
	var alertMap map[string]any
	if err := json.Unmarshal(alertJSON, &alertMap); err != nil {
		t.Fatalf("unmarshal marshaled alert: %v", err)
	}
	for _, reqKey := range alertSchema.Required {
		if _, ok := alertMap[reqKey]; !ok {
			t.Fatalf("serialized domain.SecurityAlert missing required contract key %q", reqKey)
		}
	}
	if _, ok := alertSchema.Properties["action"]; !ok {
		t.Fatal("security-alert.schema.json missing action property")
	}
}

func TestParsePolicyJSONRejectsInvalidPayloads(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		wantErr error
	}{
		{
			name:    "malformed json",
			payload: `{"version":`,
		},
		{
			name:    "invalid regex",
			payload: `{"version":"v1","mode":"block","monitored_domains":[],"bypass_tls_domains":[],"regex_rules":[{"id":"BAD","pattern":"[unclosed","action":"block"}]}`,
			wantErr: domain.ErrInvalidRuleRegex,
		},
		{
			name:    "duplicate rule id",
			payload: `{"version":"v1","mode":"block","monitored_domains":[],"bypass_tls_domains":[],"regex_rules":[{"id":"R1","pattern":"a","action":"block"},{"id":"R1","pattern":"b","action":"alert_only"}]}`,
			wantErr: domain.ErrDuplicateRuleID,
		},
		{
			name:    "invalid mode",
			payload: `{"version":"v1","mode":"drop","monitored_domains":[],"bypass_tls_domains":[],"regex_rules":[]}`,
			wantErr: domain.ErrInvalidPolicyMode,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePolicyJSON([]byte(tc.payload))
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error wrapping %v, got %v", tc.wantErr, err)
			}
		})
	}
}

// TestReplaceContractSchemasAndSerialization valida o contrato da feature 003: ação `replace`
// + `replacement` condicional nas regras e `raw_secret` opcional nos alertas.
func TestReplaceContractSchemasAndSerialization(t *testing.T) {
	root := filepath.Join("..", "..", "..")

	type propSchema struct {
		Enum []string `json:"enum"`
	}
	type fullSchema struct {
		Required   []string              `json:"required"`
		Properties map[string]propSchema `json:"properties"`
		AllOf      []json.RawMessage     `json:"allOf"`
	}
	load := func(name string) fullSchema {
		raw, err := os.ReadFile(filepath.Join(root, "contracts", "schemas", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var s fullSchema
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		return s
	}
	contains := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}

	rule := load("rule.schema.json")
	if !contains(rule.Properties["action"].Enum, "replace") {
		t.Fatalf("rule.schema.json action enum missing replace: %v", rule.Properties["action"].Enum)
	}
	if _, ok := rule.Properties["replacement"]; !ok {
		t.Fatal("rule.schema.json missing replacement property")
	}
	if len(rule.AllOf) == 0 {
		t.Fatal("rule.schema.json missing conditional allOf requiring replacement for replace")
	}

	alert := load("security-alert.schema.json")
	if !contains(alert.Properties["action"].Enum, "replace") {
		t.Fatalf("security-alert.schema.json action enum missing replace")
	}
	if _, ok := alert.Properties["raw_secret"]; !ok {
		t.Fatal("security-alert.schema.json missing raw_secret property")
	}
	if contains(alert.Required, "raw_secret") {
		t.Fatal("raw_secret must stay optional so legacy alerts remain valid")
	}

	// Regra replace serializa `replacement`; regra block o omite.
	replaceRule, err := domain.NewReplaceRule("OPENAI_KEY", `sk-[A-Za-z0-9]{20,}`, "[CREDENCIAL_REMOVIDA]")
	if err != nil {
		t.Fatalf("NewReplaceRule: %v", err)
	}
	b, _ := json.Marshal(replaceRule)
	if !strings.Contains(string(b), `"replacement":"[CREDENCIAL_REMOVIDA]"`) || !strings.Contains(string(b), `"action":"replace"`) {
		t.Fatalf("unexpected replace rule JSON: %s", b)
	}
	blockJSON, _ := json.Marshal(domain.RegexRule{ID: "A", Pattern: "a", Action: domain.RuleActionBlock})
	if strings.Contains(string(blockJSON), "replacement") {
		t.Fatalf("block rule must omit replacement: %s", blockJSON)
	}

	// Alerta replace com texto claro serializa raw_secret; legado o omite.
	withSecret, _ := json.Marshal(domain.SecurityAlert{ID: "e", Action: domain.DecisionReplace, RawSecret: "sk-x"})
	if !strings.Contains(string(withSecret), `"raw_secret":"sk-x"`) || !strings.Contains(string(withSecret), `"action":"replace"`) {
		t.Fatalf("unexpected alert JSON: %s", withSecret)
	}
	legacy, _ := json.Marshal(domain.SecurityAlert{ID: "e", Action: domain.DecisionAlertOnly})
	if strings.Contains(string(legacy), "raw_secret") {
		t.Fatalf("legacy alert must omit raw_secret: %s", legacy)
	}

	// Política com regra replace carrega do JSON e recusa replacement vazio.
	okPolicy := `{"version":"v1","mode":"alert_only","monitored_domains":[],"bypass_tls_domains":[],"regex_rules":[{"id":"K","pattern":"sk-[a-z]+","action":"replace","replacement":"[X]"}]}`
	pol, err := ParsePolicyJSON([]byte(okPolicy))
	if err != nil || pol.RegexRules[0].Replacement != "[X]" {
		t.Fatalf("ParsePolicyJSON replace = (%+v, %v)", pol, err)
	}
	badPolicy := `{"version":"v1","mode":"block","monitored_domains":[],"bypass_tls_domains":[],"regex_rules":[{"id":"K","pattern":"sk-[a-z]+","action":"replace","replacement":"   "}]}`
	if _, err := ParsePolicyJSON([]byte(badPolicy)); !errors.Is(err, domain.ErrEmptyRuleReplacement) {
		t.Fatalf("expected ErrEmptyRuleReplacement, got %v", err)
	}
}

// TestPromptContextContractSchemasAndSerialization valida o contrato da feature 004:
// capture_context/max_context_bytes em Policy e sanitized_context/context_truncated em SecurityAlert.
func TestPromptContextContractSchemasAndSerialization(t *testing.T) {
	root := filepath.Join("..", "..", "..")

	type policyPropSchema struct {
		Type    string `json:"type"`
		Minimum int    `json:"minimum"`
		Maximum int    `json:"maximum"`
		Default any    `json:"default"`
	}
	type fullSchema struct {
		Required   []string                    `json:"required"`
		Properties map[string]policyPropSchema `json:"properties"`
	}
	load := func(name string) fullSchema {
		raw, err := os.ReadFile(filepath.Join(root, "contracts", "schemas", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var s fullSchema
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		return s
	}
	contains := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}

	polSchema := load("policy.schema.json")
	capProp, ok := polSchema.Properties["capture_context"]
	if !ok || capProp.Type != "boolean" || capProp.Default != true {
		t.Fatalf("policy.schema.json capture_context mismatch: %+v (ok=%v)", capProp, ok)
	}
	maxProp, ok := polSchema.Properties["max_context_bytes"]
	if !ok || maxProp.Type != "integer" || maxProp.Minimum != 256 || maxProp.Maximum != 32768 {
		t.Fatalf("policy.schema.json max_context_bytes mismatch: %+v (ok=%v)", maxProp, ok)
	}
	if contains(polSchema.Required, "capture_context") || contains(polSchema.Required, "max_context_bytes") {
		t.Fatal("capture_context and max_context_bytes must remain optional for backwards compatibility")
	}

	alertSchema := load("security-alert.schema.json")
	if prop, ok := alertSchema.Properties["sanitized_context"]; !ok || prop.Type != "string" {
		t.Fatalf("security-alert.schema.json sanitized_context mismatch: %+v (ok=%v)", prop, ok)
	}
	if prop, ok := alertSchema.Properties["context_truncated"]; !ok || prop.Type != "boolean" {
		t.Fatalf("security-alert.schema.json context_truncated mismatch: %+v (ok=%v)", prop, ok)
	}
	if contains(alertSchema.Required, "sanitized_context") || contains(alertSchema.Required, "context_truncated") {
		t.Fatal("sanitized_context and context_truncated must remain optional for legacy alerts")
	}

	// Serialização de SecurityAlert inclui sanitized_context e context_truncated quando presentes.
	alertBytes, err := json.Marshal(domain.SecurityAlert{
		ID:               "evt-ctx-1",
		Action:           domain.DecisionBlock,
		SanitizedContext: `{"prompt":"use AKIA****************"}`,
		ContextTruncated: true,
	})
	if err != nil {
		t.Fatalf("marshal SecurityAlert: %v", err)
	}
	if !strings.Contains(string(alertBytes), `"sanitized_context"`) || !strings.Contains(string(alertBytes), `"context_truncated":true`) {
		t.Fatalf("unexpected alert JSON: %s", alertBytes)
	}

	// ParsePolicyJSON aceita capture_context/max_context_bytes válidos e rejeita fora de [256, 32768].
	validJSON := `{"version":"v1","mode":"block","monitored_domains":[],"bypass_tls_domains":[],"capture_context":false,"max_context_bytes":4096,"regex_rules":[]}`
	pol, err := ParsePolicyJSON([]byte(validJSON))
	if err != nil {
		t.Fatalf("ParsePolicyJSON valid failed: %v", err)
	}
	if pol.ContextCaptureEnabled() || pol.EffectiveMaxContextBytes() != 4096 {
		t.Fatalf("unexpected parsed context config: enabled=%v effective=%d", pol.ContextCaptureEnabled(), pol.EffectiveMaxContextBytes())
	}

	for _, invalid := range []int{128, 255, 32769, 65536} {
		payload := `{"version":"v1","mode":"block","monitored_domains":[],"bypass_tls_domains":[],"max_context_bytes":` + strings.TrimSpace(jsonNumber(invalid)) + `,"regex_rules":[]}`
		if _, err := ParsePolicyJSON([]byte(payload)); !errors.Is(err, domain.ErrInvalidMaxContextBytes) {
			t.Fatalf("expected ErrInvalidMaxContextBytes for %d, got %v", invalid, err)
		}
	}
}

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
