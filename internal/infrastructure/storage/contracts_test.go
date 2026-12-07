package storage

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Fet0b/anjo/internal/domain"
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
