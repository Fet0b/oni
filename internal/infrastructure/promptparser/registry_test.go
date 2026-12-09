package promptparser

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Fet0b/oni/internal/domain"
)

// mockSiteParser demonstra como qualquer nova fonte específica pode ser adicionada
// implementando apenas a interface padrão domain.SitePromptParser.
type mockSiteParser struct {
	name string
	host string
}

func (m mockSiteParser) Name() string { return m.name }

func (m mockSiteParser) Matches(rawURL string) bool {
	return domain.PromptParseInput{URL: rawURL}.NormalizedHost() == m.host
}

func (m mockSiteParser) Parse(input domain.PromptParseInput) (string, bool) {
	if input.Validate() != nil || !m.Matches(input.URL) {
		return "", false
	}
	var body struct {
		CustomPrompt string `json:"custom_prompt"`
	}
	if err := json.Unmarshal([]byte(input.Payload), &body); err != nil {
		return "", false
	}
	if strings.TrimSpace(body.CustomPrompt) == "" {
		return "", false
	}
	return body.CustomPrompt, true
}

func TestRegistryPrecedenceAndFallbacks(t *testing.T) {
	reg := NewDefaultRegistry()

	tests := []struct {
		name           string
		input          domain.PromptParseInput
		wantMode       domain.PromptParseMode
		wantParserName string
		wantText       string
	}{
		{
			name: "chatgpt.com uses specific ChatGPTParser",
			input: domain.PromptParseInput{
				URL:     "https://chatgpt.com/backend-api/f/conversation",
				Payload: `{"action":"next","messages":[{"author":{"role":"user"},"content":{"parts":["Prompt para ChatGPT AKIA****************"]}}]}`,
			},
			wantMode:       domain.ParseModeSpecific,
			wantParserName: "chatgpt.com",
			wantText:       "Prompt para ChatGPT AKIA****************",
		},
		{
			name: "ChatGPT NDJSON turn-analytics telemetry with {CPF} falls back to raw",
			input: domain.PromptParseInput{
				URL: "https://chatgpt.com/ces/v1/t",
				Payload: `{"request_id":"c04b1dff","turn_analytics":{"first_input_to_submit_ms":45453.{CPF}},"oai":{"skip_upstream":false},"message":"Turn exchange complete","logger":{"name":"turn-analytics"}}` + "\n" +
					`{"first_activity_ms":3369.{CPF},"oai":{"skip_upstream":true},"message":"Turn latency observation","logger":{"name":"turn-analytics"}}`,
			},
			wantMode: domain.ParseModeRaw,
		},
		{
			name: "ChatGPT truncated JSON falls back to raw",
			input: domain.PromptParseInput{
				URL:     "https://chatgpt.com/backend-api/f/conversation",
				Payload: `{"messages":[{"author":{"role":"user"},"content":{"parts":["cortado`,
			},
			wantMode: domain.ParseModeRaw,
		},
		{
			name: "non-ChatGPT origin uses GenericParser",
			input: domain.PromptParseInput{
				URL:     "https://httpbin.org/post",
				Payload: `{"message":"Senha Minh************* enviada","meta":1}`,
			},
			wantMode:       domain.ParseModeGeneric,
			wantParserName: "generic",
			wantText:       "Senha Minh************* enviada",
		},
		{
			name: "unrecognized plain text falls back to raw",
			input: domain.PromptParseInput{
				URL:     "https://pastebin.com/raw/abc",
				Payload: "texto livre sem estrutura AKIA****************",
			},
			wantMode: domain.ParseModeRaw,
		},
		{
			name: "missing mandatory URL rejects parsing and returns raw",
			input: domain.PromptParseInput{
				URL:     "",
				Payload: `{"prompt":"nao deve extrair sem URL"}`,
			},
			wantMode: domain.ParseModeRaw,
		},
		{
			name: "empty payload returns raw",
			input: domain.PromptParseInput{
				URL:     "https://chatgpt.com/backend-api/f/conversation",
				Payload: "   ",
			},
			wantMode: domain.ParseModeRaw,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := reg.Extract(tc.input)
			if got.Mode != tc.wantMode || got.ParserName != tc.wantParserName || got.Text != tc.wantText {
				t.Fatalf("Extract() = %+v, want Mode=%q ParserName=%q Text=%q",
					got, tc.wantMode, tc.wantParserName, tc.wantText)
			}
		})
	}
}

func TestRegistryExtensibilityWithAdditionalSiteParser(t *testing.T) {
	reg := NewRegistry(
		[]domain.SitePromptParser{
			mockSiteParser{name: "claude.ai", host: "claude.ai"},
			NewChatGPTParser(),
		},
		NewGenericParser(),
	)

	res := reg.Extract(domain.PromptParseInput{
		URL:     "https://claude.ai/api/chat",
		Payload: `{"custom_prompt":"Oi com sk-p****"}`,
	})
	if res.Mode != domain.ParseModeSpecific || res.ParserName != "claude.ai" || res.Text != "Oi com sk-p****" {
		t.Fatalf("expected extensible mock site parser to succeed, got %+v", res)
	}
}
