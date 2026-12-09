package promptparser

import (
	"testing"

	"github.com/Fet0b/oni/internal/domain"
)

func TestGenericParserMatches(t *testing.T) {
	p := NewGenericParser()
	if p.Name() != "generic" {
		t.Fatalf("Name() = %q, want generic", p.Name())
	}

	tests := []struct {
		url  string
		want bool
	}{
		{url: "https://httpbin.org/post", want: true},
		{url: "https://claude.ai/api/organizations/1/completion", want: true},
		{url: "", want: false},
		{url: "   ", want: false},
		{url: "https://", want: false},
	}

	for _, tc := range tests {
		if got := p.Matches(tc.url); got != tc.want {
			t.Fatalf("Matches(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func TestGenericParserParse(t *testing.T) {
	p := NewGenericParser()
	const validURL = "https://httpbin.org/post"

	tests := []struct {
		name     string
		url      string
		payload  string
		wantText string
		wantOK   bool
	}{
		{
			name:     "JSON top-level prompt key",
			url:      validURL,
			payload:  `{"prompt":"Analise esta chave AKIA****************","model":"x"}`,
			wantText: "Analise esta chave AKIA****************",
			wantOK:   true,
		},
		{
			name:     "JSON top-level message key",
			url:      validURL,
			payload:  `{"message":"Senha Minh************* vazada","trace_id":"abc"}`,
			wantText: "Senha Minh************* vazada",
			wantOK:   true,
		},
		{
			name:     "JSON top-level input, query, text, content keys",
			url:      validURL,
			payload:  `{"query":"Qual o token {CPF}?"}`,
			wantText: "Qual o token {CPF}?",
			wantOK:   true,
		},
		{
			name:     "JSON messages array with human sender and text blocks",
			url:      "https://claude.ai/api/chat",
			payload:  `{"messages":[{"sender":"assistant","text":"oi"},{"sender":"human","content":[{"type":"text","text":"Use sk-p**** no teste"}]}]}`,
			wantText: "Use sk-p**** no teste",
			wantOK:   true,
		},
		{
			name:     "JSON messages array with user role and content.parts",
			url:      validURL,
			payload:  `{"messages":[{"role":"user","content":{"parts":["Texto parte 1","Texto parte 2"]}}]}`,
			wantText: "Texto parte 1\nTexto parte 2",
			wantOK:   true,
		},
		{
			name:     "URL-encoded form with prompt key",
			url:      "https://example.org/ask",
			payload:  "user=bob&prompt=Teste+de+prompt+AKIA****************&mode=fast",
			wantText: "Teste de prompt AKIA****************",
			wantOK:   true,
		},
		{
			name:    "URL-encoded form without prompt/message keys falls back to raw",
			url:     "https://pastebin.com/api/api_post.php",
			payload: "api_dev_key=123&secret=AKIA****************",
			wantOK:  false,
		},
		{
			name:    "anti-telemetry guard rejects logger JSON even when message key exists",
			url:     "https://chatgpt.com/ces/v1/t",
			payload: `{"turn_analytics":{"conversation_id":"123"},"message":"Turn exchange complete","logger":{"name":"turn-analytics"}}`,
			wantOK:  false,
		},
		{
			name:    "anti-telemetry guard rejects oai telemetry without prompt/messages/input",
			url:     "https://chatgpt.com/ces/v1/t",
			payload: `{"oai":{"skip_upstream":true},"message":"Turn latency observation","status":"info"}`,
			wantOK:  false,
		},
		{
			name:    "rejects NDJSON multi-line payload",
			url:     "https://chatgpt.com/ces/v1/t",
			payload: "{\"message\":\"um\"}\n{\"message\":\"dois\"}",
			wantOK:  false,
		},
		{
			name:    "rejects free-form plain text",
			url:     "https://pastebin.com/raw/1",
			payload: "Qualquer texto solto com secret=AKIA****************\nsegunda linha",
			wantOK:  false,
		},
		{
			name:    "rejects truncated JSON",
			url:     validURL,
			payload: `{"message":"cortado no limite AKIA****************`,
			wantOK:  false,
		},
		{
			name:    "rejects missing URL",
			url:     "",
			payload: `{"prompt":"ola"}`,
			wantOK:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotText, gotOK := p.Parse(domain.PromptParseInput{
				URL:     tc.url,
				Payload: tc.payload,
			})
			if gotOK != tc.wantOK {
				t.Fatalf("Parse() ok = %v, want %v (text=%q)", gotOK, tc.wantOK, gotText)
			}
			if gotText != tc.wantText {
				t.Fatalf("Parse() text = %q, want %q", gotText, tc.wantText)
			}
		})
	}
}
