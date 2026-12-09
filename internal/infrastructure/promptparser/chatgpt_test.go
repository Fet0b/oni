package promptparser

import (
	"testing"

	"github.com/Fet0b/oni/internal/domain"
)

func TestChatGPTParserMatches(t *testing.T) {
	p := NewChatGPTParser()
	if p.Name() != "chatgpt.com" {
		t.Fatalf("Name() = %q, want chatgpt.com", p.Name())
	}

	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "chatgpt.com conversation URL", url: "https://chatgpt.com/backend-api/f/conversation", want: true},
		{name: "chatgpt.com subdomain", url: "https://ws.chatgpt.com/v1/stream", want: true},
		{name: "legacy chat.openai.com", url: "https://chat.openai.com/backend-api/conversation", want: true},
		{name: "suffix spoof without dot rejected", url: "https://evilchatgpt.com/api", want: false},
		{name: "other AI chat rejected", url: "https://claude.ai/api/chat", want: false},
		{name: "empty URL rejected", url: "", want: false},
		{name: "whitespace URL rejected", url: "   ", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.Matches(tc.url); got != tc.want {
				t.Fatalf("Matches(%q) = %v, want %v", tc.url, got, tc.want)
			}
		})
	}
}

func TestChatGPTParserParse(t *testing.T) {
	p := NewChatGPTParser()
	const chatURL = "https://chatgpt.com/backend-api/f/conversation"

	tests := []struct {
		name     string
		url      string
		payload  string
		wantText string
		wantOK   bool
	}{
		{
			name:     "chatgpt web conversation messages author.role=user content.parts with masked key",
			url:      chatURL,
			payload:  `{"action":"next","messages":[{"id":"m1","author":{"role":"user"},"content":{"content_type":"text","parts":["Analise esta chave AKIA**************** antes do deploy"]}}],"model":"auto","timezone_offset_min":180}`,
			wantText: "Analise esta chave AKIA**************** antes do deploy",
			wantOK:   true,
		},
		{
			name:     "multi-turn conversation extracts latest user message",
			url:      chatURL,
			payload:  `{"messages":[{"author":{"role":"system"},"content":{"parts":["Seja conciso"]}},{"author":{"role":"user"},"content":{"parts":["Primeira pergunta"]}},{"author":{"role":"assistant"},"content":{"parts":["Resposta"]}},{"author":{"role":"user"},"content":{"parts":["Segunda pergunta com {CPF}"]}}]}`,
			wantText: "Segunda pergunta com {CPF}",
			wantOK:   true,
		},
		{
			name:     "multimodal parts filters non-string asset pointers and joins text parts",
			url:      chatURL,
			payload:  `{"messages":[{"author":{"role":"user"},"content":{"content_type":"multimodal_text","parts":[{"content_type":"image_asset_pointer","asset_pointer":"file-service://file-1"},"Linha 1 com [REMOVIDO]","Linha 2"]}}]}`,
			wantText: "Linha 1 com [REMOVIDO]\nLinha 2",
			wantOK:   true,
		},
		{
			name:     "openai messages with direct string content",
			url:      "https://chat.openai.com/backend-api/conversation",
			payload:  `{"messages":[{"role":"system","content":"ignore"},{"role":"user","content":"Explique este token sk-p****"}]}`,
			wantText: "Explique este token sk-p****",
			wantOK:   true,
		},
		{
			name:     "openai messages with text content blocks",
			url:      chatURL,
			payload:  `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x"}},{"type":"text","text":"Bloco principal com Minh*************"}]}]}`,
			wantText: "Bloco principal com Minh*************",
			wantOK:   true,
		},
		{
			name:     "responses input string and top-level prompt fallback",
			url:      chatURL,
			payload:  `{"input":"Analise segredo AKIA****************","model":"gpt-5"}`,
			wantText: "Analise segredo AKIA****************",
			wantOK:   true,
		},
		{
			name:     "top-level prompt field",
			url:      chatURL,
			payload:  `{"prompt":"Prompt direto com {CPF}","temperature":0.2}`,
			wantText: "Prompt direto com {CPF}",
			wantOK:   true,
		},
		{
			name: "rejects ChatGPT NDJSON turn-analytics telemetry with {CPF} float rewrite",
			url:  "https://chatgpt.com/ces/v1/t",
			payload: `{"request_id":"c04b1dff","turn_analytics":{"conversation_id":"6b18a130","first_input_to_submit_ms":45453.{CPF}},"oai":{"skip_upstream":false},"message":"Turn exchange complete","logger":{"name":"turn-analytics"}}` + "\n" +
				`{"product_experience":"chat","first_activity_ms":3369.{CPF},"oai":{"skip_upstream":true},"message":"Turn latency observation","logger":{"name":"turn-analytics"}}`,
			wantOK: false,
		},
		{
			name:    "rejects valid single-line JSON turn-analytics telemetry",
			url:     "https://chatgpt.com/ces/v1/t",
			payload: `{"turn_analytics":{"conversation_id":"6b18a130"},"oai":{"skip_upstream":false},"message":"Turn exchange complete","logger":{"name":"turn-analytics"}}`,
			wantOK:  false,
		},
		{
			name:    "rejects valid NDJSON two JSON objects without {CPF}",
			url:     "https://chatgpt.com/ces/v1/t",
			payload: "{\"message\":\"Turn exchange complete\",\"oai\":{\"skip_upstream\":false}}\n{\"message\":\"Turn latency observation\",\"oai\":{\"skip_upstream\":true}}",
			wantOK:  false,
		},
		{
			name:    "rejects truncated JSON safely",
			url:     chatURL,
			payload: `{"action":"next","messages":[{"author":{"role":"user"},"content":{"parts":["texto truncado AKIA****************`,
			wantOK:  false,
		},
		{
			name:    "rejects empty URL even with valid payload",
			url:     "",
			payload: `{"prompt":"teste"}`,
			wantOK:  false,
		},
		{
			name:    "rejects empty payload",
			url:     chatURL,
			payload: "   ",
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
