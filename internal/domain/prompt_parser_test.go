package domain

import (
	"errors"
	"testing"
)

func TestPromptParseInputValidationAndHost(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		wantHost string
		wantErr  error
	}{
		{
			name:     "valid HTTPS URL with path and query",
			url:      "https://chatgpt.com/backend-api/f/conversation?model=auto",
			wantHost: "chatgpt.com",
		},
		{
			name:     "uppercase host with port and trailing dot",
			url:      "HTTPS://CHATGPT.COM.:443/ces/v1/t",
			wantHost: "chatgpt.com",
		},
		{
			name:     "host and port without scheme",
			url:      "chat.openai.com:443",
			wantHost: "chat.openai.com",
		},
		{
			name:    "empty URL rejected",
			url:     "",
			wantErr: ErrEmptyParseURL,
		},
		{
			name:    "whitespace-only URL rejected",
			url:     "   \t\n ",
			wantErr: ErrEmptyParseURL,
		},
		{
			name:    "scheme without host rejected",
			url:     "https:///backend-api/f/conversation",
			wantErr: ErrEmptyParseURL,
		},
		{
			name:    "URL with spaces rejected",
			url:     "https://chatgpt.com /api",
			wantErr: ErrEmptyParseURL,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := PromptParseInput{URL: tc.url, Payload: `{"prompt":"hello"}`}
			err := in.Validate()
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Validate() error = %v, want %v", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Validate() unexpected error: %v", err)
			}

			if got := in.NormalizedHost(); got != tc.wantHost {
				t.Fatalf("NormalizedHost() = %q, want %q", got, tc.wantHost)
			}
		})
	}
}

func TestPromptParseResultHasParsedPrompt(t *testing.T) {
	tests := []struct {
		name string
		res  PromptParseResult
		want bool
	}{
		{
			name: "specific with text",
			res:  PromptParseResult{Text: "Analise esta chave", Mode: ParseModeSpecific, ParserName: "chatgpt.com"},
			want: true,
		},
		{
			name: "generic with text",
			res:  PromptParseResult{Text: "Oi", Mode: ParseModeGeneric, ParserName: "generic"},
			want: true,
		},
		{
			name: "raw mode even if text somehow populated",
			res:  PromptParseResult{Text: "bruto", Mode: ParseModeRaw},
			want: false,
		},
		{
			name: "specific mode with whitespace-only text",
			res:  PromptParseResult{Text: "   \n ", Mode: ParseModeSpecific, ParserName: "chatgpt.com"},
			want: false,
		},
		{
			name: "zero value result",
			res:  PromptParseResult{},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.res.HasParsedPrompt(); got != tc.want {
				t.Fatalf("HasParsedPrompt() = %v, want %v", got, tc.want)
			}
		})
	}
}
