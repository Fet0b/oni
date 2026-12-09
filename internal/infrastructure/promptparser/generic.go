package promptparser

import (
	"net/url"
	"strings"

	"github.com/Fet0b/oni/internal/domain"
)

var genericPromptKeys = []string{"prompt", "message", "input", "query", "text", "content"}

// GenericParser implementa domain.SitePromptParser como fallback estrutural para
// qualquer origem que possua URL válida mas não conte com parser específico dedicado.
type GenericParser struct{}

// NewGenericParser instancia o extrator genérico.
func NewGenericParser() *GenericParser {
	return &GenericParser{}
}

// Name retorna o identificador do extrator genérico.
func (p *GenericParser) Name() string {
	return "generic"
}

// Matches exige apenas que a URL obrigatória seja válida e possua host identificável.
func (p *GenericParser) Matches(rawURL string) bool {
	return domain.PromptParseInput{URL: rawURL}.Validate() == nil
}

// Parse extrai mensagens de objetos JSON comuns ou formulários x-www-form-urlencoded.
// Rejeita eventos de telemetria (turn_analytics/logger), NDJSON, texto livre e JSON truncado.
func (p *GenericParser) Parse(input domain.PromptParseInput) (string, bool) {
	if input.Validate() != nil {
		return "", false
	}

	trimmed := strings.TrimSpace(input.Payload)
	if trimmed == "" {
		return "", false
	}

	if strings.HasPrefix(trimmed, "{") {
		obj, ok := decodeSingleJSONObject(trimmed)
		if !ok || isTelemetryObject(obj) {
			return "", false
		}
		if text := extractFromMessages(obj["messages"], true); text != "" {
			return text, true
		}
		for _, key := range genericPromptKeys {
			if text := extractTextValue(obj[key]); text != "" {
				return text, true
			}
		}
		return "", false
	}

	// Só interpreta como formulário URL-encoded quando não há quebras de linha brutas de texto livre.
	if !strings.ContainsAny(trimmed, "\r\n") && strings.Contains(trimmed, "=") {
		vals, err := url.ParseQuery(trimmed)
		if err != nil {
			return "", false
		}
		for _, key := range genericPromptKeys {
			if text := strings.TrimSpace(vals.Get(key)); text != "" {
				return text, true
			}
		}
	}

	return "", false
}
