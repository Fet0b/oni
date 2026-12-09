// Package promptparser implementa a camada de infraestrutura responsável por extrair
// prompts e mensagens de payloads já sanitizados no Painel de Controle.
//
// Arquitetura DDD: este pacote implementa implicitamente as interfaces
// domain.SitePromptParser e domain.PromptExtractor definidas em internal/domain,
// mantendo o núcleo de domínio livre de detalhes de JSON ou sites específicos.
package promptparser

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/Fet0b/oni/internal/domain"
)

// Registry orquestra uma cadeia determinística de extratores:
// 1) parsers específicos compatíveis com a URL obrigatória de origem;
// 2) parser genérico de fallback estrutural;
// 3) retorno explícito em modo bruto (ParseModeRaw) quando nenhum extrator funcionar.
type Registry struct {
	specific []domain.SitePromptParser
	generic  domain.SitePromptParser
}

// NewRegistry cria um orquestrador com cópia defensiva da lista de parsers específicos.
func NewRegistry(specific []domain.SitePromptParser, generic domain.SitePromptParser) *Registry {
	copied := make([]domain.SitePromptParser, 0, len(specific))
	for _, p := range specific {
		if p != nil {
			copied = append(copied, p)
		}
	}
	return &Registry{
		specific: copied,
		generic:  generic,
	}
}

// NewDefaultRegistry monta a cadeia padrão do Control Plane (ChatGPT como fonte
// específica inicial + extrator genérico de fallback estrutural).
func NewDefaultRegistry() *Registry {
	return NewRegistry([]domain.SitePromptParser{NewChatGPTParser()}, NewGenericParser())
}

// Extract executa a cadeia de parsing sobre o input validando a URL obrigatória.
func (r *Registry) Extract(input domain.PromptParseInput) domain.PromptParseResult {
	if r == nil || input.Validate() != nil || strings.TrimSpace(input.Payload) == "" {
		return domain.PromptParseResult{Mode: domain.ParseModeRaw}
	}

	for _, parser := range r.specific {
		if !parser.Matches(input.URL) {
			continue
		}
		if text, ok := parser.Parse(input); ok {
			if clean := strings.TrimSpace(text); clean != "" {
				return domain.PromptParseResult{
					Text:       clean,
					Mode:       domain.ParseModeSpecific,
					ParserName: parser.Name(),
				}
			}
		}
	}

	if r.generic != nil && r.generic.Matches(input.URL) {
		if text, ok := r.generic.Parse(input); ok {
			if clean := strings.TrimSpace(text); clean != "" {
				return domain.PromptParseResult{
					Text:       clean,
					Mode:       domain.ParseModeGeneric,
					ParserName: r.generic.Name(),
				}
			}
		}
	}

	return domain.PromptParseResult{Mode: domain.ParseModeRaw}
}

// decodeSingleJSONObject exige exatamente um objeto JSON completo e bem-formado.
// Rejeita NDJSON (múltiplos objetos), texto livre e JSON quebrado ou truncado.
func decodeSingleJSONObject(payload string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(payload)
	if !strings.HasPrefix(trimmed, "{") {
		return nil, false
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	// Garante que não há segundo objeto JSON (ex.: NDJSON de telemetria) nem lixo à direita.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return obj, true
}

// isTelemetryObject identifica eventos internos de observabilidade/analytics (como turn-analytics
// do ChatGPT) para evitar exibir mensagens de log ("Turn exchange complete") como prompt do usuário.
func isTelemetryObject(obj map[string]any) bool {
	if _, has := obj["turn_analytics"]; has {
		return true
	}
	if _, has := obj["logger"]; has {
		return true
	}
	if _, hasOAI := obj["oai"]; hasOAI {
		_, hasMessages := obj["messages"]
		_, hasPrompt := obj["prompt"]
		_, hasInput := obj["input"]
		if !hasMessages && !hasPrompt && !hasInput {
			return true
		}
	}
	return false
}

// extractFromMessages percorre o array de trás para frente buscando a última mensagem
// enviada pelo usuário ("user" ou opcionalmente "human").
func extractFromMessages(raw any, acceptHuman bool) string {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return ""
	}
	for i := len(arr) - 1; i >= 0; i-- {
		msg, ok := arr[i].(map[string]any)
		if !ok {
			continue
		}
		role := extractMessageRole(msg)
		if role != "user" && (!acceptHuman || role != "human") {
			continue
		}
		if text := extractTextValue(msg["content"]); text != "" {
			return text
		}
		if text := extractTextValue(msg["text"]); text != "" {
			return text
		}
	}
	return ""
}

func extractMessageRole(msg map[string]any) string {
	if role, ok := msg["role"].(string); ok {
		return strings.ToLower(strings.TrimSpace(role))
	}
	if sender, ok := msg["sender"].(string); ok {
		return strings.ToLower(strings.TrimSpace(sender))
	}
	if author, ok := msg["author"].(map[string]any); ok {
		if role, ok := author["role"].(string); ok {
			return strings.ToLower(strings.TrimSpace(role))
		}
	}
	return ""
}

func extractFromInput(raw any) string {
	if text := extractTextValue(raw); text != "" {
		return text
	}
	return extractFromMessages(raw, false)
}

// extractTextValue extrai texto de strings diretas, objetos content.parts[] do ChatGPT
// ou arrays de blocos estruturados [{"type":"text","text":"..."}].
func extractTextValue(raw any) string {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		if parts, ok := v["parts"].([]any); ok {
			return joinNonEmptyTextParts(parts)
		}
		if text := extractTextValue(v["text"]); text != "" {
			return text
		}
		if content := extractTextValue(v["content"]); content != "" {
			return content
		}
	case []any:
		return joinNonEmptyTextParts(v)
	}
	return ""
}

func joinNonEmptyTextParts(items []any) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		switch elem := item.(type) {
		case string:
			if s := strings.TrimSpace(elem); s != "" {
				parts = append(parts, s)
			}
		case map[string]any:
			if t, ok := elem["type"].(string); ok {
				kind := strings.ToLower(strings.TrimSpace(t))
				if kind != "" && kind != "text" && kind != "input_text" {
					continue
				}
			}
			if s, ok := elem["text"].(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					parts = append(parts, trimmed)
				}
			}
		}
	}
	return strings.Join(parts, "\n")
}
