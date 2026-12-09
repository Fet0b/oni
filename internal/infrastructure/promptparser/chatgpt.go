package promptparser

import (
	"strings"

	"github.com/Fet0b/oni/internal/domain"
)

// ChatGPTParser extrai o prompt do usuário a partir de requisições do ChatGPT
// (chatgpt.com, *.chatgpt.com e chat.openai.com), ignorando eventos internos de telemetria.
type ChatGPTParser struct{}

// NewChatGPTParser instancia o parser específico do ChatGPT.
func NewChatGPTParser() *ChatGPTParser {
	return &ChatGPTParser{}
}

// Name identifica a fonte específica nos metadados devolvidos ao Painel de Controle.
func (p *ChatGPTParser) Name() string {
	return "chatgpt.com"
}

// Matches restringe este parser aos domínios do ChatGPT a partir da URL obrigatória.
func (p *ChatGPTParser) Matches(rawURL string) bool {
	host := domain.PromptParseInput{URL: rawURL}.NormalizedHost()
	if host == "" {
		return false
	}
	return host == "chatgpt.com" || strings.HasSuffix(host, ".chatgpt.com") || host == "chat.openai.com"
}

// Parse extrai a última mensagem do usuário de conversas ChatGPT (/backend-api/f/conversation,
// /backend-api/conversation, Responses/Completions) rejeitando telemetria turn-analytics e NDJSON.
func (p *ChatGPTParser) Parse(input domain.PromptParseInput) (string, bool) {
	if input.Validate() != nil || !p.Matches(input.URL) {
		return "", false
	}

	obj, ok := decodeSingleJSONObject(input.Payload)
	if !ok || isTelemetryObject(obj) {
		return "", false
	}

	if text := extractFromMessages(obj["messages"], false); text != "" {
		return text, true
	}
	if text := extractFromInput(obj["input"]); text != "" {
		return text, true
	}
	if text := extractTextValue(obj["prompt"]); text != "" {
		return text, true
	}
	return "", false
}
