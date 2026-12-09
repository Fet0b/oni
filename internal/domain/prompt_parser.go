package domain

import (
	"errors"
	"net/url"
	"strings"
)

// PromptParseMode identifica como o Painel de Controle obteve o conteúdo exibido ao analista.
type PromptParseMode string

const (
	// ParseModeSpecific indica extração bem-sucedida por um parser específico do site de origem.
	ParseModeSpecific PromptParseMode = "specific"
	// ParseModeGeneric indica extração bem-sucedida pelo parser genérico de fallback estrutural.
	ParseModeGeneric PromptParseMode = "generic"
	// ParseModeRaw indica exibição direta do payload bruto sanitizado (sem parsing ou sob demanda).
	ParseModeRaw PromptParseMode = "raw"
)

// ErrEmptyParseURL é o erro sentinela retornado quando uma requisição de parsing não informa
// uma URL obrigatória válida para roteamento por site.
var ErrEmptyParseURL = errors.New("prompt parse requires non-empty URL")

// PromptParseInput é o Value Object de entrada para extração de prompts no Painel de Controle.
// Encapsula os dados em struct para permitir evolução futura sem quebrar implementações
// existentes de SitePromptParser. URL é obrigatória.
type PromptParseInput struct {
	URL     string
	Payload string
}

// NormalizedHost extrai e normaliza o hostname da URL obrigatória (lowercase, sem porta nem colchetes).
// Retorna "" quando a URL estiver ausente ou malformada.
func (in PromptParseInput) NormalizedHost() string {
	raw := strings.TrimSpace(in.URL)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return ""
	}

	target := raw
	if !strings.Contains(raw, "://") {
		target = "https://" + raw
	}
	u, err := url.Parse(target)
	if err != nil || u == nil || strings.TrimSpace(u.Host) == "" {
		return ""
	}
	host := NormalizeHost(u.Host)
	if host == "" || strings.ContainsAny(host, "/?#\\") {
		return ""
	}
	return host
}

// Validate garante a invariante obrigatória de URL antes de executar qualquer parser de site.
func (in PromptParseInput) Validate() error {
	if in.NormalizedHost() == "" {
		return ErrEmptyParseURL
	}
	return nil
}

// PromptParseResult representa o resultado da cadeia de extração no Painel de Controle.
type PromptParseResult struct {
	Text       string
	Mode       PromptParseMode
	ParserName string
}

// HasParsedPrompt informa se algum extrator (específico ou genérico) isolou um prompt válido.
func (r PromptParseResult) HasParsedPrompt() bool {
	return r.Mode != ParseModeRaw && r.Mode != "" && strings.TrimSpace(r.Text) != ""
}

// SitePromptParser define a interface padrão do Oni para parsers de prompts por site.
// Em Go, qualquer struct na camada internal/infrastructure que implementar estes três métodos
// satisfaz esta interface implicitamente (sem palavra-chave "implements"), preservando a
// inversão de dependência do DDD.
type SitePromptParser interface {
	// Name retorna o identificador único e estável da origem (ex.: "chatgpt.com", "generic").
	Name() string
	// Matches decide se este parser se aplica à URL obrigatória informada.
	Matches(rawURL string) bool
	// Parse extrai somente o texto do prompt/mensagem a partir do payload sanitizado.
	// Deve retornar ("", false) sem panic caso o payload não seja reconhecido ou esteja truncado.
	Parse(input PromptParseInput) (prompt string, ok bool)
}

// PromptExtractor define a porta de saída usada pelo caso de uso do Control Plane para
// orquestrar a cadeia determinística (parsers específicos -> parser genérico -> fallback bruto).
type PromptExtractor interface {
	Extract(input PromptParseInput) PromptParseResult
}
