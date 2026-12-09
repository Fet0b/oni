# Contrato da Interface Padrão de Parsers de Sites (`SitePromptParser`)

**Feature**: `005-panel-prompt-parsing`  
**Camada DDD**: Porta e Value Objects em `internal/domain`; implementações concretas em `internal/infrastructure/promptparser`.

## 1. Objetivo

Padronizar a extração de prompts/mensagens no Painel de Controle de modo que adicionar suporte a um novo site no futuro exija implementar um único contrato pequeno, seguro, testável e dependente de uma **URL obrigatória**.

---

## 2. Contrato de Domínio (`internal/domain/prompt_parser.go`)

### 2.1 Entrada Obrigatória (`PromptParseInput`)

```go
type PromptParseInput struct {
    URL     string // OBRIGATÓRIA: URL completa (ou host:porta) de origem do alerta
    Payload string // Payload sanitizado capturado do corpo da requisição
}
```

**Regras obrigatórias de `PromptParseInput`**:
1. `URL` **MUST** estar preenchida e identificar um host válido (`Validate()` retorna `ErrEmptyParseURL` quando vazia, somente espaços ou sem host parseável).
2. `Payload` já chega **sanitizado** do armazenamento do Control Plane (`sanitized_context`). Parsers **NEVER** operam sobre `raw_secret` nem desfazem máscaras.

### 2.2 Interface Padrão de Site (`SitePromptParser`)

```go
type SitePromptParser interface {
    // Name retorna o identificador único e estável da fonte (ex.: "chatgpt.com", "generic").
    Name() string

    // Matches indica se este parser é aplicável à URL obrigatória informada.
    Matches(rawURL string) bool

    // Parse extrai somente o texto do prompt/mensagem a partir do payload sanitizado.
    // Retorna ("", false) caso o formato não seja reconhecido, seja telemetria interna,
    // esteja truncado ou vazio.
    Parse(input PromptParseInput) (string, bool)
}
```

### 2.3 Orquestrador (`PromptExtractor`) e Resultado (`PromptParseResult`)

```go
type PromptExtractor interface {
    Extract(input PromptParseInput) PromptParseResult
}
```

Ordem determinística executada pelo `Registry` (`internal/infrastructure/promptparser/registry.go`):
1. Valida `input.Validate()`; se falhar ou se `strings.TrimSpace(input.Payload) == ""`, retorna imediatamente `PromptParseResult{Mode: ParseModeRaw}`.
2. Percorre a lista de parsers específicos na ordem de registro (nesta entrega, apenas `ChatGPTParser`):
   - Se `parser.Matches(input.URL)` for `true`, chama `parser.Parse(input)`.
   - Se retornar `(text, true)` com `strings.TrimSpace(text) != ""`, retorna `PromptParseResult{Text: text, Mode: ParseModeSpecific, ParserName: parser.Name()}`.
   - Se retornar `("", false)` (ex.: evento de telemetria `turn-analytics`, NDJSON ou JSON truncado), continua para o próximo parser específico ou para o genérico.
3. Executa o parser genérico (`GenericParser`):
   - Se `generic.Matches(input.URL)` e `generic.Parse(input)` retornarem `(text, true)` não vazio, retorna `PromptParseResult{Text: text, Mode: ParseModeGeneric, ParserName: generic.Name()}`.
4. Fallback final obrigatório: retorna `PromptParseResult{Text: "", Mode: ParseModeRaw, ParserName: ""}`.

---

## 3. Regras de Segurança e Qualidade para Qualquer Novo Parser

1. **Zero dependências externas no domínio**: novas implementações ficam exclusivamente em `internal/infrastructure/promptparser` usando biblioteca padrão Go (`encoding/json`, `net/url`, `strings`).
2. **Sem `panic` nem efeitos colaterais**: parsers devem ser puros, determinísticos, *thread-safe* (sem estado mutável compartilhado) e incapazes de entrar em `panic` diante de JSON malformado, NDJSON, truncamento ou chaves inesperadas.
3. **Sem chamadas de rede ou disco**: parsers analisam apenas `input.URL` e `input.Payload` em memória.
4. **Rejeição de telemetria interna**: parsers não devem confundir eventos de observabilidade/analytics (como `turn_analytics` / `logger` no ChatGPT) com prompts digitados pelo usuário.
5. **Degradação conservadora**: na dúvida (JSON truncado, campo vazio, tipo inesperado), retornar `("", false)` para permitir fallback ao genérico ou ao payload bruto sanitizado.
6. **Preservação literal do texto sanitizado**: o texto retornado não deve alterar caracteres do prompt do usuário além de remover o envelope estrutural e normalizar espaços externos (`strings.TrimSpace`).

---

## 4. Como Adicionar um Novo Site no Futuro (Guia Padrão em 3 Passos)

Quando desejar suportar outro site específico além do `chatgpt.com` (por exemplo, `claude.ai`):

1. **Implementar `domain.SitePromptParser`** em `internal/infrastructure/promptparser/<site>.go`:
   - `Name()` retornando o domínio canônico (ex.: `"claude.ai"`).
   - `Matches(rawURL string) bool` checando o host normalizado.
   - `Parse(input domain.PromptParseInput) (string, bool)` extraindo o prompt de forma segura.
2. **Escrever table-driven tests** em `internal/infrastructure/promptparser/<site>_test.go` cobrindo: match de URL e subdomínio, formato esperado, múltiplas mensagens, eventos de telemetria rejeitados, JSON truncado, payload inválido e preservação de mascaramento.
3. **Registrar na lista `specific`** em `NewDefaultRegistry()` dentro de `internal/infrastructure/promptparser/registry.go`.
