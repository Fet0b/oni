# Data Model & Module Contracts: Parsing de Prompt e Visualização Bruta no Painel

**Feature**: `005-panel-prompt-parsing`  
**Date**: 2026-12-08  
**Spec**: [spec.md](spec.md)

## 1. Domínio (`internal/domain/prompt_parser.go`)

Núcleo puro utilizando exclusivamente a biblioteca padrão do Go (`errors`, `net/url`, `strings`).

### 1.1 Constantes, Erros e Value Objects

| Símbolo | Tipo | Valores / Campos | Regras e Invariantes |
|---|---|---|---|
| `PromptParseMode` | `string` | `ParseModeSpecific = "specific"`<br>`ParseModeGeneric = "generic"`<br>`ParseModeRaw = "raw"` | Indica a origem da visão padrão calculada pelo extrator |
| `ErrEmptyParseURL` | `error` | `errors.New("prompt parse requires non-empty URL")` | Retornado quando `PromptParseInput.Validate()` recebe `URL` vazia ou sem host válido |
| `PromptParseInput` | `struct` | `URL string`<br>`Payload string` | `URL` é **obrigatória** (`Validate()` exige URL não vazia e parseável com host via `net/url` + fallback de normalização); `Payload` contém o `sanitized_context` |
| `PromptParseResult` | `struct` | `Text string`<br>`Mode PromptParseMode`<br>`ParserName string` | Quando `Mode` for `specific` ou `generic`, `Text` traz somente o prompt/mensagem extraído; quando `Mode == raw`, `Text == ""` e `ParserName == ""` |

Métodos auxiliares em `internal/domain/prompt_parser.go`:
- `(in PromptParseInput) Validate() error`: rejeita `URL` vazia ou sem host identificável retornando `ErrEmptyParseURL`.
- `(in PromptParseInput) NormalizedHost() string`: extrai o host da URL (suportando URLs com esquema `https://chatgpt.com/...` ou `host:porta`) e normaliza via `NormalizeHost`.
- `(r PromptParseResult) HasParsedPrompt() bool`: retorna `r.Mode != ParseModeRaw && strings.TrimSpace(r.Text) != ""`.

### 1.2 Interface Padrão de Parsers de Sites e Porta de Extração

```go
// SitePromptParser define o contrato padrão para parsers de prompts por origem (site).
// Implementações vivem em internal/infrastructure/promptparser e satisfazem esta interface
// implicitamente em Go.
type SitePromptParser interface {
    Name() string
    Matches(rawURL string) bool
    Parse(input PromptParseInput) (prompt string, ok bool)
}

// PromptExtractor orquestra a cadeia de extração (específicos -> genérico -> raw)
// para o caso de uso do Control Plane.
type PromptExtractor interface {
    Extract(input PromptParseInput) PromptParseResult
}
```

---

## 2. Aplicação (`internal/application/ingest_alert.go`)

Estende `IngestAlertUseCase` mantendo 100% das dependências restritas a `internal/domain`.

| Símbolo | Tipo / Assinatura | Comportamento |
|---|---|---|
| `AlertDetail` | `struct { Alert *domain.SecurityAlert; Parsed domain.PromptParseResult }` | Agrupa o alerta carregado do repositório e o resultado da extração do prompt |
| `WithPromptExtractor` | `(uc *IngestAlertUseCase) WithPromptExtractor(extractor domain.PromptExtractor) *IngestAlertUseCase` | Injeta opcionalmente o orquestrador de parsing sem quebrar construtores existentes |
| `GetDetail` | `(uc *IngestAlertUseCase) GetDetail(ctx context.Context, id string) (*AlertDetail, error)` | Busca o alerta via `GetByID`; se `Alert.SanitizedContext != ""` e `uc.extractor != nil`, executa `Extract(PromptParseInput{URL: Alert.URL, Payload: Alert.SanitizedContext})`; caso contrário devolve `Mode: ParseModeRaw` |

> **Nota de segurança**: `GetDetail` continua **sem** acessar `RawSecret` na resposta do detalhe (`raw_secret` permanece isolado em `RevealAlert`) e não grava logs com `SanitizedContext` ou `Parsed.Text`.

---

## 3. Infraestrutura — Cadeia de Parsers (`internal/infrastructure/promptparser/`)

| Tipo | Arquivo | `Name()` | Regra de `Matches(rawURL)` | Estratégia de `Parse(input)` |
|---|---|---|---|---|
| `Registry` | `registry.go` | — | Itera `specific` na ordem de registro e depois `generic` | Valida `input.Validate()`; se inválida ou `Payload == ""`, retorna `ParseModeRaw`. Primeiro específico cujo `Matches(input.URL)` e `Parse(input)` retornam `true` vence com `ParseModeSpecific`. Senão tenta `generic` (`ParseModeGeneric`). Falhando todos, retorna `ParseModeRaw`. |
| `ChatGPTParser` | `chatgpt.go` | `"chatgpt.com"` | Host normalizado igual a `chatgpt.com`, sufixo `.chatgpt.com` ou `chat.openai.com` | `json.Unmarshal` estrito em objeto JSON único (NDJSON ou JSON quebrado por substituição em floats ex. `45453.{CPF}` ⇒ `("", false)`). Rejeita eventos de telemetria (`turn_analytics`, `logger`, ou `oai` sem campos de prompt). Extrai último item `author.role=="user"`/`role=="user"` de `messages` (`content.parts[]` strings, `content` string ou blocos `type=="text"`), senão `input` ou `prompt`. |
| `GenericParser` | `generic.go` | `"generic"` | Qualquer `rawURL` válida com host não vazio | Rejeita eventos de telemetria JSON (`turn_analytics`, `logger`) antes de ler `"message"`. (1) Objeto JSON com chaves `"prompt"`, `"message"`, `"input"`, `"query"`, `"text"`, `"content"` (`parts`/blocos `text`) ou array `"messages"` (`user`/`human`); (2) formulário `url.ParseQuery` válido (sem quebras de linha brutas) com as mesmas chaves. Texto livre, NDJSON ou truncado ⇒ `("", false)`. |

---

## 4. DTO da API HTTP (`internal/infrastructure/c2api/router.go`)

Extensão estritamente aditiva e retrocompatível de `alertDetailResponse` (`GET /api/v1/alerts/{id}`):

| Campo JSON | Tipo JSON | Obrigatório | Origem / Observação |
|---|---|---|---|
| `id`, `timestamp`, `username`, `hostname`, `url`, `policy_version`, `rule_ids`, `action`, `masked_snippet`, `has_raw_secret`, `has_context`, `sanitized_context`, `context_truncated` | *(existentes)* | Sim (conforme 004) | Mantidos intactos; `sanitized_context` fornece o conteúdo completo para o botão **Ver bruto** |
| `parsed_prompt` | `string` *(omitempty)* | Não | Preenchido apenas quando `parse_mode` é `"specific"` ou `"generic"` |
| `parse_mode` | `string` (`specific` \| `generic` \| `raw`) | Sim (`"raw"` padrão) | Indica qual visão padrão deve ser exibida e se o botão **Ver bruto** deve aparecer |
| `parser_name` | `string` *(omitempty)* | Não | Nome do parser vencedor (`"chatgpt.com"` ou `"generic"`); omitido em `"raw"` |

> `GET /api/v1/alerts` (listagem), `POST /api/v1/alerts` (ingestão), `POST /api/v1/alerts/{id}/reveal` e `GET /api/v1/alerts/export` **não** sofrem alterações de schema.

---

## 5. Estado da UI do Painel (`internal/infrastructure/c2web/static/assets/app.js`)

### 5.1 Objeto de Estado `alertModalContextView`

| Campo | Tipo JS | Valor Inicial | Descrição |
|---|---|---|---|
| `rawText` | `string` | `""` | Valor de `detail.sanitized_context` |
| `parsedText` | `string` | `""` | Valor de `detail.parsed_prompt` |
| `parseMode` | `string` | `"raw"` | `"specific"`, `"generic"` ou `"raw"` |
| `parserName` | `string` | `""` | `"chatgpt.com"`, `"generic"` ou `""` |
| `showingRaw` | `boolean` | `false` | Estado de alternância do botão **Ver bruto**; sempre reiniciado para `false` ao abrir/fechar o modal |

### 5.2 Máquina de Estados da Visualização de Contexto

```text
[Modal Aberto]
   ├─ has_context == false ──────────────────────────▶ [Legado/Indisponível] (botão oculto, badge oculto)
   └─ has_context == true ──(GET /alerts/{id})──▶
         ├─ parse_mode == "raw" ou parsed_prompt == "" ─▶ [Fallback Bruto]
         │     pre = sanitized_context | badge = "Payload bruto" | botão = oculto
         └─ parse_mode in ("specific", "generic") ───────▶ [Visão Extraída (Padrão)]
               pre = parsed_prompt | badge = "Extraído (<parser_name>)" | botão = "Ver bruto"
                  │
                  ├──(Clique "Ver bruto")──────────────▶ [Visão Bruta Sob Demanda]
                  │     pre = sanitized_context | badge = "Payload bruto" | botão = "Ver prompt extraído"
                  │
                  └──(Clique "Ver prompt extraído")────▶ volta para [Visão Extraída (Padrão)]
```

---

## 6. Persistência (`PostgreSQL` e `bbolt`)

- **Nenhuma alteração**: `003_alert_prompt_context.sql` e os buckets `bbolt` existentes já atendem integralmente esta feature sem alterações de schema ou migration.
