# Research & Architectural Decisions: Parsing de Prompt e Visualização Bruta no Painel

**Feature**: `005-panel-prompt-parsing`  
**Date**: 2026-12-08  
**Spec**: [spec.md](spec.md)

## D1 — Onde executar o parsing (Control Plane Go vs. Frontend JS)

- **Decision**: Executar o parsing **server-side em Go** dentro do Control Plane (`cmd/c2`), sob demanda ao atender `GET /api/v1/alerts/{id}`, devolvendo na mesma resposta tanto o resultado extraído (`parsed_prompt`, `parse_mode`, `parser_name`) quanto o payload bruto sanitizado original (`sanitized_context`) para alimentar o botão **Ver bruto** na SPA.
- **Rationale**:
  1. **Padronização via interface Go/DDD**: Atende diretamente ao requisito de definir uma interface padrão extensível em Go (`domain.SitePromptParser`) com validação e testes unitários nativos na esteira `go test -race ./...`, sem introduzir toolchain JavaScript (Node/npm) no repositório.
  2. **Zero impacto no Data Plane e no Telegram (`FR-001`)**: `cmd/agent`, `internal/infrastructure/proxy` e `internal/infrastructure/telegram` permanecem 100% inalterados, preservando latência local `< 50 ms` p95 e zero alocação extra na estação do usuário.
  3. **Zero migration SQL e retroatividade imediata**: Opera sobre `sanitized_context` e `url` já armazenados na tabela `alerts` pela feature `004-alert-prompt-context`, funcionando automaticamente inclusive para alertas já persistidos no PostgreSQL e atualizando a extração imediatamente quando novos sites forem adicionados ao Control Plane.
- **Alternatives considered**:
  - *Parsing apenas em JavaScript no `c2web`*: Rejeitado por dificultar a padronização de contratos tipados de sites em Go e impedir validação unitária direta na esteira Go (`go test -race`).
  - *Parsing na estação (`cmd/agent`) ou na ingestão (`POST /api/v1/alerts`)*: Rejeitado por violar `FR-001` (escopo exclusivo no Painel), adicionar CPU no Data Plane ou congelar o resultado extraído no banco impedindo reinterpretação quando novos parsers forem adicionados.

---

## D2 — Contrato da Interface Padrão de Parsers (`domain.SitePromptParser`) com URL obrigatória

- **Decision**: Definir em `internal/domain/prompt_parser.go` (usando exclusivamente biblioteca padrão Go) os seguintes contratos:
  - Value Object `PromptParseInput{URL string, Payload string}` com validação estrutural obrigatória da URL (`Validate() error` retornando `ErrEmptyParseURL` quando `URL` estiver vazia/branca) e helper de normalização de host (`NormalizedHost() string`).
  - Enum `PromptParseMode` (`ParseModeSpecific = "specific"`, `ParseModeGeneric = "generic"`, `ParseModeRaw = "raw"`).
  - Value Object `PromptParseResult{Text string, Mode PromptParseMode, ParserName string}` com `HasParsedPrompt() bool`.
  - Interface padrão de site **`SitePromptParser`**:
    - `Name() string` — identificador único e estável do parser (ex.: `"chatgpt.com"`, `"generic"`).
    - `Matches(rawURL string) bool` — avalia se o parser se aplica à URL obrigatória de origem do alerta.
    - `Parse(input PromptParseInput) (string, bool)` — extrai o prompt/mensagem do payload sanitizado; retorna `("", false)` em qualquer falha ou ausência de mensagem útil.
  - Porta de extração **`PromptExtractor`**: `Extract(input PromptParseInput) PromptParseResult`, implementada pelo `Registry` em `internal/infrastructure/promptparser`.
- **Rationale**:
  - Garante que **todo** parser de site dependa explicitamente da `URL` obrigatória (`Matches(rawURL)` + `PromptParseInput.Validate()`).
  - Receber `PromptParseInput` (struct) em vez de parâmetros posicionais permite acrescentar campos futuros (ex.: `Method`, `ContentType`) sem quebrar implementações existentes de `SitePromptParser`.
  - Composição explícita em `NewDefaultRegistry()` segue o Princípio I da Constituição (interfaces no domínio, implementações implícitas na infraestrutura, injeção de dependências em `cmd/c2/main.go`) e padroniza a adição de novos sites em 3 passos objetivos.
- **Alternatives considered**:
  - *Assinatura posicional `Parse(url, payload string)`*: Rejeitada por gerar *breaking change* caso metadados adicionais da requisição precisem ser passados aos parsers futuros.
  - *Auto-registro global via `init()`*: Rejeitada por introduzir estado global implícito e ordem de prioridade não determinística entre parsers.

---

## D3 — Estratégia do Parser Específico para ChatGPT (`ChatGPTParser`)

- **Decision**: Implementar `ChatGPTParser` (`Name() = "chatgpt.com"`) em `internal/infrastructure/promptparser/chatgpt.go` cobrindo os hosts `chatgpt.com`, `*.chatgpt.com` e `chat.openai.com` (normalizados via `net/url` + `domain.NormalizeHost`). No `Parse(input)`:
  1. Executar `json.Unmarshal` estrito em objeto JSON único sobre `input.Payload`. Payloads em NDJSON (múltiplas linhas), JSON corrompido por substituição em números decimais (ex.: `45453.{CPF}`) ou truncados falham no `Unmarshal` e retornam `("", false)` sem `panic`, caindo para fallback `raw`.
  2. **Rejeição explícita de telemetria/observabilidade**: caso o objeto JSON possua campos típicos de eventos internos do cliente web (`"turn_analytics"`, `"logger"`, ou `"oai"` sem `"messages"`/`"prompt"`/`"input"`), retornar imediatamente `("", false)` para impedir que mensagens internas como `"Turn exchange complete"` ou `"Turn latency observation"` sejam exibidas como se fossem prompts do usuário.
  3. **Extração determinística da mensagem do usuário**:
     - Formato web ChatGPT (`/backend-api/conversation` e `/backend-api/f/conversation`): percorre o array `"messages"` de trás para frente buscando o último item com `author.role == "user"` (ou `role == "user"`), extraindo e concatenando (com `"\n"`) todas as strings não vazias de `content.parts[]` (cobrindo `content_type: "text"` e `"multimodal_text"` onde `parts` combina texto e objetos de anexo).
     - Formato OpenAI Chat / Responses: em `"messages"`, aceita também `content` string direta ou array de blocos `[{"type":"text","text":"..."}]`; em seguida verifica `"input"` (string direta ou array de mensagens `role == "user"`) e, por fim, campo de topo `"prompt"` (string não vazia).
- **Rationale**: Cobre as requisições reais de envio de prompt do ChatGPT web e API, protegendo contra falsos positivos das requisições paralelas de telemetria (`turn-analytics`) e degradando com segurança para o payload bruto sanitizado em NDJSON/truncamento.
- **Alternatives considered**:
  - *Extração por expressão regular sobre JSON bruto*: Rejeitada por fragilidade com escapes JSON (`\"`, `\n`, `\uXXXX`), chaves duplicadas e risco de confundir `"message":"Turn exchange complete"` de telemetria com prompt real.

---

## D4 — Estratégia do Parser Genérico (`GenericParser`) e Fallback Bruto

- **Decision**: Implementar `GenericParser` (`Name() = "generic"`) em `internal/infrastructure/promptparser/generic.go` satisfazendo a mesma interface `SitePromptParser` (`Matches(rawURL)` exige URL válida não vazia). O `Parse` tenta:
  1. **Objeto JSON** com guarda anti-telemetria: se o objeto JSON contiver `"turn_analytics"` ou `"logger"`, rejeita antes de avaliar `"message"` (evitando falso positivo em logs estruturados); caso contrário busca chaves comuns de topo em ordem de prioridade (`"prompt"`, `"message"`, `"input"`, `"query"`, `"text"`, `"content"`), aceitando string direta, `content.parts` ou blocos `type == "text"`, ou array `"messages"` selecionando a última mensagem de `role`/`sender`/`author.role` ∈ `{"user", "human"}`.
  2. **Formulário `application/x-www-form-urlencoded`** simples (sem quebras de linha brutas de texto livre e contendo pares `chave=valor` válidos) buscando as mesmas chaves (`prompt`, `message`, `input`, `query`, `text`, `content`).
  Qualquer payload NDJSON, texto livre sem estrutura, formato binário/desconhecido ou JSON truncado retorna `("", false)`. O `Registry` devolve então `PromptParseResult{Mode: domain.ParseModeRaw}` e o Painel exibe automaticamente o `sanitized_context` bruto.
- **Rationale**: Entrega suporte imediato para outras origens sem criar parsers específicos prematuros (respeitando `FR-003`), evita confundir logs JSON com mensagens de usuário e garante 100% de fallback seguro para payload bruto (`FR-006`).
- **Alternatives considered**:
  - *Aceitar `"message"` incondicionalmente no genérico*: Rejeitada após observar evento real de telemetria do ChatGPT contendo `"logger":{"name":"turn-analytics"},"message":"Turn exchange complete"`.

---

## D5 — Contrato da API (`c2api`) e UX do Botão "Ver bruto" (`c2web`)

- **Decision**:
  1. Estender `IngestAlertUseCase` com `WithPromptExtractor(extractor domain.PromptExtractor)` e o método `GetDetail(ctx, id) (*AlertDetail, error)` (mantendo `GetByID` intacto para compatibilidade interna).
  2. Estender `alertDetailResponse` em `GET /api/v1/alerts/{id}` (`internal/infrastructure/c2api/router.go`) de forma 100% retrocompatível adicionando os campos opcionais `parsed_prompt`, `parse_mode` (`"specific" | "generic" | "raw"`) e `parser_name`, **mantendo** `sanitized_context` completo para o botão **Ver bruto** e mantendo `raw_secret` estritamente omitido (`POST /reveal` continua exclusivo).
  3. No `#alert-modal` do `c2web` (`index.html`, `styles.css`, `app.js`):
     - Quando `parse_mode !== "raw"` e `parsed_prompt` não for vazio: exibir `parsed_prompt` por padrão em `#alert-context-pre` (via `.textContent`), exibir o badge discreto `#alert-context-parse-badge` (`Extraído: chatgpt.com` ou `Extraído: genérico`) e exibir o botão `#alert-context-toggle-raw-btn` com rótulo `"Ver bruto"` (alternando para `"Ver prompt extraído"` ao clicar).
     - Quando `parse_mode === "raw"`: exibir `sanitized_context` diretamente, ocultar `#alert-context-toggle-raw-btn` e exibir badge `"Payload bruto"`.
     - Quando `has_context === false`: manter aviso amigável legado e ocultar ambos os botões/badges de parsing.
     - Ao abrir outro alerta ou fechar o modal, reiniciar imediatamente o estado de alternância (`showingRaw = false`).
- **Rationale**: Evita nova requisição HTTP ao clicar em **Ver bruto** (troca instantânea em memória no cliente), mantém retrocompatibilidade total com clientes existentes da API, respeita CSP estrita (`script-src 'self'`, `.textContent` anti-XSS) e funciona nos dois temas (`oni-purple-ops` e `classic-corporate`).
- **Alternatives considered**:
  - *Novo endpoint `GET /api/v1/alerts/{id}/raw`*: Rejeitado por adicionar latência e complexidade de rede desnecessária, visto que `sanitized_context` já possui teto rígido de `32 KB` e já é carregado sob demanda apenas quando o analista abre o modal.
