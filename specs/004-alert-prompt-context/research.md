# Phase 0 Research: Contexto de Prompt Sanitizado nos Alertas DLP

**Feature**: `004-alert-prompt-context` | **Date**: 2026-12-08 | **Spec**: [spec.md](spec.md)

Este documento consolida as decisões técnicas de domínio, proxy, armazenamento, API e interface web para capturar, persistir e exibir contexto sanitizado de prompts com impacto mínimo de CPU e memória na estação.

---

## 1. Extração de Contexto Exclusiva em Match + Janela Centralizada Antes da Sanitização

- **Decision**: Extrair `SanitizedContext` dentro de `Policy.Evaluate` (`internal/domain/inspection.go`) **somente quando** `len(decision.MatchedRules) > 0 && p.ContextCaptureEnabled() && req.BodyTextual && len(req.BodySample) > 0`.
  - Se `len(bodyText) <= maxBytes`, usa o corpo textual inteiro como base.
  - Se `len(bodyText) > maxBytes`, localiza a primeira ocorrência no corpo (`firstStart..firstEnd`):
    - Se `firstEnd <= maxBytes`, recorta o prefixo `[0 : maxBytes]` (truncando apenas o final).
    - Se `firstEnd > maxBytes`, centraliza a janela de `maxBytes` bytes ao redor do ponto médio `(firstStart+firstEnd)/2` (truncando início e fim).
  - Ajusta os limites `start` e `end` para fronteiras válidas de runas UTF-8 (`utf8.RuneStart` / `utf8.DecodeLastRuneInString`) antes de sanitizar, evitando caracteres corrompidos.
  - Aplica sanitização **somente na janela recortada** (nunca nos `2 MB` completos): para cada correspondência de todas as regras ativas, usa `rule.Replacement` quando a ação efetiva for `replace` e `MaskSecret(match)` (4 chars + `*` ou `****`) quando for `block` ou `alert_only`, seguindo a precedência e ordenação já determinística da avaliação.
  - Se a substituição expandir o texto acima de `maxBytes`, reajusta na fronteira UTF-8 para respeitar rigorosamente o teto configurado. Quando `start > 0`, prefixa `"... "` (ou marca `ContextTruncated = true`); quando `end < len(bodyText)` ou houver corte pós-sanitização, marca `ContextTruncated = true` e sufixa `" ..."`.
- **Rationale**:
  - **Custo zero no tráfego permitido (`SC-002`)**: requisições sem violação não alocam nenhuma string nem buffer extra de contexto.
  - **CPU e memória proporcionais a `8 KB` (`<= 32 KB`), nunca a `2 MB`**: recortar antes de rodar substituições evita copiar megabytes de payload no Data Plane e protege o canal assíncrono em RAM e o `bbolt`.
  - **Visibilidade em históricos longos de IA**: centralizar a janela quando o match ocorre após `8 KB` garante que a credencial e o pedido imediato do usuário apareçam mesmo em chats longos.
- **Alternatives considered**:
  - *Sanitizar todo o `BodySample` (até 2 MB) e depois truncar*: alocação e CPU desnecessárias em uploads ou históricos extensos.
  - *Sempre cortar `[0:8KB]`*: esconderia credenciais enviadas no final de conversas longas com LLMs.

---

## 2. Campos Retrocompatíveis na Política (`*bool` + `int` com Teto Rígido de `32 KB`)

- **Decision**: Estender `domain.Policy` (`internal/domain/policy.go`) com:
  - `CaptureContext *bool` (`json:"capture_context,omitempty"`): `nil` equivale a `true` (habilitado por padrão conforme `FR-004`).
  - `MaxContextBytes int` (`json:"max_context_bytes,omitempty"`): `0` equivale a `DefaultMaxContextBytes = 8192` (`8 KB`). Valores não-zero fora do intervalo `[256, 32768]` (`MinAllowedContextBytes..MaxAllowedContextBytes`) são rejeitados na validação de domínio com `ErrInvalidMaxContextBytes`.
- **Rationale**:
  - **Compatibilidade total com políticas existentes**: políticas já gravadas no PostgreSQL (`policies.payload`), no `bbolt` (`policy_cache`) ou em arquivos JSON (`configs/policy.example.json`) não possuem esses campos e passam automaticamente a operar com `capture_context = true` e `max_context_bytes = 8192` sem quebrar deserialização nem exigir migration de dados em `policies`.
  - **Proteção contra abuso de recursos**: o teto rígido de `32 KB` impede que um administrador ou payload malformado configure megabytes por alerta na fila `bbolt` ou no PostgreSQL.
- **Alternatives considered**:
  - *`bool` primitivo para `CaptureContext`*: em Go/JSON, um `bool` ausente deserializa para `false`, desativando silenciosamente a captura em políticas antigas (violaria `FR-004`).

---

## 3. Classificação Textual vs. Binária no Proxy (`proxy/rewrite.go`)

- **Decision**: Separar `ib.textual bool` de `ib.rewritable bool` em `inspectedBody` (`internal/infrastructure/proxy/rewrite.go`):
  - `textual` é verdadeiro quando o `Content-Type` é textual (`""`, `application/json`, `+json`, `text/*`, `application/x-www-form-urlencoded`, `application/xml`, `+xml`, `application/javascript`) e o payload lido (ou descomprimido de `gzip` dentro de `maxBytes`) é UTF-8 válido.
  - Quando `truncated == true` (corpo maior que o limite de inspeção do proxy, ex.: `2 MB`), um corte arbitrário de bytes pode partir um caractere multibyte no último byte: aparar no máximo 3 bytes incompletos finais (`utf8.DecodeLastRune` com `RuneError && size == 1`) antes de testar `utf8.Valid` permite classificar textos grandes como `BodyTextual = true` sem tentar reescrevê-los (`ib.rewritable` continua `false` para preservar fail-open de streaming).
  - Cargas binárias (`image/*`, `application/octet-stream`, PDF, zips não-descomprimidos, bytes inválidos) têm `BodyTextual = false` e nunca geram contexto ilegível.
- **Rationale**:
  - Garante que prompts grandes truncados pelo limite de inspeção (`> 2 MB`) ainda possam gerar contexto sanitizado ao redor de uma ocorrência `block`/`alert_only`, enquanto binários reais são ignorados com segurança.
- **Alternatives considered**:
  - *Usar `ib.rewritable` diretamente*: ignoraria textos legítimos maiores que `2 MB` quando acionassem `block` ou `alert_only`.

---

## 4. Listagem Leve e Carregamento Sob Demanda (`GET /api/v1/alerts/{id}`)

- **Decision**:
  - Manter `GET /api/v1/alerts` enxuto: `AlertFilter.IncludeContext` padrão `false`. No PostgreSQL (`AlertStore.Query`), quando `IncludeContext == false`, a query projeta `sanitized_context <> '' AS has_context` e `context_truncated` **sem trafegar a coluna `TEXT` `sanitized_context`** do banco nem na resposta JSON (`alertListItem` expõe `has_context` e `context_truncated`, omitindo `sanitized_context` e `raw_secret`).
  - Adicionar `GET /api/v1/alerts/{id}` autenticado por `AdminBearerAuth` (`C2_ADMIN_TOKEN`), com `Cache-Control: no-store`, retornando `alertDetailResponse` contendo `sanitized_context`, `context_truncated`, `has_context` e `has_raw_secret` (sem `raw_secret`).
  - **Sem registro em `audit_logs` para `GET /api/v1/alerts/{id}`**: como `sanitized_context` já está mascarado/substituído e não contém texto claro de credenciais (`FR-002`), abrir detalhes para triagem não polui `audit_logs` nem bloqueia leitura rotineira; a revelação de segredos em claro (`POST /api/v1/alerts/{id}/reveal`) e a exportação (`GET /api/v1/alerts/export`, que usa `IncludeContext = true`) mantêm auditoria fail-closed obrigatória.
- **Rationale**:
  - Reduz drasticamente memória, banda e tempo de renderização quando há até 500 alertas na tabela, atendendo `FR-006`.
- **Alternatives considered**:
  - *Embutir `sanitized_context` em `GET /api/v1/alerts`*: até `500 × 32 KB = 16 MB` de JSON por refresh da tabela.
  - *Exigir `audit_logs` para ler contexto sanitizado*: introduziria atrito desnecessário na triagem normal, já que nenhum segredo em claro é exposto.

---

## 5. Persistência Incremental no PostgreSQL (`003_alert_prompt_context.sql`) e `bbolt`

- **Decision**:
  - Criar `internal/infrastructure/storage/postgres/migrations/003_alert_prompt_context.sql` adicionando duas colunas em `alerts`:
    - `sanitized_context TEXT NOT NULL DEFAULT ''`
    - `context_truncated BOOLEAN NOT NULL DEFAULT FALSE`
  - Alertas legados recebem automaticamente `''` e `FALSE` sem downtime nem backfill, exibindo aviso amigável no modal (`has_context === false`).
  - `BBoltStore` (`internal/infrastructure/storage/bbolt_store.go`) serializa `domain.SecurityAlert` em JSON; como `SanitizedContext` é limitado no máximo a `32 KB` e já chega sanitizado, persiste transparentemente na fila offline sem alteração de schema do `bbolt`.
- **Rationale**:
  - Reutiliza o executor automático de migrations via `embed.FS` e mantém compatibilidade direta com `ON CONFLICT (id) DO NOTHING`.
- **Alternatives considered**:
  - *Tabela separada `alert_contexts`*: adicionaria `JOIN`s sem benefício relevante para um payload textual pequeno já opcional/sob demanda.

---

## 6. Segurança de Renderização, Exportação e Canal Telegram (`FR-006`, `FR-008`, `FR-010`)

- **Decision**:
  - **Console Web (`c2web`)**: `<pre id="alert-context-pre">` atualizado exclusivamente via `.textContent` (nunca `innerHTML`), respeitando CSP `script-src 'self'`. Quando `has_context === false`, exibe `"Contexto de prompt indisponível (evento legado, binário ou captura desativada)."` sem disparar requisição extra para `/api/v1/alerts/{id}`.
  - **Exportação (`alerts-export.js` + `GET /api/v1/alerts/export`)**: inclui `sanitized_context` e `context_truncated` no JSON e no CSV (protegido por `sanitizeCSVCell` contra *formula injection*).
  - **Telegram e Logs Técnicos**: `internal/infrastructure/telegram/client.go` permanece intocado (nunca inclui `SanitizedContext` nem `RawSecret`), e nenhum logger (`slog`) registra `SanitizedContext` ou `RawSecret`.
- **Rationale**:
  - Impede XSS armazenado caso o prompt contenha HTML/JS, previne CSV injection no Excel/LibreOffice e mantém zero vazamento em logs/Telegram.
- **Alternatives considered**:
  - *Renderizar markdown/HTML no contexto*: introduziria superfície de XSS sem valor para triagem técnica de prompts.
