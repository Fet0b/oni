# Data Model: Contexto de Prompt Sanitizado nos Alertas DLP

**Feature**: `004-alert-prompt-context`  
**Date**: 2026-12-08  
**Spec**: [spec.md](spec.md)

## 1. Entidades e Value Objects de Domínio (`internal/domain`)

### 1.1 Extensões em `Policy` (`internal/domain/policy.go`)

Constantes e erro sentinela adicionados em `internal/domain`:

- `DefaultMaxContextBytes = 8192` (`8 KB` — padrão quando `MaxContextBytes == 0`)
- `MinAllowedContextBytes = 256` (limite mínimo aceito quando configurado)
- `MaxAllowedContextBytes = 32768` (`32 KB` — teto rígido máximo por evento, `FR-004`)
- `ErrInvalidMaxContextBytes`: retornado quando `MaxContextBytes != 0 && (MaxContextBytes < 256 || MaxContextBytes > 32768)`

| Campo | Tipo Go | JSON | Padrão / Obrigatório | Regras de Validação |
|---|---|---|---|---|
| `CaptureContext` | `*bool` | `capture_context,omitempty` | Opcional (`nil` ⇒ `true`) | Quando `false`, desativa captura de contexto para todos os domínios (`FR-004`) |
| `MaxContextBytes` | `int` | `max_context_bytes,omitempty` | Opcional (`0` ⇒ `8192`) | Se `!= 0`, deve estar entre `256` e `32768` inclusive (`ErrInvalidMaxContextBytes`) |

Métodos auxiliares imutáveis em `Policy`:

- `ContextCaptureEnabled() bool`: retorna `p != nil && (p.CaptureContext == nil || *p.CaptureContext)`.
- `EffectiveMaxContextBytes() int`: retorna `DefaultMaxContextBytes` se `MaxContextBytes == 0`, caso contrário `p.MaxContextBytes`.

---

### 1.2 Extensões em `InspectionRequest` e `InspectionDecision` (`internal/domain/inspection.go`)

#### `InspectionRequest`

| Campo | Tipo Go | Descrição |
|---|---|---|
| `BodyTextual` | `bool` | Indica se `BodySample` representa conteúdo textual válido (UTF-8, após eventual descompressão `gzip`), excluindo cargas binárias (`FR-005`) |

#### `InspectionDecision`

| Campo | Tipo Go | Descrição |
|---|---|---|
| `SanitizedContext` | `string` | Recorte textual sanitizado de até `EffectiveMaxContextBytes()` bytes com ocorrências `replace` substituídas por `Replacement` e ocorrências `block`/`alert_only` mascaradas via `MaskSecret` (`FR-001`, `FR-003`) |
| `ContextTruncated` | `bool` | Indica se o corpo textual original excedeu `EffectiveMaxContextBytes()` e sofreu corte na janela inicial ou centralizada |

**Invariantes de extração em `Policy.Evaluate` (`FR-001`, `FR-003`, `FR-005`)**:

1. Se `len(MatchedRules) == 0`, `!p.ContextCaptureEnabled()`, `!req.BodyTextual` ou `len(req.BodySample) == 0`: `SanitizedContext = ""` e `ContextTruncated = false` (zero alocações extras no tráfego permitido).
2. Caso contrário, trabalha apenas na janela de tamanho `maxBytes`:
   - `len(bodyText) <= maxBytes`: janela `[0 : len(bodyText)]`.
   - `len(bodyText) > maxBytes`: localiza a primeira ocorrência no corpo (`firstStart..firstEnd`); se `firstEnd <= maxBytes`, usa `[0 : maxBytes]`; senão, centraliza `[mid - maxBytes/2 : mid + (maxBytes - maxBytes/2)]` clamped a `[0 : len(bodyText)]`.
3. Ajusta `start` e `end` para limites válidos de runa UTF-8 antes da sanitização.
4. Sanitiza **somente** o slice selecionado aplicando todas as regras ativas com correspondência dentro da janela: `rule.Replacement` para ações efetivas `replace`, e `MaskSecret` para ações efetivas `block` ou `alert_only`.
5. Se o texto sanitizado ultrapassar `maxBytes` (ex.: `Replacement` mais longo que o segredo original), reajusta em limite válido de runa UTF-8 até `<= maxBytes` e define `ContextTruncated = true`.

---

### 1.3 Extensões em `SecurityAlert` (`internal/domain/alert.go`)

| Campo | Tipo Go | JSON | Descrição |
|---|---|---|---|
| `SanitizedContext` | `string` | `sanitized_context,omitempty` | Contexto textual já sanitizado (`""` quando desabilitado, binário, sem corpo textual ou evento legado) |
| `ContextTruncated` | `bool` | `context_truncated,omitempty` | Indica se `SanitizedContext` foi truncado em relação ao corpo textual original |
| `HasRawSecret` | `bool` | `-` *(interno)* | Preenchido em consultas leves (`IncludeContext == false`) para projetar `has_raw_secret` na API sem trafegar `raw_secret` do PostgreSQL |
| `HasContext` | `bool` | `-` *(interno)* | Preenchido em consultas leves (`IncludeContext == false`) para projetar `has_context` na API sem trafegar `sanitized_context` do PostgreSQL |

> **Regra de validação no Control Plane (`IngestAlertUseCase`)**: se `len(alert.SanitizedContext) > domain.MaxAllowedContextBytes` (`32768`), o evento MUST ser rejeitado com `ErrInvalidAlert` (retornando `400 Bad Request` em `POST /api/v1/alerts`).

---

### 1.4 Extensão em `AlertFilter` (`internal/domain/ports.go`)

| Campo | Tipo Go | Padrão | Uso |
|---|---|---|---|
| `IncludeContext` | `bool` | `false` | `false` em `GET /api/v1/alerts` (projeta apenas `HasContext` + `ContextTruncated`); `true` em `GET /api/v1/alerts/export` |

---

## 2. DTOs da API HTTP (`internal/infrastructure/c2api/router.go`)

### 2.1 `alertListItem` (`GET /api/v1/alerts`)

Mantém o comportamento leve (`FR-006`): omite `raw_secret` e `sanitized_context`, expondo apenas os sinalizadores booleanos:

| Campo JSON | Tipo JSON | Origem |
|---|---|---|
| *(campos existentes)* | ... | `id`, `timestamp`, `username`, `hostname`, `url`, `policy_version`, `rule_ids`, `action`, `masked_snippet`, `has_raw_secret` (`a.HasRawSecret \|\| a.RawSecret != ""`) |
| `has_context` | `boolean` | `a.HasContext || a.SanitizedContext != ""` |
| `context_truncated` | `boolean` | `a.ContextTruncated` |

### 2.2 `alertDetailResponse` (`GET /api/v1/alerts/{id}`)

Novo DTO para carregamento sob demanda do contexto sanitizado ao abrir o modal do alerta (`Cache-Control: no-store`, autenticado com `C2_ADMIN_TOKEN`, **sem** `raw_secret`):

| Campo JSON | Tipo JSON | Origem / Observação |
|---|---|---|
| `id`, `timestamp`, `username`, `hostname`, `url`, `policy_version`, `rule_ids`, `action`, `masked_snippet` | — | Metadados completos do alerta |
| `has_raw_secret` | `boolean` | `alert.RawSecret != ""` (segredo real continua exclusivo de `POST /api/v1/alerts/{id}/reveal`) |
| `has_context` | `boolean` | `alert.SanitizedContext != ""` |
| `sanitized_context` | `string` *(omitido ou `""` se indisponível)* | Texto sanitizado completo (até `32 KB`) |
| `context_truncated` | `boolean` | Indica truncamento da janela capturada |

---

## 3. Modelo Relacional PostgreSQL (`003_alert_prompt_context.sql`)

Migration incremental aplicada automaticamente no boot do `oni-c2` sobre a tabela `alerts`:

| Coluna | Tipo SQL | Constraint / Default | Notas |
|---|---|---|---|
| `sanitized_context` | `TEXT` | `NOT NULL DEFAULT ''` | Contexto sanitizado (`<= 32 KB`); eventos legados recebem `''` automaticamente |
| `context_truncated` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` | Indica se houve truncamento na janela capturada; eventos legados recebem `FALSE` |

### Projeções de Leitura em `AlertStore` (`postgres/alert_store.go`)

- **`Query` com `filter.IncludeContext == false` (`GET /api/v1/alerts`)**:
  `SELECT id, occurred_at, username, hostname, url, policy_version, rule_ids, action, masked_snippet, (raw_secret <> '') AS has_raw_secret, (sanitized_context <> '') AS has_context, context_truncated FROM alerts ...`
  *(Otimização de memória/I/O: não trafega nem `raw_secret` nem `sanitized_context` pela rede na listagem principal).*
- **`Query` com `filter.IncludeContext == true` (`GET /api/v1/alerts/export`)**:
  inclui `raw_secret` e `sanitized_context` completos.
- **`GetByID` (`GET /api/v1/alerts/{id}` e `POST /api/v1/alerts/{id}/reveal`)**:
  lê a linha completa incluindo `sanitized_context` e `context_truncated` (e `router.go` filtra exatamente o que cada rota devolve).
