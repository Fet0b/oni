# Data Model: Configurações de Tema, Substituição de Credenciais em Trânsito e Exibição em Texto Claro no Painel

**Feature**: `003-redaction-themes-cleartext`  
**Date**: 2026-12-07  
**Spec**: [spec.md](spec.md)

## 1. Entidades de Domínio (`internal/domain`)

### 1.1 `RegexRule` (`internal/domain/rule.go`)

| Campo | Tipo Go | JSON | Obrigatório | Regras de Validação |
|---|---|---|---|---|
| `ID` | `string` | `id` | Sim | Não vazio após `strings.TrimSpace`; único na política (`ErrDuplicateRuleID`) |
| `Pattern` | `string` | `pattern` | Sim | Não vazio; expressão regular RE2 válida (`ErrInvalidRuleRegex`) |
| `Action` | `RuleAction` | `action` | Sim | Um de `block`, `replace`, `alert_only` (`ErrInvalidRuleAction`) |
| `Replacement` | `string` | `replacement,omitempty` | Condicional | Obrigatório e não vazio após `strings.TrimSpace` quando `Action == "replace"` (`ErrEmptyRuleReplacement`) |
| `compiled` | `*regexp.Regexp` | — | Interno | Compilado em `Compile()` antes de entrar no cache |

### 1.2 `RuleMatch` e `InspectionDecision` (`internal/domain/inspection.go`)

#### `RuleMatch`

| Campo | Tipo Go | Descrição |
|---|---|---|
| `RuleID` | `string` | Identificador da regra acionada |
| `EffectiveAction` | `RuleAction` | Ação efetiva após aplicar o modo global (`block`, `replace`, `alert_only`) |
| `Location` | `MatchLocation` | `url`, `header` ou `body` |
| `MaskedSnippet` | `string` | Trecho mascarado (`4` primeiros chars + `*`, ou `****`) |
| `RawSecret` | `string` | Valor(es) exato(s) único(s) capturado(s) pela regra em ordem exata de aparição no conteúdo (unidos por `\n` se múltiplas ocorrências distintas casarem com a mesma regra) |
| `Replacement` | `string` | Texto substituto da regra quando `EffectiveAction == "replace"` |

#### `InspectionDecision`

| Campo | Tipo Go | Descrição |
|---|---|---|
| `Action` | `DecisionAction` | Veredito consolidado: `allow`, `alert_only`, `replace`, `block` |
| `MatchedRules` | `[]RuleMatch` | Lista ordenada de todas as correspondências encontradas |
| `PrimaryRuleID` | `string` | Regra determinante segundo precedência `block > replace > alert_only` |
| `MaskedURL` | `string` | URL com segredos mascarados para exibição/armazenamento em alertas |
| `ReplacedURL` | `string` | URL sanitizada com substituições aplicadas quando `Action == "replace"` e houve match em `url` |
| `ReplacedBody` | `[]byte` | Corpo sanitizado com substituição *in-place* preservando estritamente a ordem original do texto/payload enviado pelo usuário quando `Action == "replace"` e `BodyModified == true` |
| `BodyModified` | `bool` | Indica se o corpo foi modificado e precisa substituir o stream enviado ao destino |

#### Tabela de Precedência (`PolicyMode × RuleAction → EffectiveAction`)

| `Policy.Mode` | `Rule.Action` = `block` | `Rule.Action` = `replace` | `Rule.Action` = `alert_only` |
|---|---|---|---|
| `block` | `block` | `replace` | `alert_only` |
| `alert_only` | `alert_only` *(suspenso)* | `replace` *(continua ativa)* | `alert_only` |

**Consolidação entre múltiplas regras na mesma requisição**:
1. Qualquer `EffectiveAction == block` → `DecisionBlock` (interrompe e devolve `403`, sem envio ao destino).
2. Caso contrário, qualquer `EffectiveAction == replace` → `DecisionReplace` (aplica todas as regras `replace` acionadas sobre URL/corpo e encaminha conteúdo sanitizado).
3. Caso contrário, qualquer `EffectiveAction == alert_only` → `DecisionAlertOnly` (encaminha conteúdo original íntegro).
4. Sem matches → `DecisionAllow`.

### 1.3 `SecurityAlert` (`internal/domain/alert.go`)

| Campo | Tipo Go | JSON | Descrição |
|---|---|---|---|
| `ID` | `string` | `id` | Identificador único do evento (`evt-...`) |
| `Timestamp` | `time.Time` | `timestamp` | Carimbo UTC da detecção |
| `Username` | `string` | `username` | Usuário da estação |
| `Hostname` | `string` | `hostname` | Hostname da estação |
| `URL` | `string` | `url` | URL de destino (com segredos na URL mascarados) |
| `PolicyVersion` | `string` | `policy_version` | Versão da política ativa no momento da detecção |
| `RuleIDs` | `[]string` | `rule_ids` | IDs únicos das regras acionadas |
| `Action` | `DecisionAction` | `action` | `block`, `replace` ou `alert_only` |
| `MaskedSnippet` | `string` | `masked_snippet` | Resumo mascarado padrão (`4` primeiros chars + `*`) |
| `RawSecret` | `string` | `raw_secret,omitempty` | Todos os segredos únicos capturados na requisição em texto claro, preservando a ordem exata enviada pelo usuário (separados por `\n` quando houver múltiplos; `""` para eventos legados) |

> **Regra de projeção na API**: na listagem padrão (`GET /api/v1/alerts`), `RawSecret` é omitido e projetado como `has_raw_secret: bool`. O campo `RawSecret` completo só é retornado em `POST /api/v1/alerts/{id}/reveal` e `GET /api/v1/alerts/export` mediante registro prévio em `AuditStore`.

### 1.4 `AuditEvent` e `AuditFilter` (`internal/domain/audit.go`)

| Campo | Tipo Go | JSON | Descrição |
|---|---|---|---|
| `ID` | `string` | `id` | Identificador único do evento de auditoria (`aud-...`) |
| `OccurredAt` | `time.Time` | `occurred_at` | Timestamp UTC da ação administrativa |
| `Actor` | `string` | `actor` | Identificador seguro do ator (ex.: `c2-admin`, sem expor o Bearer token) |
| `Action` | `AuditAction` | `action` | `reveal_secret`, `export_alerts` ou `publish_policy` |
| `TargetType` | `string` | `target_type` | `alert`, `alert_export` ou `policy` |
| `TargetID` | `string` | `target_id` | ID do alerta revelado, `query` para exportação ou versão da política |
| `Details` | `map[string]any` | `details` | Metadados não-sensíveis (ex.: `format`, `count`, `filters`, `mode`, `rules_count`; nunca armazena segredos nem tokens) |

#### `AuditFilter`

| Campo | Tipo Go | Obrigatório | Regras de Validação |
|---|---|---|---|
| `Action` | `AuditAction` | Não | Quando preenchido, deve ser `reveal_secret`, `export_alerts` ou `publish_policy` |
| `TargetType` | `string` | Não | Filtra por `alert`, `alert_export` ou `policy` |
| `TargetID` | `string` | Não | Filtro exato pelo identificador do alvo |
| `Limit` | `int` | Não | Padrão `50`; valor máximo `500` (alinhado a `AlertFilter`) |

### 1.5 Portas de Domínio Atualizadas (`internal/domain/ports.go`)

- `AlertStore`:
  - `SaveIdempotent(ctx context.Context, alert SecurityAlert) (inserted bool, err error)`
  - `Query(ctx context.Context, filter AlertFilter) ([]SecurityAlert, error)`
  - `GetByID(ctx context.Context, id string) (*SecurityAlert, error)` *(novo — usado pela rota de revelação sob demanda)*
- `AuditStore` *(nova interface)*:
  - `Record(ctx context.Context, event AuditEvent) error`
  - `Query(ctx context.Context, filter AuditFilter) ([]AuditEvent, error)`

---

## 2. Modelo Relacional PostgreSQL (`002_replace_cleartext_audit.sql`)

### 2.1 Alterações na Tabela `alerts`

| Coluna / Constraint | Tipo / Definição | Notas |
|---|---|---|
| `action` | `TEXT NOT NULL CHECK (action IN ('block', 'replace', 'alert_only'))` | Substitui o constraint anterior da `001_init.sql` (`alerts_action_check`) |
| `raw_secret` | `TEXT NOT NULL DEFAULT ''` | Armazena o segredo original capturado; linhas antigas recebem `''` automaticamente |

### 2.2 Nova Tabela `audit_logs`

| Coluna | Tipo SQL | Constraint / Índice |
|---|---|---|
| `id` | `TEXT` | `PRIMARY KEY` |
| `occurred_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()`, índice `idx_audit_logs_occurred_at (occurred_at DESC)` |
| `actor` | `TEXT` | `NOT NULL` |
| `action` | `TEXT` | `NOT NULL CHECK (action IN ('reveal_secret', 'export_alerts', 'publish_policy'))`, índice `idx_audit_logs_action (action)` |
| `target_type` | `TEXT` | `NOT NULL` |
| `target_id` | `TEXT` | `NOT NULL` |
| `details` | `JSONB` | `NOT NULL DEFAULT '{}'::jsonb` |

---

## 3. Preferência Visual do Cliente (`c2web`)

| Atributo | Tipo / Valores | Persistência |
|---|---|---|
| `ThemePreference` | `"oni-purple-ops"` (padrão) \| `"classic-corporate"` | `window.localStorage` chave `oni_cp_theme`, aplicado em `document.documentElement.setAttribute("data-theme", theme)`, com fallback em memória se `localStorage` lançar exceção |
