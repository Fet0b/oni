# Phase 1 Data Model: Agente Endpoint DLP / Local SWG

**Feature**: `001-endpoint-dlp-swg` | **Date**: 2026-12-06

Este modelo de dados pertence à camada **`internal/domain`** (zero dependências externas) e define entidades, value objects, regras de validação, mascaramento e interfaces de repositório.

---

## 1. Entidades e Value Objects de Domínio

### 1.1 `Policy` (Agregado Raiz — Política de Segurança)

Representa a política ativa de inspeção na estação e no Plano de Controle. Sempre imutável após compilação e substituída atomicamente no cache em memória.

| Campo | Tipo Lógico | Obrigatório | Regras de Validação |
|-------|-------------|-------------|---------------------|
| `Version` | `string` | Sim | Não vazio (ex.: `"2026-12-06-v1"`). Usado como `ETag` na sincronização condicional (`304 Not Modified`). |
| `Mode` | `PolicyMode` (`string`) | Sim | Valores permitidos: `"block"` ou `"alert_only"`. Quando `"alert_only"`, rebaixa todas as ações de regras para alerta sem bloquear. |
| `MonitoredDomains` | `[]DomainPattern` | Não | Lista de domínios exatos ou curinga (`*.exemplo.com`), normalizados em lowercase sem porta. Lista vazia = inspeciona todos os domínios fora de `BypassTLSDomains`. |
| `BypassTLSDomains` | `[]DomainPattern` | Não | Lista de domínios exatos ou curinga com **precedência máxima** sobre `MonitoredDomains`. |
| `RegexRules` | `[]RegexRule` | Não | Regras pré-compiladas (`*regexp.Regexp`). Se qualquer regex falhar na compilação, toda a `Policy` é rejeitada. |

**Regras de Precedência de Domínio (`DomainDecision`)**:
1. Normalizar `host` (remover porta `:443` / `:80`, converter para *lowercase*, remover ponto final).
2. Se `host` casa com `BypassTLSDomains` → **`BypassTLS`** (tunela sem decriptar).
3. Se `MonitoredDomains` estiver vazia **ou** `host` casar com `MonitoredDomains` → **`Inspect`**.
4. Caso contrário → **`PassThrough`** (encaminha sem aplicar regras DLP).

**Regra de Matching Curinga (`*.dominio.com`)**:
- `*.transfer.sh` casa com `abc.transfer.sh` e `a.b.transfer.sh`, e também (opcionalmente padronizado) com `transfer.sh` ou apenas subdomínios; para evitar surpresas em bypass de bancos/CDNs, documentamos e testamos correspondência de subdomínio estrita (`strings.HasSuffix(host, "."+suffix)`) + suporte explícito ao domínio raiz quando listado separadamente.

---

### 1.2 `RegexRule` (Entidade de Regra de Detecção)

| Campo | Tipo Lógico | Obrigatório | Regras de Validação |
|-------|-------------|-------------|---------------------|
| `ID` | `string` | Sim | Único dentro da `Policy`, não vazio (ex.: `"AWS_KEY"`). |
| `Pattern` | `string` | Sim | Expressão regular válida na sintaxe RE2 do Go (`regexp.Compile`). |
| `Action` | `RuleAction` (`string`) | Sim | `"block"` ou `"alert_only"`. |
| `compiled` | `*regexp.Regexp` | Interno | Pré-compilado na construção/validação da `Policy`; nunca compilado durante o Data Plane. |

---

### 1.3 `InspectionRequest` (Value Object — Entrada do Motor DLP)

Representa os dados extraídos da requisição HTTP/HTTPS para avaliação pura no domínio (sem acoplamento a `net/http`).

| Campo | Tipo Lógico | Descrição |
|-------|-------------|-----------|
| `Host` | `string` | Host/domínio de destino (ex.: `pastebin.com`). |
| `Method` | `string` | Método HTTP (`GET`, `POST`, `PUT`, etc.). |
| `URL` | `string` | URL completa da requisição. |
| `Headers` | `map[string][]string` | Cabeçalhos HTTP inspecionados (chave e valores). |
| `BodySample` | `[]byte` | Corpo lido até o limite configurável (padrão `2 MB`). |
| `BodyTruncated` | `bool` | `true` se o corpo original excedeu o limite e seguiu em *fail-open* parcial. |
| `Username` | `string` | Usuário resolvido da sessão interativa ativa (ex.: `CORP\joao.silva` ou `SYSTEM`). |
| `Hostname` | `string` | Nome da estação Windows. |

---

### 1.4 `InspectionDecision` (Value Object — Resultado da Avaliação)

| Campo | Tipo Lógico | Descrição |
|-------|-------------|-----------|
| `Action` | `DecisionAction` | `allow`, `alert_only` ou `block`. |
| `MatchedRules` | `[]RuleMatch` | Lista de todas as regras que casaram (`RuleID`, `EffectiveAction`, `Location`: `url`\|`header`\|`body`, `MaskedSnippet`). |
| `PrimaryRuleID` | `string` | ID da regra determinante (a primeira `block` se houver, ou a primeira `alert_only`). |

**Regra de Conflito entre Múltiplas Regras (`FR-010`)**:
- Se `Policy.Mode == "alert_only"`: qualquer match resulta em `DecisionAction = alert_only`.
- Se `Policy.Mode == "block"`: se **ao menos uma** regra acionada tiver `Action == "block"`, então `DecisionAction = block`; caso contrário, se houver match `alert_only`, `DecisionAction = alert_only`; sem matches → `allow`.

---

### 1.5 `SecurityAlert` (Entidade — Evento de Telemetria)

| Campo | Tipo Lógico | Obrigatório | Descrição |
|-------|-------------|-------------|-----------|
| `ID` | `string` | Sim | Identificador único do evento (UUID/timestamp). |
| `Timestamp` | `time.Time` | Sim | Carimbo UTC RFC3339 do incidente. |
| `Username` | `string` | Sim | Usuário da sessão ativa (`DOMÍNIO\usuário` ou `SYSTEM`). |
| `Hostname` | `string` | Sim | Hostname da estação Windows. |
| `URL` | `string` | Sim | URL completa acessada (com eventual segredo mascarado se o match ocorreu na própria URL). |
| `PolicyVersion` | `string` | Sim | Versão da política ativa no momento da decisão. |
| `RuleIDs` | `[]string` | Sim | Lista de IDs das regras acionadas. |
| `Action` | `DecisionAction` | Sim | `"block"` ou `"alert_only"`. |
| `MaskedSnippet` | `string` | Sim | Trecho mascarado do dado sensível detectado. |

**Função Pura de Mascaramento (`MaskSecret`, `FR-014`)**:
- Se `len(runes) <= 4` → retorna `"****"`.
- Se `len(runes) > 4` → mantém exatamente os **4 primeiros caracteres** e substitui todos os demais por `*` (ex.: `"AKIAIOSFODNN7EXAMPLE"` → `"AKIA****************"`).
- Também aplicada sobre a URL antes do envio caso o match tenha ocorrido na query string/path.

---

## 2. Portas (Interfaces) do Domínio

Definidas em `internal/domain` e implementadas por `internal/infrastructure` (inversão de dependência via interfaces implícitas do Go):

- **`PolicyRepository`** (Agente — Cache `sync.RWMutex` em RAM; C2 — Decorador *Write-Through* sobre PostgreSQL):
  - `GetActive() *Policy`
  - `Save(p *Policy) error`
- **`LocalPolicyStore`** (Agente — Persistência local da última política válida em `bbolt` para reboot offline):
  - `LoadLastValid() (*Policy, error)`
  - `SaveLastValid(p *Policy) error`
- **`PolicyFetcher`** (Agente — Control Plane client):
  - `Fetch(ctx context.Context, currentVersion string) (*Policy, bool, error)` *(retorna `changed=false` em `304 Not Modified`)*
- **`AlertDispatcher`** (Agente — Canal rápido em memória non-blocking usado pelo Data Plane):
  - `Enqueue(alert SecurityAlert) bool`
- **`AlertOutbox`** (Agente — Fila transacional FIFO *store-and-forward* em `bbolt`):
  - `Append(alert SecurityAlert) error` *(respeita teto `maxPending`, descartando o mais antigo apenas em overflow extremo)*
  - `PeekBatch(limit int) ([]OutboxItem, error)` *(lê em ordem FIFO por chave Big-Endian `uint64`)*
  - `Acknowledge(seq uint64) error` *(`DELETE` transacional executado imediatamente após `202 Accepted` do C2)*
  - `PendingCount() (int, error)`
- **`AlertSink`** (Agente → C2 HTTP `POST /api/v1/alerts` e C2 → Telegram Bot API):
  - `Send(ctx context.Context, alert SecurityAlert) error`
- **`AlertStore`** (C2 — Repositório central PostgreSQL para auditoria SOC e futura plataforma web):
  - `SaveIdempotent(ctx context.Context, alert SecurityAlert) (inserted bool, err error)` *(retorna `inserted=false` em retry duplicado por `alert.ID`, evitando reenvio duplicado ao Telegram)*
  - `Query(ctx context.Context, filter AlertFilter) ([]SecurityAlert, error)` *(suporta `Limit`, `Hostname`, `Username`, `Action` e intervalo temporal)*
- **`IdentityResolver`** (Agente — multiplataforma):
  - `CurrentUser() string` *(Windows: WTS active session `DOMÍNIO\usuário` com fallback `SYSTEM`; Linux: usuário atual)*
  - `Hostname() string`

---

## 3. Esquemas Físicos de Persistência (`internal/infrastructure/storage`)

> **Nota DDD**: Os esquemas abaixo residem exclusivamente na camada `internal/infrastructure/storage` e satisfazem as portas puras acima sem vazar tipos de `bbolt` ou `pgx` para `domain` ou `application`.

### 3.1 Estação Windows — Banco Embarcado `bbolt` (`agent-state.db`)

- **Bucket `alerts_outbox`**:
  - **Key**: `8 bytes` (`uint64` serializado em `binary.BigEndian` gerado via `bucket.NextSequence()`) garantindo varredura estritamente FIFO pelo cursor B+Tree.
  - **Value**: JSON serializado de `SecurityAlert` (já com `MaskedSnippet` e URL mascarados antes de tocar o disco).
  - **Ciclo de Vida**: Inserido assincronamente pelo *ingestor* → lido via `PeekBatch` pelo *sender* → enviado via `POST /api/v1/alerts` → removido via `bucket.Delete(key)` imediatamente ao receber `HTTP 202 Accepted`.
- **Bucket `policy_cache`**:
  - **Key**: `"active_policy"`
  - **Value**: JSON validado da última `Policy` recebida com sucesso do C2.

### 3.2 Servidor C2 — Esquema Relacional PostgreSQL 16+

- **Tabela `policies`** (Histórico de versões + Política ativa):
  - `version TEXT PRIMARY KEY` (usado como `ETag` no cache *write-through*)
  - `mode TEXT NOT NULL CHECK (mode IN ('block', 'alert_only'))`
  - `payload JSONB NOT NULL` (documento completo da política validada: domínios monitorados, bypass e regras regex)
  - `is_active BOOLEAN NOT NULL DEFAULT FALSE` (índice único parcial `WHERE is_active = TRUE` garante uma única política ativa por vez)
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`

- **Tabela `alerts`** (Logs centralizados de incidentes DLP):
  - `id TEXT PRIMARY KEY` (UUID/ID único gerado pelo agente; `ON CONFLICT (id) DO NOTHING` garante idempotência em reenvios da fila offline)
  - `occurred_at TIMESTAMPTZ NOT NULL` (`SecurityAlert.Timestamp` original do momento da violação na estação)
  - `received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()` (carimbo de chegada no C2 — permite auditar atraso de fila offline)
  - `username TEXT NOT NULL`
  - `hostname TEXT NOT NULL`
  - `url TEXT NOT NULL`
  - `policy_version TEXT NOT NULL`
  - `rule_ids JSONB NOT NULL` (array de IDs de regras acionadas)
  - `action TEXT NOT NULL CHECK (action IN ('block', 'alert_only'))`
  - `masked_snippet TEXT NOT NULL`
  - **Índices**: `idx_alerts_occurred_at DESC`, `idx_alerts_hostname`, `idx_alerts_username`, `idx_alerts_action`.

---

## 4. Transições de Estado da Política e da Fila Store-and-Forward

```text
[Boot do Agente]
   ├─ Tenta carregar última política válida do bbolt (policy_cache)
   └─ Fallback se vazio: carrega configs/policy.json local
         │
         ▼
  [Active Policy vN em Cache RWMutex (RAM)] ◄──(RLock concorrente no Data Plane < 50ms)
         │
         ├─ Violação DLP detectada ──► MaskSecret() ──► chan SecurityAlert (RAM, non-blocking)
         │                                                     │
         │                                                     ▼ (goroutine background)
         │                                            [bbolt: alerts_outbox]
         │                                                     │
         │                                    ┌────────────────┴────────────────┐
         │                                    ▼ (C2 Online: POST /alerts)       ▼ (C2 Offline)
         │                             Recebe 202 Accepted              Mantém em disco + Backoff
         │                                    │                         Reenvia FIFO na reconexão
         │                                    ▼
         │                         DELETE imediato no bbolt
         │
         └─ Sync periódico C2 (GET /policy com If-None-Match: vN)
               ├─ 304 Not Modified ──► Mantém vN (zero I/O)
               ├─ Erro / Offline / Regex inválida ──► Loga erro, mantém vN
               └─ 200 OK (vN+1 válida) ──► Pré-compila regex ──► Atualiza RAM (Lock) + Salva em bbolt
```
