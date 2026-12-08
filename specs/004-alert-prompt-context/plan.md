# Implementation Plan: Contexto de Prompt Sanitizado nos Alertas DLP

**Branch**: `004-alert-prompt-context` | **Date**: 2026-12-08 | **Spec**: [spec.md](spec.md)  
**Input**: Feature specification from `/specs/004-alert-prompt-context/spec.md`

## Summary

Enriquecer o pipeline de alertas do Oni (Agente → `bbolt` → Control Plane API → PostgreSQL → Web SPA) para capturar e exibir o **contexto textual sanitizado** do prompt/requisição ao redor das credenciais detectadas, mantendo rigorosamente a arquitetura DDD (`github.com/Fet0b/oni`) e a Constituição **v2.0.0**:

1. **Extração sob match com custo zero no tráfego permitido (`internal/domain` + `internal/infrastructure/proxy`)**: capturar `SanitizedContext` **exclusivamente** quando uma regra disparar, a política mantiver `capture_context` ativo (padrão `true`) e o corpo for textual (`BodyTextual == true`). Recortar a janela configurável (padrão `8 KB`, teto `32 KB` validado em domínio) antes de sanitizar — centralizando automaticamente ao redor da primeira ocorrência quando o match ocorrer além dos primeiros `8 KB` — e mascarar ocorrências `block`/`alert_only` com o padrão de `4` chars + `*` e ocorrências `replace` com o `replacement` da regra.
2. **Persistência incremental e carregamento sob demanda (`postgres` + `c2api`)**: adicionar `sanitized_context` e `context_truncated` em `alerts` via migration `003_alert_prompt_context.sql`; manter `GET /api/v1/alerts` leve (`has_context` + `context_truncated`, sem `sanitized_context` nem `raw_secret`); expor `GET /api/v1/alerts/{id}` para carregamento sob demanda do contexto sanitizado (`Cache-Control: no-store`, sem `raw_secret`); incluir contexto na exportação auditada (`GET /api/v1/alerts/export`); e manter o Bot Telegram e logs técnicos estritamente livres de prompts e segredos em claro.
3. **Controles de política e exibição segura no Painel (`c2web`)**: adicionar `capture_context` e `max_context_bytes` no editor/simulador de política; exibir badge de disponibilidade na tabela de alertas; carregar e renderizar `#alert-context-pre` via `.textContent` no `#alert-modal` com aviso gracioso para eventos legados/binários e suporte aos dois temas (`oni-purple-ops` e `classic-corporate`).

## Technical Context

**Language/Version**: Go `1.25+` (`CGO_ENABLED=0`) + Vanilla ES Modules / HTML5 / CSS3 (`//go:embed`)  
**Primary Dependencies**: Stdlib Go (`unicode/utf8`, `regexp`, `compress/gzip`, `encoding/json`, `net/http`, `sync`), `github.com/jackc/pgx/v5`, `go.etcd.io/bbolt` (zero dependências JS externas ou CDNs)  
**Storage**: PostgreSQL 16+ (migrations SQL embutidas `001` + `002` + `003_alert_prompt_context.sql` na tabela `alerts`), `bbolt` local (`alerts_outbox` + `policy_cache`)  
**Testing**: `go test -race -v ./...`, `gofmt`, `go vet ./...`, auditoria de fronteiras DDD, `TestEmbeddedAssetsStaticSecurityAudit`, testes de contrato JSON Schema, cross-compilation `GOOS=windows GOARCH=amd64` via `./scripts/ci-local.sh`  
**Target Platform**: Control Plane em Linux/Docker (`distroless/static-debian12:nonroot`) + Agente Endpoint em Linux/macOS/Windows 64 bits (`oni-agent.exe`); Console Web em navegadores modernos  
**Project Type**: Monolito Modular DDD com dois binários (`cmd/agent` e `cmd/c2`)  
**Performance Goals**: Zero alocação de contexto em tráfego permitido (`allow` / `passthrough`); overhead local de inspeção `< 50 ms` p95 (`SC-002`); entrega normal `< 5 s`; listagem `GET /api/v1/alerts` sem tráfego de payloads `TEXT`  
**Constraints**: `CGO_ENABLED=0`, janela de contexto limitada entre `256` bytes e `32768` bytes (`32 KB`, padrão `8192`), captura exclusiva em conteúdo textual UTF-8 (ignorando binários), zero prompt completo no Telegram ou em logs stdout/arquivo, CSP estrita (`script-src 'self'; style-src 'self'`), proteção CSV contra *formula injection*  
**Scale/Scope**: Até `500` alertas por consulta na API/exportação; `32 KB` máximos de contexto sanitizado por evento; 100% compatível com eventos e políticas legadas sem migração manual

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Princípio (Constituição v2.0.0) | Pré-Design | Pós-Design | Evidência / Conformidade |
|---|---|---|---|
| **I. Arquitetura DDD e Regra de Dependência** | PASS | PASS | Toda lógica de janela UTF-8, sanitização e limites de política (`CaptureContext`, `MaxContextBytes`, `SanitizedContext`, `ContextTruncated`, `BodyTextual`, `AlertFilter.IncludeContext`) reside em `internal/domain` (apenas stdlib); casos de uso em `internal/application`; `proxy`, `storage/postgres`, `c2api` e `c2web` permanecem em `internal/infrastructure`. |
| **II. Separação Estrita Data Plane / Control Plane** | PASS | PASS | Extração e sanitização do contexto ocorrem 100% em RAM dentro de `Policy.Evaluate` sem chamadas de rede síncronas nem I/O de disco; o contexto já sanitizado viaja pelo mesmo canal não-bloqueante + `bbolt`. |
| **III. Integridade de Stream, Inspeção TLS e Fail-Open** | PASS | PASS | `bypass_tls_domains` mantém precedência máxima sem leitura/captura; leitura/restauração do stream (`2 MB`) e reescrita `replace` permanecem intactas; cargas binárias e truncadas continuam em *fail-open* de reescrita. |
| **IV. Privacidade, Segurança por Padrão e Auditoria** | PASS | PASS | Apenas o contexto já sanitizado é armazenado (`FR-002`), credenciais reais permanecem restritas ao `/reveal` auditado, Telegram permanece congelado sem prompt completo, zero logs técnicos imprimem `SanitizedContext` ou `RawSecret`, exportação mantém auditoria em `audit_logs`. |
| **V. Modo Didático Obrigatório em Go** | PASS | PASS | Comentários explícitos planejados para recortes em fronteiras UTF-8 (`unicode/utf8`), projeção condicional no PostgreSQL, manipulação de ponteiro `*bool` para retrocompatibilidade JSON e `.textContent` na SPA. |
| **VI. Entrega Incremental e Validação Verificável** | PASS | PASS | Escopo delimitado à feature `004-alert-prompt-context`, validável ponta a ponta via [quickstart.md](quickstart.md) sem alterar comportamento do Windows Service nem do Telegram. |
| **VII. Testes Automatizados Obrigatórios e CI Local-First** | PASS | PASS | Table-driven tests planejados para janela normal, janela centralizada `> 8 KB`, multibyte UTF-8, múltiplas regras (`replace` + `block`), `capture_context: false`, `max_context_bytes` inválido, classificação binária/gzip no `proxy`, rotas `GET /alerts` vs `GET /alerts/{id}` e `export`, contratos JSON Schema e integração `bbolt`/PostgreSQL executados via `./scripts/ci-local.sh`. |
| **VIII. Documentação, Conventional Commits e Branches** | PASS | PASS | Branch dedicada `004-alert-prompt-context`, commits Conventional Commits e atualização final de `README.md` com exemplos e flags/campos da política. |

**Resultado do Gate**: **APROVADO** (8/8 princípios constitucionais atendidos pré e pós-design).

## Project Structure

### Documentation (this feature)

```text
specs/004-alert-prompt-context/
├── plan.md                               # Este arquivo (/speckit-plan)
├── research.md                           # Decisões técnicas (Fase 0)
├── data-model.md                         # Entidades, portas DDD, DTOs e SQL (Fase 1)
├── quickstart.md                         # Guia de validação ponta a ponta (Fase 1)
├── contracts/
│   ├── control-plane-api.yaml            # OpenAPI 3.0.3 (política, listagem leve, GET /alerts/{id}, export)
│   └── schemas-and-ui.md                 # Contrato dos JSON Schemas e UI Web c2web
└── checklists/
    └── requirements.md                   # Checklist de qualidade da spec (16/16)
```

### Source Code (repository root)

```text
contracts/schemas/
├── policy.schema.json                    # Adicionar capture_context (bool) e max_context_bytes (256..32768)
└── security-alert.schema.json            # Adicionar sanitized_context (string) e context_truncated (bool)

internal/domain/
├── policy.go                             # CaptureContext *bool, MaxContextBytes int, constantes e validação
├── inspection.go                         # BodyTextual, SanitizedContext, ContextTruncated e recorte UTF-8 sanitizado
├── alert.go                              # SecurityAlert.SanitizedContext, ContextTruncated, HasRawSecret e HasContext (json:"-")
├── ports.go                              # AlertFilter.IncludeContext bool
└── policy_test.go                        # Table-driven tests de janela centralizada, UTF-8, limites e desativação

internal/application/
├── inspect_request.go                    # Copiar SanitizedContext e ContextTruncated para SecurityAlert
├── ingest_alert.go                       # Validar teto de SanitizedContext (<= MaxAllowedContextBytes) na ingestão
├── manage_policy.go                      # Preservar e validar CaptureContext e MaxContextBytes em ReplacePolicy e nas mutações
├── control_plane_test.go                 # Testes de regressão preservando CaptureContext/MaxContextBytes nas mutações
├── inspect_request_test.go               # Testes unitários de propagação do contexto sanitizado
└── inspect_context_bench_test.go         # Confirmar zero regressão p95 (< 50ms) e custo zero em allow

internal/infrastructure/
├── proxy/
│   ├── rewrite.go                        # Classificação ib.textual (UTF-8 / gzip / binário / truncamento > 2 MB)
│   ├── server.go                         # Propagar BodyTextual para domain.InspectionRequest
│   └── replace_test.go                   # Testes proxy com prompt textual, > 8 KB centralizado, gzip e binário
├── storage/
│   ├── contracts_test.go                 # Validação dos JSON Schemas atualizados (004)
│   ├── bbolt_store_test.go               # Round-trip offline de SanitizedContext e ContextTruncated
│   └── postgres/
│       ├── migrations/
│       │   └── 003_alert_prompt_context.sql  # ALTER TABLE alerts ADD sanitized_context + context_truncated
│       ├── alert_store.go                # SaveIdempotent, Query (projeção leve vs IncludeContext) e GetByID
│       └── postgres_integration_test.go  # Persistência, projeção leve e legado no PostgreSQL
├── c2api/
│   ├── router.go                         # GET /api/v1/alerts leve, GET /api/v1/alerts/{id} sob demanda, export
│   └── router_test.go                    # Testes da listagem leve, detalhe sob demanda, 404, auth e export
├── telegram/
│   └── bot_poller_test.go                # Regressão garantindo ausência de SanitizedContext e RawSecret no Telegram
└── c2web/
    ├── handler_test.go                   # Auditoria estática CSP/XSS dos assets atualizados
    └── static/
        ├── index.html                    # Controles #policy-capture-context / #policy-max-context-bytes e #alert-context-section
        └── assets/
            ├── styles.css                # Estilo do visualizador de contexto e badges nos dois temas
            ├── api.js                    # Método getAlertDetail(id) -> GET /api/v1/alerts/{id}
            ├── policy-logic.js           # Validação, defaults e diff para capture_context e max_context_bytes
            ├── alerts-export.js          # Colunas sanitized_context e context_truncated com sanitizeCSVCell
            └── app.js                    # Carregamento sob demanda em #alert-modal (.textContent), badge e editor
```

**Structure Decision**: Manter integralmente a estrutura atual do Monolito Modular DDD (`internal/domain/`, `internal/application/`, `internal/infrastructure/`), estendendo as entidades e adaptadores existentes com apenas um novo arquivo de migration SQL (`003_alert_prompt_context.sql`), sem criar novos pacotes nem dependências externas.

## Complexity Tracking

> Nenhuma violação à Constituição **v2.0.0** foi introduzida; nenhuma justificativa excepcional é necessária.
