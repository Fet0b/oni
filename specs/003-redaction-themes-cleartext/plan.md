# Implementation Plan: Configurações de Tema, Substituição de Credenciais em Trânsito e Exibição em Texto Claro no Painel

**Branch**: `003-redaction-themes-cleartext` | **Date**: 2026-12-07 | **Spec**: [spec.md](spec.md)  
**Input**: Feature specification from `/specs/003-redaction-themes-cleartext/spec.md`

## Summary

Implementar três capacidades integradas mantendo rigorosamente o Monolito Modular DDD (`github.com/Fet0b/oni`) e a Constituição **v2.0.0**:

1. **Substituição de credenciais em trânsito (`replace`)**: estender o motor puro de regras (`internal/domain`) e os manipuladores HTTP/HTTPS MITM (`internal/infrastructure/proxy`) para suportar regras com ação `replace` e texto substituto obrigatório por regra, aplicando precedência `block > replace > alert_only`, mantendo `replace` ativa mesmo em modo global `alert_only`, escapando valores em payloads JSON e suportando reescrita segura em corpos `gzip` dentro do limite de inspeção (`2 MB`), preservando integralmente `bypass_tls_domains`.
2. **Captura, revelação sob demanda e exportação auditada em texto claro**: capturar o segredo original no alerta (`SecurityAlert.RawSecret`), omitir `raw_secret` na listagem `GET /api/v1/alerts` (`has_raw_secret: bool`), expor `POST /api/v1/alerts/{id}/reveal` e `GET /api/v1/alerts/export` autenticados por `C2_ADMIN_TOKEN` com registro obrigatório em `audit_logs` (PostgreSQL migration `002_replace_cleartext_audit.sql`), gravando também `publish_policy` e preservando o Bot do Telegram congelado/estritamente mascarado.
3. **Botão de Configurações e alternância de temas no painel (`c2web`)**: adicionar botão **Configurações** + modal `#settings-modal` na SPA embutida (`//go:embed`) permitindo troca instantânea entre **Oni Purple Ops** (`oni-purple-ops`) e **Corporativo Clássico** (`classic-corporate`) via CSS custom properties e `data-theme` em `document.documentElement`, persistindo em `localStorage` sem recarregar a página, sem descartar rascunhos e com zero violações à CSP estrita.

## Technical Context

**Language/Version**: Go `1.25+` (`CGO_ENABLED=0`) + Vanilla ES Modules / HTML5 / CSS3 (`//go:embed`)  
**Primary Dependencies**: Stdlib Go (`regexp`, `compress/gzip`, `encoding/json`, `net/http`, `sync`, `io`), `github.com/jackc/pgx/v5`, `go.etcd.io/bbolt`, `golang.org/x/sys` (zero dependências JS externas ou CDNs)  
**Storage**: PostgreSQL 16+ (migrations SQL embutidas `001_init.sql` + `002_replace_cleartext_audit.sql` para `alerts`, `policies` e `audit_logs`), `bbolt` local (`alerts_outbox` + `policy_cache`) e `window.localStorage` (`oni_cp_theme` no navegador)  
**Testing**: `go test -race -v ./...`, `gofmt`, `go vet ./...`, auditoria de fronteiras DDD, `TestEmbeddedAssetsStaticSecurityAudit`, cross-compilation `GOOS=windows GOARCH=amd64`, e testes unitários JS (Node `--test` se aplicável) via `./scripts/ci-local.sh`  
**Target Platform**: Control Plane em Linux/Docker (`distroless/static-debian12:nonroot`) + Agente Endpoint em Linux/macOS/Windows 64 bits (`oni-agent.exe`); Console Web em navegadores modernos  
**Project Type**: Monolito Modular Go (Data Plane proxy/WinDivert + Control Plane API/Web SPA)  
**Performance Goals**: Decisão e substituição no Data Plane 100% locais em RAM (`< 50 ms` p95 sem chamadas síncronas ao Control Plane); troca de tema no painel instantânea (`< 100 ms`)  
**Constraints**: `CGO_ENABLED=0`, execução *air-gapped* no `c2web`, CSP `script-src 'self'; style-src 'self'`, zero segredos em texto claro ou tokens Bearer em logs de stdout/aplicação, Telegram congelado e estritamente mascarado, tela dedicada de consulta a `audit_logs` fora do escopo (entrega futura)  
**Scale/Scope**: Suporta até `500` alertas por consulta, corpos até `2 MB` inspecionados (`DefaultMaxInspectBytes`), dois temas oficiais (`oni-purple-ops` e `classic-corporate`) e 3 tipos de evento em `audit_logs` (`reveal_secret`, `export_alerts`, `publish_policy`)

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Princípio (Constituição v2.0.0) | Pré-Design | Pós-Design | Evidência / Conformidade |
|---|---|---|---|
| **I. Arquitetura DDD e Regra de Dependência** | PASS | PASS | `RegexRule`, `InspectionDecision`, `SecurityAlert`, `AuditEvent` e portas `AlertStore`/`AuditStore` residem em `internal/domain` (zero deps externas); casos de uso em `internal/application` (`InspectRequestUseCase`, `ManagePolicyUseCase`, `IngestAlertUseCase`, `AuditUseCase`); HTTP/proxy/Postgres/`c2web` permanecem isolados em `internal/infrastructure`. |
| **II. Separação Estrita Data Plane / Control Plane** | PASS | PASS | Avaliação e substituição (`replace`) rodam 100% em RAM com regexes pré-compiladas (`sync.RWMutex`) sem chamadas síncronas ao Control Plane; alertas (com `RawSecret`) continuam enfileirados em canal não-bloqueante + `bbolt`. |
| **III. Integridade de Stream, Inspeção TLS e Fail-Open** | PASS | PASS | `bypass_tls_domains` mantém precedência máxima sem leitura/modificação; reescrita trata JSON escaping e `gzip` com `io.LimitReader` + recálculo de `Content-Length`, e faz *fail-open* de reescrita quando `BodyTruncated == true` ou carga binária. |
| **IV. Privacidade, Segurança por Padrão e Auditoria** | PASS | PASS | Listagem `GET /api/v1/alerts` omite `raw_secret` (`has_raw_secret: bool`); revelação (`POST /api/v1/alerts/{id}/reveal`), exportação (`GET /api/v1/alerts/export`) e publicação (`PUT /api/v1/policy`) exigem `C2_ADMIN_TOKEN` e gravam `audit_logs`; Telegram permanece congelado/mascarado; zero segredos em logs técnicos. |
| **V. Modo Didático Obrigatório em Go** | PASS | PASS | Código de domínio, reescrita de stream (`bytes.Reader`/`compress/gzip`), portas e migrations serão comentados explicando o porquê de concorrência, segurança e DDD. |
| **VI. Entrega Incremental e Validação Verificável** | PASS | PASS | Escopo delimitado à feature `003` (sem reabrir Telegram nem construir tela de auditoria nesta entrega), validável via cenários objetivos em [quickstart.md](quickstart.md). |
| **VII. Testes Automatizados Obrigatórios e CI Local-First** | PASS | PASS | Plano prevê table-driven tests em `domain` e `application`, testes `-race` para `proxy` (JSON, gzip, URL, precedência, bypass), `c2api` (reveal, export, audit_logs), `postgres` e `c2web` (auditoria CSP/XSS), todos validados por `./scripts/ci-local.sh`. |
| **VIII. Documentação, Conventional Commits e Branches** | PASS | PASS | Desenvolvimento em branch `003-redaction-themes-cleartext` (ou `feat/...`), commits no padrão Conventional Commits e atualização do `README.md` ao concluir. |

## Project Structure

### Documentation (this feature)

```text
specs/003-redaction-themes-cleartext/
├── plan.md                               # Este arquivo (/speckit-plan)
├── research.md                           # Decisões técnicas (Fase 0)
├── data-model.md                         # Entidades, portas DDD, PostgreSQL e tema (Fase 1)
├── quickstart.md                         # Guia de validação ponta a ponta (Fase 1)
├── contracts/
│   ├── control-plane-api.yaml            # OpenAPI 3.0.3 (replace, reveal, export, audit)
│   └── schemas-and-ui.md                 # Contrato dos JSON Schemas e UI Web c2web
└── checklists/
    └── requirements.md                   # Checklist de qualidade da spec
```

### Source Code (repository root)

```text
contracts/schemas/
├── rule.schema.json                      # Adicionar action="replace" + replacement condicional
└── security-alert.schema.json            # Adicionar action="replace" + raw_secret opcional

internal/domain/
├── rule.go                               # RuleActionReplace, Replacement, ErrEmptyRuleReplacement
├── policy.go / inspection.go             # Evaluate com replace, precedência e ReplacedBody/ReplacedURL
├── alert.go                              # DecisionReplace e SecurityAlert.RawSecret
├── audit.go                              # AuditEvent, AuditAction, AuditFilter
└── ports.go                              # AlertStore.GetByID e nova porta AuditStore

internal/application/
├── inspect_request.go                    # Preencher RawSecret no SecurityAlert enfileirado
├── manage_policy.go                      # Registrar auditoria (publish_policy) opcional/via serviço
├── ingest_alert.go                       # GetByID / RevealAlert + validação de action="replace"
└── audit.go                              # Record / Query em AuditStore (sem UI dedicada nesta entrega)

internal/infrastructure/
├── proxy/
│   ├── server.go                         # Reescrita HTTP/HTTPS (JSON escaping, gzip, URL, Content-Length)
│   ├── rewrite.go                        # Reescrita in-place preservando ordem original (JSON escaping, gzip, URL)
│   └── blockpage.go                      # Sem alteração funcional (apenas bloco 403)
├── storage/
│   ├── json_policy_loader.go             # Validação de replacement no JSON da política
│   ├── bbolt_store.go                    # Persistência transparente de RawSecret no JSON armazenado
│   └── postgres/
│       ├── migrations/
│       │   └── 002_replace_cleartext_audit.sql  # CHECK action + raw_secret + tabela audit_logs
│       ├── alert_store.go                # SaveIdempotent, Query, GetByID com raw_secret
│       └── audit_store.go                # Implementação PostgreSQL de domain.AuditStore
├── c2api/
│   ├── router.go                         # GET /alerts (sem raw_secret), POST /alerts/{id}/reveal, GET /alerts/export, audit em PUT /policy
│   └── auth_middleware.go                # Mantém segregação Agent vs. Admin
└── c2web/
    ├── handler.go                        # Mantém CSP estrita e //go:embed
    └── static/
        ├── index.html                    # Botão Configurações, #settings-modal, campo replacement, botões Revelar/Copiar
        └── assets/
            ├── styles.css                # Temas [data-theme="oni-purple-ops"] e [data-theme="classic-corporate"]
            ├── api.js                    # revealAlert(), exportAlerts()
            ├── policy-logic.js           # Validação, diff e simulador local para action="replace" + replacement
            ├── alerts-export.js          # Inclusão segura de raw_secret em CSV/JSON
            └── app.js                    # Seletor de tema (localStorage), fluxo Revelar/Copiar, editor replace

cmd/c2/
└── main.go                               # Injeção de postgres.NewAuditStore no router/casos de uso
```

**Structure Decision**: Manter integralmente a estrutura existente do Monolito Modular DDD (`cmd/`, `internal/domain/`, `internal/application/`, `internal/infrastructure/`) adicionando apenas `internal/domain/audit.go`, `internal/application/audit.go`, `internal/infrastructure/proxy/rewrite.go`, `internal/infrastructure/storage/postgres/audit_store.go` e a migration `002_replace_cleartext_audit.sql`, sem criar novos binários nem dependências externas.

## Complexity Tracking

> Nenhuma violação à Constituição **v2.0.0** foi introduzida; nenhuma justificativa excepcional é necessária.
