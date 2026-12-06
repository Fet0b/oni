# Implementation Plan: Agente Endpoint DLP e Local Secure Web Gateway (Windows)

**Branch**: `001-endpoint-dlp-swg` | **Date**: 2026-12-06 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/001-endpoint-dlp-swg/spec.md` e diretrizes obrigatórias em `AGENTS.md`.

## Summary

Construir um **Monolito Modular em Go (DDD)** composto por dois binários — o **Agente Endpoint Windows** (`cmd/agent`) e o **Plano de Controle / C2** (`cmd/c2`) — compartilhando um núcleo puro de domínio (`internal/domain`). O agente realiza inspeção local HTTP/HTTPS (MITM autorizado com Root CA corporativa, bypass TLS com precedência máxima, pré-compilação de regexes, cache `sync.RWMutex`, restauração de stream com *fail-open* parcial de 2 MB e fila offline transacional *store-and-forward* em `bbolt`), enquanto o C2 centraliza logs/alertas e versões de política em **PostgreSQL** com cache *write-through* em RAM (`ETag`/`304`), evoluindo em **4 fases incrementais**: (1) Core DDD + Proxy MITM explícito; (2) API Web modular + PostgreSQL + Cache *write-through* no C2 + Fila offline `bbolt` no Agente + Bot Telegram; (3) Interceptação transparente via WinDivert com prevenção de loop por PID e Fail-Open; (4) Empacotamento como Serviço do Windows (`SYSTEM`) com resolução de sessão ativa (`DOMÍNIO\usuário`) e scripts de provisionamento.

## Technical Context

**Language/Version**: Go 1.22+ (`CGO_ENABLED=0`, cross-compilation nativa Linux → Windows via `GOOS=windows GOARCH=amd64`).

**Primary Dependencies**:
- Biblioteca padrão Go (`net/http`, `crypto/tls`, `crypto/x509`, `regexp`, `sync`, `context`, `log/slog`, `bufio`, `io`, `bytes`, `embed`, `encoding/binary`).
- `go.etcd.io/bbolt` (Fase 2 — Agente: banco chave-valor transacional ACID 100% Go puro / zero CGO para fila offline *store-and-forward* de alertas e cache persistente da última política válida).
- `github.com/jackc/pgx/v5` / `pgxpool` (Fase 2 — C2: driver e pool PostgreSQL 100% Go puro / zero CGO para centralização de alertas/logs de auditoria e versões de política).
- `golang.org/x/sys/windows` e `golang.org/x/sys/windows/svc` (Fases 3 e 4: lazy-loading de `WinDivert.dll` e `wtsapi32.dll`, e ciclo de vida de Serviço do Windows).
- Runtime externo: PostgreSQL 16+ para o servidor `cmd/c2` (via Docker Compose em dev/homologação) e, apenas na estação Windows a partir da Fase 3, `WinDivert.dll` + `WinDivert64.sys` (WinDivert 2.2+).

**Storage**:
- **Agente**: Cache em memória *thread-safe* (`sync.RWMutex`) para decisão em tempo real no Data Plane + banco embarcado local **`bbolt`** (`agent-state.db`) contendo fila transacional FIFO *store-and-forward* (`alerts_outbox`, com `DELETE` imediato após `202 Accepted` do C2 e teto padrão de 10.000 eventos) e última política válida sincronizada (`policy_cache`), com fallback inicial para arquivo JSON local de bootstrap.
- **Plano de Controle (C2)**: **PostgreSQL** como repositório central durável de alertas/logs (`alerts` com ingestão idempotente `ON CONFLICT (id) DO NOTHING` e índices de busca para o SOC) e histórico/política ativa (`policies`), precedido por cache em memória *write-through* (`sync.RWMutex`) com suporte a `ETag`/`304 Not Modified` para leituras de política em zero I/O de banco.

**Testing**: `go test -race ./...` (testes unitários puros no domínio, testes de concorrência do cache, testes do spool `bbolt` em `t.TempDir()` simulando horas offline + reconexão + limpeza pós-`202`, testes de repositórios/API C2 e testes de integração HTTP/TLS com `httptest.NewTLSServer` e Root CA efêmera) + script de CI local-first (`scripts/ci-local.sh`).

**Target Platform**:
- **Agente**: Windows 64 bits (`windows/amd64`, com execução interativa também suportada em Linux para desenvolvimento e testes das Fases 1 e 2).
- **Plano de Controle (C2)**: Linux ou Windows (`linux/amd64`, `windows/amd64`).

**Project Type**: Monolito Modular DDD com dois pontos de entrada (`cmd/agent` e `cmd/c2`), pronto para consumo por futura plataforma web via API REST `/api/v1/*`.

**Performance Goals**:
- Overhead de inspeção local no Data Plane `< 50 ms` no p95 (`SC-004`).
- Entrega de alertas ao SOC/Telegram `< 5 s` em rede normal (`SC-006`).
- Sincronização de política `<= 60 s` com resposta `304 Not Modified` servida direto da RAM no C2 (`SC-005`).
- Recuperação Fail-Open `< 3 s` após encerramento abrupto na Fase 3 (`SC-007`).

**Constraints**:
- Decisão 100% local no Data Plane (zero chamadas síncronas de rede **e zero I/O bloqueante de disco** durante o tráfego; o Data Plane escreve apenas em canal em memória não-bloqueante drenado assincronamente para o `bbolt`).
- Limite padrão configurável de 2 MB para inspeção de corpo com *fail-open* parcial em streaming (`FR-020`).
- Fila de telemetria em dois estágios no Agente: canal rápido em memória (buffer não-bloqueante) + fila persistente transacional `bbolt` (*store-and-forward*, teto padrão de 10.000 alertas, `DELETE` ao receber `202 Accepted`) com idempotência por `alert.id` no PostgreSQL do C2.
- Mascaramento obrigatório nos alertas: 4 primeiros caracteres visíveis + `*` no restante, ou `****` se `<= 4` (`FR-014`).
- Modo didático obrigatório em Go + explicação DDD + CI local-first + README padrão TruffleHog + Conventional Commits + estratégia de branches (`AGENTS.md` e Constituição v1.2.0).

**Scale/Scope**: 4 fases incrementais cobrindo 4 User Stories (P1–P4), 20 requisitos funcionais (`FR-001`–`FR-020`) e 8 critérios mensuráveis (`SC-001`–`SC-008`).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

Verificado contra a Constituição ativa em [.specify/memory/constitution.md](../../.specify/memory/constitution.md) (v1.2.0) e as diretrizes operacionais de [AGENTS.md](../../AGENTS.md):

| Gate Constitucional (v1.2.0) | Pré-Design | Pós-Design (Phase 1) | Evidência |
|------------------------------|------------|----------------------|-----------|
| **I. Arquitetura DDD e Regra de Dependência** (`domain` com zero deps externas) | PASS | PASS | `internal/domain` usa apenas stdlib (`regexp`, `strings`, `time`, `errors`, `context`). `bbolt` e `pgx/v5` ficam estritamente confinados em `internal/infrastructure/storage/`. |
| **II. Separação Estrita Data Plane / Control Plane** (decisão 100% local) | PASS | PASS | `InspectRequest` lê apenas o cache `RWMutex` em RAM e enfileira alertas em `chan` não-bloqueante; gravação no `bbolt` e envio HTTP ao C2 ocorrem em goroutines separadas em background. |
| **III. Integridade de Stream, Inspeção TLS Segura e Fail-Open** | PASS | PASS | `CertAuthority` assina via Root CA; bypass tem precedência máxima; `io.LimitReader` (2 MB) + `io.MultiReader` restaura `r.Body`; WinDivert ignora `os.Getpid()` e fecha handles em Fail-Open. |
| **IV. Privacidade e Segurança por Padrão** | PASS | PASS | `MaskSecret` (4 chars + `*` ou `****`) é executado antes de gravar no `bbolt` local ou enviar ao C2/PostgreSQL/Telegram; tokens Bearer segregados (`Agent` vs `Admin`) e allowlist de `chat_id`. |
| **V. Modo Didático Obrigatório em Go** | PASS | PASS | Explicações didáticas planejadas para `bbolt` (transações ACID, Big-Endian keys), `pgxpool`, `embed.FS`, `RWMutex`, goroutines/channels, `io.ReadCloser` e DDD. |
| **VI. Entrega Incremental e Validação Verificável** | PASS | PASS | 4 fases estritas preservadas; `docker-compose.yml` para PostgreSQL na Fase 2 e cenários copiáveis de fila offline + limpeza pós-`202` em [quickstart.md](./quickstart.md). |
| **VII. Testes Automatizados Obrigatórios e CI Local-First** | PASS | PASS | `go test -race ./...` cobrindo domínio, spool `bbolt`, idempotência C2 e proxy MITM + script `scripts/ci-local.sh` validando `gofmt`, `go vet`, fronteiras DDD e cross-build `CGO_ENABLED=0 GOOS=windows`. |
| **VIII. Documentação Padrão TruffleHog, Conventional Commits e Branches** | PASS | PASS | `README.md` na raiz estruturado no padrão `trufflesecurity/trufflehog` e atualizado a cada fase; entregas em branch dedicada (`001-endpoint-dlp-swg` / `feat/*`) com commits Conventional Commits v1.0.0. |

**Resultado do Gate**: **APROVADO** (8/8 princípios constitucionais atendidos sem violações).

## Project Structure

### Documentation (this feature)

```text
specs/001-endpoint-dlp-swg/
├── plan.md                  # Este plano técnico (/speckit-plan)
├── research.md              # Decisões técnicas da Fase 0
├── data-model.md            # Entidades, validações e interfaces DDD (Fase 1)
├── quickstart.md            # Guia verificável ponta a ponta (Fases 1-4)
├── contracts/
│   ├── c2-api.yaml          # Contrato OpenAPI 3.0 da API REST do C2
│   └── telegram-bot.md      # Contrato de alertas e comandos do Bot Telegram
├── checklists/
│   └── requirements.md      # Checklist de qualidade da especificação (16/16)
└── tasks.md                 # A ser gerado por /speckit-tasks
```

### Source Code (repository root — Monolito Modular DDD)

```text
cmd/
├── agent/
│   └── main.go                          # Bootstrap do agente (CLI interativo ou Windows Service)
└── c2/
    └── main.go                          # Bootstrap do Plano de Controle (API Web + Bot Telegram)

internal/
├── domain/                              # NÚCLEO PURO (ZERO dependências externas)
│   ├── policy.go                        # Entidade Policy, Mode, DomainPattern, precedência Bypass > Monitorado
│   ├── rule.go                          # RegexRule, pré-compilação RE2, validação
│   ├── inspection.go                    # InspectionRequest, InspectionDecision, avaliação URL/Headers/Body
│   ├── alert.go                         # SecurityAlert e função pura MaskSecret (4 chars + *)
│   ├── ports.go                         # Interfaces: PolicyRepository, PolicyFetcher, AlertDispatcher, AlertSink, AlertStore, IdentityResolver
│   └── *_test.go                        # Testes unitários puros do domínio
│
├── application/                         # CASOS DE USO (depende APENAS de internal/domain)
│   ├── inspect_request.go               # Caso de uso Data Plane: avalia requisição + enfileira alerta assíncrono
│   ├── sync_policy.go                   # Caso de uso Control Plane (Agente): loop periódico + fallback offline
│   ├── manage_policy.go                 # Caso de uso C2: obter/atualizar/mutar política (compartilhado por API Web e Telegram)
│   ├── ingest_alert.go                  # Caso de uso C2: persistir alerta + notificar SOC/Telegram
│   └── *_test.go                        # Testes unitários com mocks das portas do domínio
│
└── infrastructure/                      # ADAPTADORES CONCRETOS (implementam portas do domain)
    ├── cache/
    │   ├── memory_policy_repo.go        # Cache thread-safe (sync.RWMutex) para o Agente
    │   └── cached_policy_store.go       # Cache write-through (sync.RWMutex + ETag) para o C2
    ├── proxy/
    │   ├── ca.go                        # Carregamento Root CA (ca.crt/ca.key) + cache dinâmico de certs TLS
    │   ├── server.go                    # Proxy HTTP/HTTPS MITM (explícito :8080 e transparente SNI) + restauração r.Body
    │   └── proxy_test.go                # Testes de integração MITM, 403, bypass TLS e restauração de stream
    ├── telemetry/
    │   ├── async_dispatcher.go          # Canal em RAM non-blocking + workers store-and-forward sobre AlertOutbox (DELETE pós-202 + backoff)
    │   └── c2_client.go                 # Cliente HTTP do Agente (GET /policy com If-None-Match + POST /alerts)
    ├── c2api/
    │   ├── router.go                    # Módulo HTTP REST (/healthz, /api/v1/policy, /api/v1/alerts com filtros)
    │   └── auth_middleware.go           # Autenticação Bearer separada (AgentToken vs AdminToken)
    ├── telegram/
    │   ├── client.go                    # Envio de alertas formatados via Telegram Bot API
    │   └── bot_poller.go                # Comandos SOC (/status, /policy, /mode, /add_*, /remove_*) com allowlist chat_id
    ├── storage/
    │   ├── json_policy_loader.go        # Carregador de política JSON local de bootstrap (Fase 1 / fallback inicial)
    │   ├── bbolt_store.go               # Agente (Go puro): fila FIFO transacional alerts_outbox + policy_cache em bbolt
    │   └── postgres/
    │       ├── migrations/              # SQL DDL embutido via embed.FS (tabelas policies e alerts + índices)
    │       ├── db.go                    # Pool pgxpool + executor automático de migrations no boot do C2
    │       ├── policy_store.go          # Persistência e histórico de políticas no PostgreSQL
    │       └── alert_store.go           # Persistência centralizada idempotente (ON CONFLICT DO NOTHING) + consultas filtradas
    ├── identity/
    │   ├── resolver_windows.go          # //go:build windows — WTS active session (DOMÍNIO\usuário / SYSTEM)
    │   └── resolver_other.go            # //go:build !windows — fallback desenvolvimento Linux/macOS
    ├── windivert/
    │   ├── redirector_windows.go        # //go:build windows — LazyDLL WinDivert (LAYER_FLOW PID + LAYER_NETWORK DNAT/SNAT + Fail-Open)
    │   └── redirector_other.go          # //go:build !windows — stub seguro para compilação/testes fora do Windows
    └── winsvc/
        ├── service_windows.go           # //go:build windows — golang.org/x/sys/windows/svc
        └── service_other.go             # //go:build !windows — execução interativa com SIGINT/SIGTERM

configs/
└── policy.example.json                  # Política JSON local de exemplo para Fase 1 / bootstrap

deployments/
└── docker-compose.yml                   # PostgreSQL 16 local pronto para desenvolvimento e testes da Fase 2

scripts/
├── ci-local.sh                          # Esteira CI local-first (gofmt, go vet, auditoria DDD, go test -race, cross-build Windows)
└── windows/
    ├── install.ps1                      # Instala Root CA no Trusted Root + registra e inicia Serviço Windows
    └── uninstall.ps1                    # Para/remove Serviço Windows e limpa artefatos
```

**Structure Decision**: Escolhida a estrutura de **Monolito Modular DDD em Go** sob `cmd/` e `internal/`, com isolamento de dependências específico do Windows via *build tags* (`_windows.go` / `_other.go`). Isso permite que `internal/domain` permaneça 100% puro, que a API Web e o Bot do Telegram no C2 compartilhem exatamente os mesmos casos de uso em `internal/application`, e que toda a lógica central seja testada com `go test -race ./...` em Linux antes de cruzar o build para Windows.

## Estratégia de Entrega Incremental (4 Fases)

1. **Fase 1 — Core DDD + Proxy MITM Explícito + CI Local-First (User Story 1 / P1)**:
   - `go.mod`, `scripts/ci-local.sh`, `internal/domain/*`, `internal/application/inspect_request.go`, `internal/infrastructure/cache/memory_policy_repo.go`, `internal/infrastructure/storage/json_policy_loader.go`, `internal/infrastructure/proxy/*`, `internal/infrastructure/identity/*`, `cmd/agent/main.go`, `configs/policy.example.json` e `README.md` (estrutura inicial no padrão TruffleHog).
   - Validação: esteira `scripts/ci-local.sh` (`go test -race ./...` + cross-build) + testes manuais com `curl` (`403 Forbidden`, `alert_only` com body intacto, bypass TLS).
2. **Fase 2 — Control Plane (C2 com PostgreSQL) + Fila Offline `bbolt` + Telegram (User Story 2 / P2)**:
   - `deployments/docker-compose.yml`, `internal/application/{sync_policy,manage_policy,ingest_alert}.go`, `internal/infrastructure/storage/bbolt_store.go`, `internal/infrastructure/storage/postgres/*`, `internal/infrastructure/{telemetry,c2api,telegram}`, `internal/infrastructure/cache/cached_policy_store.go`, `cmd/c2/main.go` e atualização do `README.md`.
   - Validação: migrations automáticas no PostgreSQL, sync condicional (`304 Not Modified`), isolamento de tokens Bearer, alertas mascarados no PostgreSQL e Telegram (sem duplicatas em retry), comandos SOC e teste completo *store-and-forward* (agente offline gerando alertas em `bbolt` → reconexão com C2 → entrega `202 Accepted` → limpeza automática do banco local).
3. **Fase 3 — Interceptação Transparente com WinDivert (User Story 3 / P3)**:
   - `internal/infrastructure/windivert/*` + listener transparente por SNI no `internal/infrastructure/proxy/server.go` e atualização do `README.md`.
   - Validação: cross-compilation `GOOS=windows GOARCH=amd64`, captura transparente portas 80/443 sem proxy no navegador, prevenção de loop por PID e teste de Fail-Open (`Stop-Process -Force`).
4. **Fase 4 — Serviço do Windows e Provisionamento (User Story 4 / P4)**:
   - `internal/infrastructure/winsvc/*`, `scripts/windows/{install.ps1,uninstall.ps1}` e atualização final do `README.md`.
   - Validação: instalação automatizada da Root CA + serviço `SYSTEM`, persistência após reboot, atribuição `DOMÍNIO\usuário` nos alertas e recusa de parada por usuário padrão.

## Complexity Tracking

Nenhuma violação de constituição ou complexidade injustificada identificada. Todas as camadas e módulos mapeiam diretamente para requisitos obrigatórios da especificação e do `AGENTS.md`.
