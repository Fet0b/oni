---
description: "Lista de tarefas ordenada por dependências para o Agente Endpoint DLP / Local SWG (4 fases incrementais)"
---

# Tasks: Agente Endpoint DLP e Local Secure Web Gateway (Windows)

**Input**: Design documents from `/specs/001-endpoint-dlp-swg/`
**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/c2-api.yaml`, `contracts/telegram-bot.md`, `quickstart.md`, `.specify/memory/constitution.md` (v1.2.0)

**Tests**: Obrigatórios conforme **Princípio VII da Constituição v1.2.0** (testes unitários *table-driven* em `internal/domain` e `internal/application`, testes concorrentes com `go test -race ./...`, testes de integração HTTP/TLS e esteira de CI local-first).

**Organization**: Tarefas agrupadas por fase e por User Story (`US1`–`US4`), respeitando estritamente a entrega incremental de 4 fases da Constituição e do `AGENTS.md`.

## Format: `[ID] [P?] [Story?] Description`

- **[P]**: Pode ser executada em paralelo (arquivos distintos, sem dependência de tarefa incompleta).
- **[Story]**: User Story correspondente (`[US1]`, `[US2]`, `[US3]`, `[US4]`) — obrigatório apenas nas fases de User Story.
- Todos os caminhos de arquivo são relativos à raiz do repositório.

---

## Phase 1: Setup (Infraestrutura Compartilhada e CI Local-First)

**Purpose**: Inicializar o módulo Go 1.22+, estrutura de diretórios do Monolito Modular DDD, política de exemplo e esteira de CI local-first.

- [X] T001 Inicializar módulo Go (`go.mod` para Go 1.22+ com `CGO_ENABLED=0`) e criar estrutura de diretórios DDD (`cmd/agent`, `cmd/c2`, `internal/domain`, `internal/application`, `internal/infrastructure/{cache,proxy,telemetry,c2api,telegram,storage/postgres/migrations,identity,windivert,winsvc}`, `configs`, `deployments`, `scripts/windows`) em `go.mod`
- [X] T002 [P] Criar política JSON local de exemplo para bootstrap e validação da Fase 1 cobrindo `Policy.Version`, `Policy.Mode`, `Policy.MonitoredDomains`, `Policy.BypassTLSDomains` e `Policy.RegexRules` conforme `data-model.md` em `configs/policy.example.json`
- [X] T003 [P] Criar esteira de CI local-first validando `gofmt`, `go vet ./...`, auditoria de fronteiras DDD (zero imports externos em `internal/domain` e zero imports de `infrastructure` em `internal/application`), `go test -race ./...` e cross-compilation `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...` em `scripts/ci-local.sh`
- [X] T004 [P] Criar `.gitignore` ignorando binários (`bin/`), certificados gerados de teste (`certs/`), arquivos de estado locais (`data/*.db`) e variáveis `.env` em `.gitignore`

---

## Phase 2: Foundational (Núcleo Puro de Domínio — Pré-Requisito Bloqueante)

**Purpose**: Implementar 100% do núcleo puro `internal/domain` (zero dependências externas) e suas portas DDD. Nenhuma User Story pode iniciar antes da conclusão e validação verde desta fase.

**⚠️ CRITICAL**: Todo código desta fase MUST importar exclusivamente a biblioteca padrão Go e incluir comentários didáticos e testes unitários *table-driven*.

- [X] T005 [P] Implementar entidade `RegexRule` com validação e pré-compilação RE2 citando `data-model.md` (`RegexRule.ID`, `RegexRule.Pattern`, `RegexRule.Action`) em `internal/domain/rule.go`
- [X] T006 [P] Implementar entidade `SecurityAlert` e função pura `MaskSecret` (4 primeiros caracteres + `*` ou `****` para `<= 4`, incluindo mascaramento de segredos em URL) citando `data-model.md` (`SecurityAlert.ID`, `SecurityAlert.Timestamp`, `SecurityAlert.Username`, `SecurityAlert.Hostname`, `SecurityAlert.URL`, `SecurityAlert.PolicyVersion`, `SecurityAlert.RuleIDs`, `SecurityAlert.Action`, `SecurityAlert.MaskedSnippet`) em `internal/domain/alert.go`
- [X] T007 Implementar agregado raiz `Policy`, normalização de host, matching exato/curinga (`*.dominio.com`) e precedência `BypassTLSDomains > MonitoredDomains` (lista vazia = inspeciona tudo fora de bypass) citando `data-model.md` (`Policy.Version`, `Policy.Mode`, `Policy.MonitoredDomains`, `Policy.BypassTLSDomains`, `Policy.RegexRules`) em `internal/domain/policy.go` (depende de T005)
- [X] T008 Implementar `InspectionRequest`, `InspectionDecision` e avaliação pura de URL, cabeçalhos e amostra de corpo com resolução de conflito (`block > alert_only` e rebaixamento quando `Policy.Mode == "alert_only"`) citando `data-model.md` (`InspectionRequest.Host`, `InspectionRequest.Method`, `InspectionRequest.URL`, `InspectionRequest.Headers`, `InspectionRequest.BodySample`, `InspectionRequest.BodyTruncated`, `InspectionRequest.Username`, `InspectionRequest.Hostname`, `InspectionDecision.Action`, `InspectionDecision.MatchedRules`, `InspectionDecision.PrimaryRuleID`) em `internal/domain/inspection.go` (depende de T006, T007)
- [X] T009 [P] Definir todas as portas (interfaces Go) do domínio (`PolicyRepository`, `LocalPolicyStore`, `PolicyFetcher`, `AlertDispatcher`, `AlertOutbox`, `AlertSink`, `AlertStore`, `AlertFilter`, `OutboxItem`, `IdentityResolver`) conforme `data-model.md` em `internal/domain/ports.go` (depende de T006, T007)
- [X] T010 [P] Escrever testes unitários *table-driven* cobrindo compilação/rejeição de regex inválida, precedência `bypass > monitored`, curingas `*.dominio.com`, conflito `block > alert_only` e mascaramento `MaskSecret` em `internal/domain/domain_test.go` (depende de T005, T006, T007, T008)

**Checkpoint**: Núcleo DDD `internal/domain` 100% puro, testado com `go test -race ./internal/domain/...` e pronto para as entregas incrementais por fase.

---

## Phase 3: User Story 1 — Inspeção Local de Tráfego Web e Bloqueio DLP via Proxy Explícito (Priority: P1) 🎯 MVP (Fase 1)

**Goal**: Entregar o Agente Endpoint funcional em modo proxy explícito (`127.0.0.1:8080`) com inspeção TLS MITM via Root CA própria, bypass TLS sem quebrar certificado, decisão 100% local via cache `sync.RWMutex`, bloqueio `403 Forbidden`, restauração íntegra de `r.Body` com *fail-open* parcial de 2 MB e documentação inicial no padrão TruffleHog.

**Independent Test**: Executar `./scripts/ci-local.sh`, iniciar `bin/anjo-agent --listen 127.0.0.1:8080 --policy configs/policy.example.json --ca-cert certs/ca.crt --ca-key certs/ca.key` e validar com `curl` os cenários A (`403 Forbidden`), B (`alert_only` com payload idêntico byte a byte) e C (bypass TLS com certificado original) conforme `quickstart.md`.

### Tests for User Story 1 ⚠️

- [X] T011 [P] [US1] Escrever testes unitários do caso de uso `InspectRequest` com mocks de `PolicyRepository`, `AlertDispatcher` e `IdentityResolver` cobrindo `allow`, `alert_only`, `block` e `PassThrough` em `internal/application/inspect_request_test.go`
- [X] T012 [P] [US1] Escrever testes concorrentes (`-race`) do cache em memória `MemoryPolicyRepository` (múltiplos leitores `RLock` + escritor `Lock`) em `internal/infrastructure/cache/memory_policy_repo_test.go`
- [X] T013 [P] [US1] Escrever testes de integração ponta a ponta com `httptest.NewTLSServer` e Root CA efêmera validando bloqueio `403 Forbidden`, bypass TLS com certificado original, restauração de `r.Body` byte a byte e *fail-open* parcial > 2 MB em `internal/infrastructure/proxy/proxy_test.go`

### Implementation for User Story 1

- [X] T014 [US1] Implementar caso de uso `InspectRequest` no Data Plane (leitura 100% local do `PolicyRepository`, mascaramento e enfileiramento não-bloqueante via `AlertDispatcher`) em `internal/application/inspect_request.go`
- [X] T015 [P] [US1] Implementar cache *thread-safe* `MemoryPolicyRepository` protegido por `sync.RWMutex` satisfazendo `domain.PolicyRepository` em `internal/infrastructure/cache/memory_policy_repo.go`
- [X] T016 [P] [US1] Implementar carregador de política JSON local de bootstrap com validação de domínio em `internal/infrastructure/storage/json_policy_loader.go`
- [X] T017 [P] [US1] Implementar resolvedor de identidade multiplataforma para Linux/macOS (`//go:build !windows`, fallback `os/user` + `os.Hostname`) satisfazendo `domain.IdentityResolver` em `internal/infrastructure/identity/resolver_other.go`
- [X] T018 [P] [US1] Implementar carregador de Root CA (`ca.crt`/`ca.key`) e emissor/cache dinâmico de certificados TLS (`sync.RWMutex`) em `internal/infrastructure/proxy/ca.go`
- [X] T019 [US1] Implementar servidor Proxy HTTP/HTTPS MITM explícito (`CONNECT`, túnel raw para `BypassTLS`, inspeção HTTP/HTTPS para `Inspect`, resposta `403 Forbidden`, leitura limitada configurável padrão 2 MB via `io.LimitReader` + restauração de stream com `io.MultiReader` preservando `Close()` e validação de certificado upstream) em `internal/infrastructure/proxy/server.go` (depende de T014, T018)
- [X] T020 [US1] Implementar bootstrap do agente (`cmd/agent/main.go`) com flags CLI (`--listen`, `--policy`, `--ca-cert`, `--ca-key`, `--max-body-bytes`), injeção de dependências DDD, logger estruturado `log/slog` (sink local de alertas na Fase 1) e *graceful shutdown* via `context.Context` em `cmd/agent/main.go` (depende de T015, T016, T017, T019)
- [X] T021 [US1] Escrever `README.md` inicial seguindo rigorosamente o padrão `trufflesecurity/trufflehog` (cabeçalho com badges, *"O que é o Anjo?"* em pilares, *Demo / Quick Start* da Fase 1, *Instalação*, *Uso e Comandos*, *Configuração e Políticas*, *Arquitetura DDD & Segurança*) em `README.md`

**Checkpoint (Fase 1 / MVP)**: `./scripts/ci-local.sh` verde (incluindo `go test -race ./...` e cross-build Windows) e todos os cenários da Fase 1 em `quickstart.md` validados.

---

## Phase 4: User Story 2 — Gestão Remota de Políticas (C2 + PostgreSQL), Fila Offline (`bbolt`) e Telemetria SOC/Telegram (Priority: P2) (Fase 2)

**Goal**: Entregar o servidor Plano de Controle (`cmd/c2`) com persistência centralizada em **PostgreSQL (`pgx/v5`)**, cache *write-through* em RAM (`ETag`/`304`), API REST modular autenticada por Bearer segregado (`Agent` vs `Admin`) e Bot do Telegram; e evoluir o agente com sincronização assíncrona em background e fila offline transacional *store-and-forward* em **`bbolt`** (`DELETE` imediato após `202 Accepted` + cache persistente da última política válida).

**Independent Test**: Subir PostgreSQL via `deployments/docker-compose.yml`, rodar `cmd/c2` e `cmd/agent`, publicar política via `PUT /api/v1/policy`, confirmar `304 Not Modified`, derrubar `anjo-c2`, disparar alertas (armazenados em `bbolt`), religar `anjo-c2` e confirmar entrega sem duplicação no PostgreSQL/Telegram e limpeza automática da fila local no `bbolt` (`quickstart.md` Fase 2).

### Tests for User Story 2 ⚠️

- [X] T022 [P] [US2] Escrever testes unitários dos casos de uso `SyncPolicy`, `ManagePolicy` e `IngestAlert` (fallback offline, rejeição de regex inválida, idempotência evitando duplicar alerta no Telegram) em `internal/application/control_plane_test.go`
- [X] T023 [P] [US2] Escrever testes concorrentes (`-race`) do `BBoltStore` em `t.TempDir()` validando ordem FIFO Big-Endian, teto máximo `maxPending` (descarte do mais antigo em overflow), `DELETE` pós-`Acknowledge`, persistência de `policy_cache` e sobrevivência a reabertura do arquivo em `internal/infrastructure/storage/bbolt_store_test.go`
- [X] T024 [P] [US2] Escrever testes concorrentes (`-race`) do `AsyncDispatcher` (canal em RAM non-blocking → persistência `bbolt` → retry com backoff quando C2 offline → `DELETE` ao receber `202 Accepted`) em `internal/infrastructure/telemetry/async_dispatcher_test.go`
- [X] T025 [P] [US2] Escrever testes de contrato e integração da API REST do C2 (`c2-api.yaml`: `/healthz`, `GET /api/v1/policy` com `ETag`/`304`, `PUT /api/v1/policy` rejeitando `AgentToken` com `403`, `POST /api/v1/alerts` retornando `202` idempotente, `GET /api/v1/alerts` com filtros `hostname`, `username`, `action`, `limit`) em `internal/infrastructure/c2api/router_test.go`
- [X] T026 [P] [US2] Escrever testes unitários do parser de comandos do Bot Telegram e validação estrita da *allowlist* de `chat_id` (`telegram-bot.md`) em `internal/infrastructure/telegram/bot_poller_test.go`

### Implementation for User Story 2

- [X] T027 [P] [US2] Criar `deployments/docker-compose.yml` com PostgreSQL 16 (volume persistente e healthcheck) para desenvolvimento e homologação da Fase 2 em `deployments/docker-compose.yml`
- [X] T028 [P] [US2] Implementar caso de uso `SyncPolicy` (loop periódico com `context.Context`, atualização atômica do `PolicyRepository` + gravação em `LocalPolicyStore` e manutenção da política atual em caso de erro/offline) em `internal/application/sync_policy.go`
- [X] T029 [P] [US2] Implementar caso de uso `ManagePolicy` (obter, atualizar e mutar modo/domínios/regras compartilhado pela API Web e pelo Bot Telegram) em `internal/application/manage_policy.go`
- [X] T030 [P] [US2] Implementar caso de uso `IngestAlert` (persistência idempotente via `AlertStore.SaveIdempotent` + despacho assíncrono ao `AlertSink` do Telegram somente quando `inserted == true`) em `internal/application/ingest_alert.go`
- [X] T031 [US2] Adicionar dependências Go puras `go.etcd.io/bbolt` e `github.com/jackc/pgx/v5` em `go.mod` e implementar `BBoltStore` com buckets `alerts_outbox` (chaves `uint64` Big-Endian + `DELETE` em `Acknowledge`) e `policy_cache` (`active_policy`) conforme `data-model.md` em `internal/infrastructure/storage/bbolt_store.go`
- [X] T032 [P] [US2] Criar migrations SQL versionadas embutidas via `embed.FS` criando tabelas `policies` (`version`, `mode`, `payload`, `is_active`, `created_at` com índice único parcial ativo) e `alerts` (`id` PK, `occurred_at`, `received_at`, `username`, `hostname`, `url`, `policy_version`, `rule_ids`, `action`, `masked_snippet` + índices) conforme `data-model.md` em `internal/infrastructure/storage/postgres/migrations/001_init.sql`
- [X] T033 [US2] Implementar pool `pgxpool` e executor automático de migrations no boot do C2 em `internal/infrastructure/storage/postgres/db.go` (depende de T031, T032)
- [X] T034 [P] [US2] Implementar repositório PostgreSQL de políticas (`policies`) satisfazendo `domain.PolicyRepository` em `internal/infrastructure/storage/postgres/policy_store.go` (depende de T033)
- [X] T035 [P] [US2] Implementar repositório PostgreSQL de alertas (`alerts` com `ON CONFLICT (id) DO NOTHING` e consultas filtradas por `hostname`, `username`, `action`, `limit`) satisfazendo `domain.AlertStore` em `internal/infrastructure/storage/postgres/alert_store.go` (depende de T033)
- [X] T036 [P] [US2] Implementar cache de leitura *write-through* `CachedPolicyStore` (`sync.RWMutex`, JSON pré-serializado + `ETag`) decorando o `PolicyRepository` PostgreSQL em `internal/infrastructure/cache/cached_policy_store.go` (depende de T034)
- [X] T037 [P] [US2] Implementar cliente HTTP do agente (`C2Client`: `GET /api/v1/policy` com `If-None-Match` → `304` e `POST /api/v1/alerts` validando `202 Accepted`) em `internal/infrastructure/telemetry/c2_client.go`
- [X] T038 [US2] Implementar despachante assíncrono em dois estágios `AsyncDispatcher` (canal rápido em RAM non-blocking + goroutine *ingestor* para `AlertOutbox` + goroutine *sender* FIFO com *exponential backoff* e `Acknowledge`/`DELETE` pós-`202`) em `internal/infrastructure/telemetry/async_dispatcher.go` (depende de T031, T037)
- [X] T039 [P] [US2] Implementar middleware de autenticação Bearer segregado (`AgentBearerAuth` vs `AdminBearerAuth` com comparação em tempo constante `subtle.ConstantTimeCompare`) em `internal/infrastructure/c2api/auth_middleware.go`
- [X] T040 [US2] Implementar roteador HTTP REST modular (`/healthz`, `GET/PUT /api/v1/policy`, `POST/GET /api/v1/alerts`) conforme `contracts/c2-api.yaml` em `internal/infrastructure/c2api/router.go` (depende de T029, T030, T036, T039)
- [X] T041 [P] [US2] Implementar cliente de envio de alertas mascarados para a Telegram Bot API (`POST /sendMessage`, formato de `contracts/telegram-bot.md`) em `internal/infrastructure/telegram/client.go`
- [X] T042 [US2] Implementar long-poller de comandos SOC (`/status`, `/policy`, `/mode`, `/add_domain`, `/remove_domain`, `/add_rule`, `/remove_rule`) com *allowlist* de `chat_id` invocando `ManagePolicy` em `internal/infrastructure/telegram/bot_poller.go` (depende de T029, T041)
- [X] T043 [US2] Implementar ponto de entrada do Plano de Controle (`cmd/c2/main.go`) conectando PostgreSQL, migrations, `CachedPolicyStore`, `c2api.Router`, Bot Telegram e *graceful shutdown* em `cmd/c2/main.go` (depende de T033, T035, T040, T042)
- [X] T044 [US2] Integrar `--state-db`, `--c2-url`, `--c2-token`, `--sync-interval`, boot via `BBoltStore` (`policy_cache` → fallback JSON), `SyncPolicy` e `AsyncDispatcher` em `cmd/agent/main.go` (depende de T028, T031, T038)
- [X] T045 [US2] Atualizar `README.md` (padrão TruffleHog) com seção do Plano de Controle C2, Docker Compose PostgreSQL, fila offline `bbolt`, flags de sincronização e comandos do Bot Telegram em `README.md`

**Checkpoint (Fase 2)**: `./scripts/ci-local.sh` verde, alertas mascarados chegando no PostgreSQL + Telegram em < 5s, cache `304 Not Modified` ativo e fila `bbolt` validada ponta a ponta após queda e retorno do C2.

---

## Phase 5: User Story 3 — Interceptação Transparente de Tráfego Web no Windows sem Proxy (Priority: P3) (Fase 3)

**Goal**: Capturar transparentemente todo tráfego TCP de saída nas portas 80 e 443 no Windows via `WinDivert.dll` (lazy-loaded sem CGO), extrair domínio por cabeçalho `Host` (HTTP) ou **SNI** no `ClientHello` (HTTPS), ignorar 100% do tráfego do próprio PID (`os.Getpid()`) e garantir Fail-Open automático (< 3s) em encerramento ou crash.

**Independent Test**: Compilar com `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build`, executar `anjo-agent.exe --transparent` no Windows sem proxy configurado no navegador/sistema, validar bloqueio `403` e bypass TLS via `curl.exe`/navegador, confirmar ausência de loop de rede e validar retorno imediato da internet após `Stop-Process -Name anjo-agent -Force` (`quickstart.md` Fase 3).

### Tests for User Story 3 ⚠️

- [X] T046 [P] [US3] Escrever testes unitários do parser de `ClientHello` TLS (extração de SNI e preservação de bytes com `bufio.Reader`/`peekConn` para tráfego não-HTTP na porta 443) em `internal/infrastructure/proxy/sni_test.go`
- [X] T047 [P] [US3] Escrever testes unitários e concorrentes (`-race`) da tabela de fluxos PID (`FlowTable`) e tabela NAT de portas efêmeras (`NATTable`) usados na prevenção de loop e DNAT/SNAT em `internal/infrastructure/windivert/tables_test.go`

### Implementation for User Story 3

- [X] T048 [P] [US3] Implementar extrator puro de SNI (`ClientHello` TLS) e wrapper `peekConn` para reutilizar o mesmo motor MITM/Bypass no modo transparente em `internal/infrastructure/proxy/sni.go`
- [X] T049 [US3] Adicionar listeners transparentes HTTP (`127.0.0.1:18080`) e HTTPS por SNI (`127.0.0.1:18443`) reutilizando `CertAuthority`, `BypassMatcher` e `InspectRequest`, com tratamento seguro de tráfego não-TLS na porta 443 em `internal/infrastructure/proxy/server.go` (depende de T048)
- [X] T050 [P] [US3] Implementar `FlowTable` (mapa `5-tupla -> PID` protegido por `sync.RWMutex`) e `NATTable` (mapa `porta efêmera -> destino original`) multiplataforma em `internal/infrastructure/windivert/tables.go`
- [X] T051 [P] [US3] Implementar stub seguro não-Windows (`//go:build !windows`) para manter build e testes verdes em Linux/macOS em `internal/infrastructure/windivert/redirector_other.go`
- [X] T052 [US3] Adicionar `golang.org/x/sys` em `go.mod` e implementar redirecionador transparente Windows (`//go:build windows`) via `NewLazyDLL("WinDivert.dll")` com `WINDIVERT_LAYER_FLOW` (filtrando `os.Getpid()`), `WINDIVERT_LAYER_NETWORK` (DNAT/SNAT + `WinDivertHelperCalcChecksums`) e Fail-Open automático no fechamento de handles em `internal/infrastructure/windivert/redirector_windows.go` (depende de T050)
- [X] T053 [US3] Integrar flag `--transparent` e inicialização do redirecionador transparente + listeners SNI em `cmd/agent/main.go` (depende de T049, T051, T052)
- [X] T054 [US3] Atualizar `README.md` (padrão TruffleHog) com seção de modo transparente WinDivert, requisitos de DLL/driver, prevenção de loop por PID e garantia de Fail-Open em `README.md`

**Checkpoint (Fase 3)**: `./scripts/ci-local.sh` verde (incluindo cross-build Windows) e cenários transparentes + Fail-Open validados na estação Windows.

---

## Phase 6: User Story 4 — Operação Persistente como Serviço do Windows e Provisionamento (Priority: P4) (Fase 4)

**Goal**: Permitir execução persistente do agente como Windows Service rodando como `SYSTEM` com inicialização automática, resolver o usuário da sessão interativa ativa (`DOMÍNIO\usuário` com fallback `SYSTEM`) via `wtsapi32.dll` e entregar scripts automatizados de instalação/desinstalação do serviço e da Root CA corporativa.

**Independent Test**: Executar `scripts\windows\install.ps1` como Administrador no Windows, validar `Get-Service AnjoDLPAgent` = `Running`, reiniciar o Windows, confirmar retomada < 30s, verificar `username` no formato `DOMÍNIO\usuário` no PostgreSQL/Telegram, validar `Access is denied` ao tentar parar como usuário padrão e confirmar remoção limpa via `uninstall.ps1` (`quickstart.md` Fase 4).

### Tests for User Story 4 ⚠️

- [X] T055 [P] [US4] Escrever testes unitários de formatação e fallback de identidade corporativa (`DOMÍNIO\usuário`, usuário local e fallback `SYSTEM` sem sessão ativa) em `internal/infrastructure/identity/resolver_test.go`

### Implementation for User Story 4

- [X] T056 [P] [US4] Implementar resolvedor de identidade Windows (`//go:build windows`) via `NewLazySystemDLL` (`kernel32.dll` `WTSGetActiveConsoleSessionId` + `wtsapi32.dll` `WTSQuerySessionInformationW`/`WTSFreeMemory` para `WTSDomainName`/`WTSUserName` com fallback `SYSTEM`) satisfazendo `domain.IdentityResolver` em `internal/infrastructure/identity/resolver_windows.go`
- [X] T057 [P] [US4] Implementar runner de serviço Windows (`//go:build windows`) usando `golang.org/x/sys/windows/svc` (`svc.IsWindowsService()`, handlers `Start`/`Stop`/`Shutdown` integrados ao `context.Context` e Fail-Open) em `internal/infrastructure/winsvc/service_windows.go`
- [X] T058 [P] [US4] Implementar runner interativo não-Windows (`//go:build !windows`) com captura de `SIGINT`/`SIGTERM` em `internal/infrastructure/winsvc/service_other.go`
- [X] T059 [US4] Integrar `winsvc.Run` no bootstrap do agente para alternar automaticamente entre execução interativa e Windows Service (`SYSTEM`) em `cmd/agent/main.go` (depende de T056, T057, T058)
- [X] T060 [P] [US4] Criar script PowerShell automatizado de provisionamento (instala `ca.crt` em `Cert:\LocalMachine\Root`, copia binário/DLLs, registra e inicia serviço `OniDLPAgent` como `LocalSystem` com inicialização automática e ACLs protegidas) em `scripts/windows/install.ps1`
- [X] T061 [P] [US4] Criar script PowerShell automatizado de desinstalação limpa (para e remove serviço `OniDLPAgent`, remove opcionalmente a Root CA e limpa artefatos) em `scripts/windows/uninstall.ps1`
- [X] T062 [US4] Atualizar `README.md` (padrão TruffleHog) com guia completo de implantação como Windows Service, provisionamento da Root CA e resolução de identidade AD em `README.md`

**Checkpoint (Fase 4)**: Serviço Windows validado após reboot, atribuição `DOMÍNIO\usuário` confirmada nos alertas, recusa de parada por usuário padrão validada e `README.md` completo.

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Endurecimento final de segurança, benchmarks de latência do Data Plane (`< 50 ms` p95) e validação integral de todos os portões da Constituição v1.2.0.

- [X] T063 [P] Adicionar benchmark automatizado do caminho crítico `InspectRequest` (`go test -bench`) validando latência p95 `< 50 ms` (`SC-004`) sob carga concorrente em `internal/application/inspect_request_bench_test.go`
- [X] T064 Executar auditoria final de segurança e privacidade (verificar que nenhum log ou alerta em `bbolt`/PostgreSQL/Telegram vaza credenciais sem máscara e que tokens Bearer nunca são logados) em `internal/infrastructure/`
- [ ] T065 Executar esteira completa `./scripts/ci-local.sh` e validar todos os cenários finais de `specs/001-endpoint-dlp-swg/quickstart.md` antes do merge na `main` em `scripts/ci-local.sh`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: Sem dependências — inicia imediatamente.
- **Foundational (Phase 2)**: Depende da Phase 1 — **BLOQUEIA** todas as User Stories (`US1`–`US4`).
- **User Story 1 / Fase 1 (Phase 3 — P1 🎯 MVP)**: Depende da Phase 2.
- **User Story 2 / Fase 2 (Phase 4 — P2)**: Depende da Phase 3 (estende `cmd/agent` e adiciona `cmd/c2` + PostgreSQL + `bbolt`).
- **User Story 3 / Fase 3 (Phase 5 — P3)**: Depende da Phase 3 (estende `proxy/server.go` e `cmd/agent` com WinDivert; recomendada estritamente após Phase 4 conforme entrega incremental em 4 fases da Constituição Princípio VI).
- **User Story 4 / Fase 4 (Phase 6 — P4)**: Depende da Phase 5 (empacota o agente transparente como Windows Service).
- **Polish (Phase 7)**: Depende das fases desejadas estarem concluídas.

### Parallel Opportunities

- **Phase 1**: `T002`, `T003`, `T004` em paralelo após `T001`.
- **Phase 2**: `T005`, `T006` em paralelo; depois `T007` → `T008`, `T009`, `T010` em paralelo.
- **Phase 3 (US1)**: `T011`, `T012`, `T013` em paralelo; `T015`, `T016`, `T017`, `T018` em paralelo.
- **Phase 4 (US2)**: `T022`–`T026` em paralelo; `T027`–`T030` em paralelo; `T034`, `T035`, `T036`, `T037`, `T039`, `T041` em paralelo após `T033`.
- **Phase 5 (US3)**: `T046`, `T047`, `T048`, `T050`, `T051` em paralelo.
- **Phase 6 (US4)**: `T055`, `T056`, `T057`, `T058`, `T060`, `T061` em paralelo.

---

## Parallel Example: User Story 2 (Fase 2)

```bash
# Casos de uso independentes do C2/Agente em paralelo:
Task: "T028 [P] [US2] SyncPolicy em internal/application/sync_policy.go"
Task: "T029 [P] [US2] ManagePolicy em internal/application/manage_policy.go"
Task: "T030 [P] [US2] IngestAlert em internal/application/ingest_alert.go"

# Adaptadores independentes após o pool PostgreSQL (T033):
Task: "T034 [P] [US2] PolicyStore PostgreSQL em internal/infrastructure/storage/postgres/policy_store.go"
Task: "T035 [P] [US2] AlertStore PostgreSQL em internal/infrastructure/storage/postgres/alert_store.go"
Task: "T039 [P] [US2] AuthMiddleware Bearer em internal/infrastructure/c2api/auth_middleware.go"
Task: "T041 [P] [US2] Telegram Client em internal/infrastructure/telegram/client.go"
```

---

## Implementation Strategy

### MVP First (Fase 1 = Phase 1 + Phase 2 + Phase 3 / US1)

1. Concluir Phase 1 (Setup + `scripts/ci-local.sh`) e Phase 2 (`internal/domain` 100% puro e testado).
2. Concluir Phase 3 (`US1` — Proxy MITM explícito + `README.md` inicial no padrão TruffleHog).
3. **PARAR e VALIDAR**: rodar `./scripts/ci-local.sh` e todos os cenários da Fase 1 no `quickstart.md`, com commit Conventional Commits na branch da fase.

### Incremental Delivery (Fases 2 → 3 → 4)

- Cada fase só começa após a anterior estar 100% verde no CI local-first e validada ponta a ponta, respeitando o Princípio VI (Entrega Incremental) e o Princípio VIII (Conventional Commits, branches e atualização do `README.md` no padrão TruffleHog).

---

## Phase 8: Convergence

- [X] T066 Implement thread-safe size-based log file rotation (default 10 MB max per file, retaining up to 3 rotated backup files, with `-race` unit tests) for `--log-file` in `cmd/agent/main.go` and `cmd/agent/main_test.go` per FR-020 (missing)
- [X] T067 Update `scripts/windows/uninstall.ps1` to prompt interactively whether to remove the Corporate Root CA when neither `-RemoveRootCA` nor `-KeepRootCA` is provided, while preserving non-interactive automation via explicit flags per FR-019 (partial)
- [X] T068 Update `README.md` and `specs/001-endpoint-dlp-swg/quickstart.md` to document automatic service log rotation (`10 MB` / `3` backups) and the interactive Root CA removal prompt during uninstallation per Constitution VIII (partial)
