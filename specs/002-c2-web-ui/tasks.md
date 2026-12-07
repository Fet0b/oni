# Tasks: Interface Web do Plano de Controle (C2)

**Input**: Design documents from `/specs/002-c2-web-ui/`
**Prerequisites**: [plan.md](./plan.md), [spec.md](./spec.md), [research.md](./research.md), [data-model.md](./data-model.md), [contracts/web-ui-hosting.md](./contracts/web-ui-hosting.md), [quickstart.md](./quickstart.md)

**Tests**: Testes Go (`handler_test.go` e `main_test.go`) incluídos conforme exigência da Constituição (Princípio VII) e `plan.md`.

**Organization**: Tarefas organizadas por fase e User Story (`US1`–`US4`) para permitir validação incremental e entrega independente.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Pode ser executada em paralelo (arquivos distintos, sem dependência de tarefa incompleta).
- **[Story]**: User Story atendida (`US1`, `US2`, `US3`, `US4`).

---

## Phase 1: Setup (Estrutura Inicial)

**Purpose**: Preparar a árvore de arquivos do adaptador Web e confirmar políticas de ignore do repositório.

- [X] T001 Criar a estrutura de diretórios do adaptador web em `internal/infrastructure/c2web/static/assets/` e confirmar compatibilidade com `.gitignore` e `.dockerignore`.

---

## Phase 2: Foundational (Infraestrutura Compartilhada Bloqueante)

**Purpose**: Implementar o servidor estático embutido (`//go:embed`), cabeçalhos de segurança, modos de exposição no `cmd/c2` e cliente HTTP base da API. **Bloqueia todas as User Stories.**

- [X] T002 Implementar o handler estático embutido (`//go:embed static`), cabeçalhos obrigatórios de segurança (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control`) e `NewCompositeHandler` (`/healthz` e `/api/*` exclusivos para `c2api`) em `internal/infrastructure/c2web/handler.go` com comentários didáticos em Go.
- [X] T003 [P] Escrever testes *table-driven* e auditoria estática de segurança (sem URLs externas, sem inline scripts/styles, sem `innerHTML`/`eval`) em `internal/infrastructure/c2web/handler_test.go`.
- [X] T004 Atualizar `cmd/c2/main.go` para adicionar as flags/envs `--web-ui`/`C2_WEB_UI` ([data-model.md](./data-model.md) `WebUIConfig.Enabled`) e `--web-listen`/`C2_WEB_LISTEN` ([data-model.md](./data-model.md) `WebUIConfig.DedicatedListenAddr`, `WebUIConfig.ExposureMode`), orquestrando os modos `integrated`, `disabled` e `dedicated` com shutdown gracioso coordenado.
- [X] T005 [P] Expandir `cmd/c2/main_test.go` com testes *table-driven* para `envBoolOrDefault`, `resolveWebExposureMode` e `buildC2Handlers` cobrindo os 3 modos de exposição e compartilhamento de estado na porta dedicada SOC.
- [X] T006 [P] Implementar o cliente HTTP puro da API existente (`/healthz`, `GET /api/v1/alerts?limit=1`, `GET /api/v1/policy` com `If-None-Match`/`ETag`, `PUT /api/v1/policy` e `GET /api/v1/alerts` filtrado) em `internal/infrastructure/c2web/static/assets/api.js`.

**Checkpoint**: `anjo-c2` serve assets embutidos com CSP estrita e suporta os 3 modos de exposição sem quebrar `c2api`.

---

## Phase 3: User Story 1 — Acesso Autenticado do SOC e Visão Geral Operacional (Priority: P1) 🎯 MVP

**Goal**: Entregar porta de entrada segura com verificação de saúde do C2, autenticação por token administrativo (rejeitando tokens de agente), sessão na aba ativa e painel inicial operacional.

**Independent Test**: Acessar `/`, validar indicador de saúde, testar recusa para token inválido (`401`) e token de agente (`403`), autenticar com `C2_ADMIN_TOKEN`, confirmar sobrevivência ao F5 e encerramento limpo ao clicar em Sair.

- [X] T007 [P] [US1] Criar o shell HTML5 semântico em português (zero scripts ou estilos inline, vistas de login, visão geral, alertas, política e modais acessíveis) em `internal/infrastructure/c2web/static/index.html`.
- [X] T008 [P] [US1] Criar o tema visual responsivo para console SOC (desktop/notebook/tablet, zero CDNs ou fontes externas, semântica clara `block`/`alert_only`/`ok`) em `internal/infrastructure/c2web/static/assets/styles.css`.
- [X] T009 [US1] Implementar autenticação via `GET /api/v1/alerts?limit=1` (`401` vs. `403`), gestão de sessão na aba ativa (`window.sessionStorage` para [data-model.md](./data-model.md) `SOCSession.token`, sem expiração por inatividade, limpeza no Sair ou `401`/`403`), indicador de saúde ([data-model.md](./data-model.md) `C2HealthStatus.status`) e painel inicial de Visão Geral em `internal/infrastructure/c2web/static/assets/app.js`.

**Checkpoint**: User Story 1 (MVP) funcional e validável de ponta a ponta.

---

## Phase 4: User Story 2 — Consulta, Filtragem e Investigação de Alertas de Segurança (Priority: P2)

**Goal**: Permitir triagem completa dos alertas centralizados com filtros da API, busca textual local, inspeção detalhada segura contra XSS, atualização automática e exportação CSV/JSON segura.

**Independent Test**: Injetar alertas `block` e `alert_only` (incluindo XSS e payload de fórmula CSV), aplicar filtros da API + busca local, abrir detalhes com renderização literal, testar auto-refresh e exportar CSV/JSON preservando `masked_snippet`.

- [X] T010 [P] [US2] Implementar busca textual local e exportação segura em CSV (RFC 4180 + neutralização de fórmulas iniciadas por `=`, `+`, `-`, `@`, `\t`, `\r`) e JSON preservando [data-model.md](./data-model.md) `SecurityAlert.masked_snippet` em `internal/infrastructure/c2web/static/assets/alerts-export.js`.
- [X] T011 [US2] Implementar a tela de Alertas com filtros da API (`hostname`, `username`, [data-model.md](./data-model.md) `AlertQueryFilter.action`, [data-model.md](./data-model.md) `AlertQueryFilter.limit`), busca local instantânea, renderização estritamente via `textContent`, modal de detalhes, atualização manual/automática (`10s`/`30s`/`60s`), estados vazios e botões de exportação em `internal/infrastructure/c2web/static/assets/app.js`.

**Checkpoint**: User Stories 1 e 2 funcionais e independentemente testáveis.

---

## Phase 5: User Story 3 — Gestão Visual, Simulador Local, Diff e Publicação da Política Ativa (Priority: P3)

**Goal**: Permitir edição visual guiada da política DLP com alertas de precedência/impacto, simulador local de domínio e regex, detecção de conflito via `ETag`/`If-None-Match`, resumo de alterações e publicação atômica preservando o rascunho em caso de erro.

**Independent Test**: Editar domínios e regras, testar sobreposição e simulador local, provocar erro `400` com regex inválida confirmando rascunho preservado, simular alteração concorrente externa (`ETag` divergente), confirmar diff e publicar nova versão.

- [X] T012 [P] [US3] Implementar lógica pura de política em `internal/infrastructure/c2web/static/assets/policy-logic.js`: `normalizeHost`, `matchDomainPattern`, `decideDomain` ([data-model.md](./data-model.md) `SimulationResult.domainDecision`), `findDomainOverlaps`, `simulatePolicy` ([data-model.md](./data-model.md) `SimulationResult.finalAction` + avisos de sintaxe RE2), `diffPolicies` e `suggestNextVersion` ([data-model.md](./data-model.md) `Policy.version`).
- [X] T013 [US3] Implementar o editor visual de políticas para [data-model.md](./data-model.md) `Policy.version`, `Policy.mode` (com aviso de suspensão de bloqueio em `alert_only`), `Policy.bypass_tls_domains`, `Policy.monitored_domains` (aviso de lista vazia e alerta de sobreposição) e `Policy.regex_rules` (CRUD e ID único), com indicador de alterações pendentes e descarte em `internal/infrastructure/c2web/static/assets/app.js`.
- [X] T014 [US3] Integrar o painel do Simulador Local e o fluxo de publicação com pré-verificação de conflito (`If-None-Match` vs. versão carregada), modal de resumo de diff/conflito com confirmação explícita e submissão `PUT /api/v1/policy` preservando o rascunho em rejeições `400` em `internal/infrastructure/c2web/static/assets/app.js`.

**Checkpoint**: User Stories 1, 2 e 3 funcionais e testáveis.

---

## Phase 6: User Story 4 — Visualização, Importação e Exportação JSON da Política (Priority: P4)

**Goal**: Disponibilizar visualização/edição textual direta da política completa, download/cópia e importação validada localmente com sincronia bidirecional com o editor visual.

**Independent Test**: Exportar política em JSON, editar externamente, importar de volta verificando sincronia com o editor visual e erro claro sem perda de estado em JSON malformado.

- [X] T015 [US4] Implementar modo JSON Avançado bidirecional (sincronia com rascunho visual, copiar JSON, baixar arquivo `.json`, colar/carregar arquivo com validação estrutural local preservando rascunho em JSON malformado) em `internal/infrastructure/c2web/static/assets/app.js`.

**Checkpoint**: Todas as 4 User Stories (`P1`–`P4`) implementadas.

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Alinhar deploy Docker Compose, documentação TruffleHog, portões de CI local-first e verificação final.

- [X] T016 [P] Atualizar `deployments/.env.example` e `deployments/docker-compose.yml` para documentar e repassar opcionalmente `C2_WEB_UI` e `C2_WEB_LISTEN` ao contêiner `anjo-c2`.
- [X] T017 [P] Atualizar `README.md` (padrão TruffleHog) documentando as flags `--web-ui`/`--web-listen`, acesso ao Console Web SOC, autenticação e isolamento de porta.
- [X] T018 Executar `./scripts/ci-local.sh` validando `gofmt`, `go vet ./...`, fronteiras DDD, `go test -race ./...` e cross-compilation `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...`.
- [X] T019 Revisar conformidade final com [spec.md](./spec.md), [plan.md](./plan.md) e [contracts/web-ui-hosting.md](./contracts/web-ui-hosting.md) marcando todas as tarefas concluídas em `specs/002-c2-web-ui/tasks.md`.

---

## Dependencies & Execution Order

- **Phase 1 (Setup)** → **Phase 2 (Foundational)** → bloqueia `US1`–`US4`.
- **US1 (P1 — MVP)** deve ser concluída primeiro porque cria o shell (`index.html`), estilos (`styles.css`), sessão autenticada e navegação base em `app.js`.
- **US2 (P2)**, **US3 (P3)** e **US4 (P4)** dependem da estrutura base de `US1`; dentro delas, módulos puros (`alerts-export.js`, `policy-logic.js`) podem ser criados em paralelo (`[P]`) antes da integração sequencial em `app.js`.
- **Phase 7 (Polish)** depende da conclusão das histórias desejadas; `T016` e `T017` rodam em paralelo antes de `T018` e `T019`.

## Parallel Examples

```text
# Phase 2 em paralelo (após T002):
- T003: internal/infrastructure/c2web/handler_test.go
- T006: internal/infrastructure/c2web/static/assets/api.js

# Phase 3 em paralelo:
- T007: internal/infrastructure/c2web/static/index.html
- T008: internal/infrastructure/c2web/static/assets/styles.css

# Módulos puros de US2 e US3 em paralelo:
- T010: internal/infrastructure/c2web/static/assets/alerts-export.js
- T012: internal/infrastructure/c2web/static/assets/policy-logic.js

# Phase 7 em paralelo:
- T016: deployments/.env.example e deployments/docker-compose.yml
- T017: README.md
```

## Implementation Strategy

1. **MVP Primeiro**: Concluir Fases 1, 2 e 3 (`T001`–`T009`) para validar autenticação SOC, saúde do C2 e painel inicial.
2. **Incremento Operacional (`US2`)**: Adicionar triagem de alertas, busca local e exportação segura (`T010`–`T011`).
3. **Incremento Administrativo (`US3` + `US4`)**: Adicionar editor visual de políticas, simulador local, controle de conflito/diff e JSON avançado (`T012`–`T015`).
4. **Fechamento**: Atualizar Docker/README, executar `./scripts/ci-local.sh` (`T016`–`T019`).
