---
description: "Lista de tarefas ordenada por dependências para empacotamento Docker e deploy portátil do Plano de Controle (C2)"
---

# Tasks: Empacotamento Portátil e Implantação em Contêiner do Plano de Controle (C2)

**Input**: Design documents from `/specs/002-c2-docker-deployment/`  
**Prerequisites**: `plan.md` (required), `spec.md` (required), `research.md`, `data-model.md`, `contracts/docker-deployment.md`, `quickstart.md`

**Tests**: Testes unitários *table-driven* em `cmd/c2/main_test.go` (executados sob `go test -race ./...` via `./scripts/ci-local.sh`) conforme Princípio VII da Constituição v1.2.0.

**Organization**: Tarefas agrupadas por fase e User Story (`US1`–`US3`) respeitando a ordem de dependências.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Pode ser executada em paralelo (arquivos distintos, sem dependência de tarefa incompleta).
- **[Story]**: User Story correspondente (`[US1]`, `[US2]`, `[US3]`).
- Todos os caminhos de arquivo são relativos à raiz do repositório (`/home/fet0b/projetos/anjo`).

---

## Phase 1: Setup (Higiene de Versionamento e Contexto de Build)

**Purpose**: Garantir que arquivos `.env` reais permaneçam ignorados enquanto modelos `.env.example` são versionáveis e que o contexto de build Docker exclua documentação e arquivos de implantação.

- [X] T001 Atualizar `.gitignore` mantendo `.env` e `.env.*` ignorados e adicionando exceções explícitas `!.env.example` e `!deployments/.env.example` em `.gitignore`
- [X] T002 [P] Endurecer `.dockerignore` excluindo `deployments/`, `docs/`, `specs/`, `scripts/`, `.specify/`, `.agents/` e `*.md`, preservando o código Go e `configs/policy.example.json` em `.dockerignore`

---

## Phase 2: Foundational (Sonda `--healthcheck` e Fallbacks de Ambiente em `cmd/c2`)

**Purpose**: Habilitar o próprio binário `anjo-c2` para executar verificação local de integridade em imagem *distroless* (sem `curl`/`sh`) e ler `C2_LISTEN` / `C2_BOOTSTRAP_POLICY` via ambiente.

**⚠️ CRITICAL**: O `Dockerfile` e o `HEALTHCHECK` do Compose dependem diretamente da flag `--healthcheck` implementada aqui.

- [X] T003 Escrever testes unitários *table-driven* (`-race` safe) com `httptest.NewServer` cobrindo `healthcheckURL`, `runHealthcheck` (`200 OK`, erro HTTP, endereço inacessível) e `envOrDefault` em `cmd/c2/main_test.go`
- [X] T004 Implementar flag `--healthcheck`, `healthcheckURL`, `runHealthcheck` e fallbacks de ambiente para `C2_LISTEN` e `C2_BOOTSTRAP_POLICY` citando `data-model.md` (`DeploymentEnvConfig.C2_LISTEN`, `DeploymentEnvConfig.C2_BOOTSTRAP_POLICY`, `ServiceHealthState.c2_healthy`), com comentários didáticos em Go em `cmd/c2/main.go` (depende de T003)

**Checkpoint**: `go test -race ./cmd/c2/...` verde e binário `anjo-c2 --healthcheck` funcional.

---

## Phase 3: User Story 1 — Implantação Portátil em Um Único Comando (Priority: P1) 🎯 MVP

**Goal**: Empacotar `anjo-c2` em imagem multi-stage reproduzível e orquestrar `postgres` + `anjo-c2` em um único comando com persistência e ordem de inicialização saudável.

**Independent Test**: Subir `docker compose -f deployments/docker-compose.yml --env-file deployments/.env up -d --build`, confirmar status `healthy` em ambos os serviços, resposta `200 OK` em `/healthz` e preservação de políticas/alertas após `down` + `up -d`.

### Implementation for User Story 1

- [X] T005 [P] [US1] Criar `Dockerfile` multi-stage (`golang:1.25-alpine` → `gcr.io/distroless/static-debian12:nonroot`, `CGO_ENABLED=0 -trimpath -ldflags="-s -w"`, cópia de `configs/policy.example.json`, `USER nonroot:nonroot`, `EXPOSE 9090` e `HEALTHCHECK` com `--healthcheck`) citando `data-model.md` (`ServiceHealthState.c2_healthy`, `DeploymentEnvConfig.C2_BOOTSTRAP_POLICY`) em `Dockerfile` (depende de T004)
- [X] T006 [US1] Atualizar `deployments/docker-compose.yml` para orquestrar `postgres` (`postgres:16-alpine`, `healthcheck`, volume `anjo_pgdata`) e `anjo-c2` (`build` a partir de `..`, `depends_on: service_healthy`, `restart: unless-stopped`, `healthcheck`, `DATABASE_URL` e `${C2_BIND_ADDR:-0.0.0.0}:${C2_PORT:-9090}:9090`) citando `data-model.md` (`PersistentDataVolume.anjo_pgdata`, `ServiceHealthState.postgres_ready`, `ServiceHealthState.c2_healthy`, `DeploymentEnvConfig.C2_PORT`, `DeploymentEnvConfig.C2_BIND_ADDR`) em `deployments/docker-compose.yml` (depende de T005)
- [X] T007 [P] [US1] Criar override opcional de desenvolvimento expondo `127.0.0.1:5432:5432` exclusivamente para testes locais (`TEST_DATABASE_URL`) em `deployments/docker-compose.dev.yml`

**Checkpoint**: Pilha completa (`postgres` + `anjo-c2`) constrói e sobe com um único comando e mantém dados persistidos no volume `anjo_pgdata`.

---

## Phase 4: User Story 2 — Isolamento de Segurança e Menor Privilégio (Priority: P1)

**Goal**: Garantir que o PostgreSQL não exponha porta externa por padrão, que credenciais sejam injetadas exclusivamente via `.env` ignorado pelo Git e que o contêiner `anjo-c2` rode com privilégios mínimos.

**Independent Test**: Confirmar `docker compose port postgres 5432` sem porta publicada, `docker inspect` com usuário `nonroot:nonroot`, `read_only: true` e falha imediata do Compose se tokens obrigatórios não forem definidos.

### Implementation for User Story 2

- [X] T008 [P] [US2] Criar `deployments/.env.example` com placeholders seguros e instruções citando `data-model.md` (`DeploymentEnvConfig.POSTGRES_USER`, `DeploymentEnvConfig.POSTGRES_PASSWORD`, `DeploymentEnvConfig.POSTGRES_DB`, `DeploymentEnvConfig.C2_AGENT_TOKEN`, `DeploymentEnvConfig.C2_ADMIN_TOKEN`, `DeploymentEnvConfig.C2_PORT`, `DeploymentEnvConfig.C2_BIND_ADDR`, `DeploymentEnvConfig.C2_BOOTSTRAP_POLICY`, `DeploymentEnvConfig.TELEGRAM_BOT_TOKEN`, `DeploymentEnvConfig.TELEGRAM_ALLOWED_CHAT_IDS`) em `deployments/.env.example` (depende de T001)
- [X] T009 [US2] Endurecer `deployments/docker-compose.yml` com rede interna dedicada `anjo_internal`, remoção de `ports:` do `postgres`, guardas de variáveis obrigatórias (`:?`) e flags de segurança em `anjo-c2` (`read_only: true`, `cap_drop: ["ALL"]`, `security_opt: ["no-new-privileges:true"]`) em `deployments/docker-compose.yml` (depende de T006)

**Checkpoint**: Banco isolado na rede `anjo_internal`, processo *non-root* em filesystem somente leitura e segredos externalizados.

---

## Phase 5: User Story 3 — Validação Ponta a Ponta com Estação Windows (Priority: P2)

**Goal**: Documentar no `README.md` o fluxo completo e copiável para subir o C2 via Docker em servidor Linux/Ubuntu (ex.: VM no Proxmox) e validá-lo com `anjo-agent.exe` em uma VM Windows separada na rede.

**Independent Test**: Seguir exclusivamente o guia do `README.md` para gerar `bin/anjo-agent.exe`, subir o C2 via Docker, validar bloqueio `403`, consulta de alerta mascarado e recuperação da fila `bbolt` após parada/reinício do contêiner `anjo-c2`.

### Implementation for User Story 3

- [X] T010 [US3] Atualizar `README.md` (padrão TruffleHog) com o Quick Start Docker Compose (`postgres` + `anjo-c2`), tabela atualizada de flags/envs do `anjo-c2` (`--healthcheck`, `C2_LISTEN`, `C2_BOOTSTRAP_POLICY`), nota do `docker-compose.dev.yml` e guia copiável Proxmox (VM Ubuntu + Docker) ↔ VM Windows em `README.md` (depende de T006, T008, T009)

**Checkpoint**: Documentação alinhada ao código e validável em < 10 minutos entre servidor Linux/Docker e estação Windows.

---

## Phase 6: Polish & Verification

**Purpose**: Executar todos os portões locais de qualidade, gerar o binário Windows `bin/anjo-agent.exe`, auditar regras de `.gitignore`/segredos e concluir o rastreamento das tarefas.

- [X] T011 Executar esteira completa `./scripts/ci-local.sh` e compilar `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-agent.exe ./cmd/agent`, validando saída PE32+ e testes `-race` em `scripts/ci-local.sh`
- [X] T012 Auditar `.gitignore` (`git check-ignore -v deployments/.env` ignorado vs. `deployments/.env.example` não ignorado), conferir ausência de segredos em `git diff` e marcar tarefas concluídas `[X]` em `specs/002-c2-docker-deployment/tasks.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: Sem dependências — inicia imediatamente.
- **Foundational (Phase 2)**: Depende da Phase 1 — **BLOQUEIA** `Dockerfile` (`T005`) e healthcheck do Compose (`T006`).
- **User Story 1 (Phase 3)**: Depende da Phase 2 (`T004`).
- **User Story 2 (Phase 4)**: `T008` depende de `T001`; `T009` depende de `T006`.
- **User Story 3 (Phase 5)**: Depende de `T006`, `T008` e `T009`.
- **Polish (Phase 6)**: Depende de `T001`–`T010`.

### Parallel Opportunities

- `T001` e `T002` podem rodar em paralelo.
- `T007` e `T008` podem rodar em paralelo com `T005`/`T006` após `T001`.

---

## Parallel Example

```bash
# Setup em paralelo:
Task: "T001 Atualizar .gitignore em .gitignore"
Task: "T002 [P] Endurecer .dockerignore em .dockerignore"

# Arquivos independentes de deploy em paralelo após T004/T001:
Task: "T005 [P] [US1] Criar Dockerfile multi-stage em Dockerfile"
Task: "T007 [P] [US1] Criar deployments/docker-compose.dev.yml"
Task: "T008 [P] [US2] Criar deployments/.env.example"
```

---

## Implementation Strategy

1. **Setup + Foundational (`T001`–`T004`)**: preparar `.gitignore`/`.dockerignore` e implementar/testar `--healthcheck` + envs em `cmd/c2`.
2. **Empacotamento & Segurança (`T005`–`T009`)**: criar `Dockerfile`, `deployments/docker-compose.yml` endurecido, `deployments/docker-compose.dev.yml` e `deployments/.env.example`.
3. **Documentação & Verificação (`T010`–`T012`)**: atualizar `README.md`, rodar `./scripts/ci-local.sh` + build `bin/anjo-agent.exe` e auditar `.gitignore`/`git status`.
