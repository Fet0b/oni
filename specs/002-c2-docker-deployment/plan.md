# Implementation Plan: Empacotamento Portátil e Implantação em Contêiner do Plano de Controle (C2)

**Branch**: `feat/phase2-c2-telemetry` | **Date**: 2026-12-06 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/002-c2-docker-deployment/spec.md`

## Summary

Empacotar o servidor do Plano de Controle (`cmd/c2`) em uma imagem de contêiner multi-stage mínima (`golang:1.25-alpine` → `gcr.io/distroless/static-debian12:nonroot`, `CGO_ENABLED=0`, execução *non-root* e sonda nativa `--healthcheck`) e orquestrá-lo junto ao PostgreSQL 16 em `deployments/docker-compose.yml`, com banco isolado em rede interna (`anjo_internal`), volume persistente (`anjo_pgdata`), variáveis de ambiente externalizadas via `deployments/.env.example` e guia prático de validação ponta a ponta entre uma VM Ubuntu (Docker no Proxmox) e uma VM Windows executando `anjo-agent.exe`.

## Technical Context

**Language/Version**: Go 1.25 (`go.mod` `1.25.0`, `CGO_ENABLED=0`, compilação estática multi-arch Linux e cross-compilation Windows `amd64`).

**Primary Dependencies**:
- Biblioteca padrão Go em `cmd/c2` (`flag`, `net`, `net/http`, `context`, `os`, `time`) para adicionar a sonda nativa `--healthcheck` e leitura de `C2_LISTEN` / `C2_BOOTSTRAP_POLICY` sem dependências externas adicionais.
- `Dockerfile` multi-stage (`golang:1.25-alpine` para build e `gcr.io/distroless/static-debian12:nonroot` para runtime).
- Docker Compose v2 (`deployments/docker-compose.yml` + override opcional `deployments/docker-compose.dev.yml`) orquestrando `postgres:16-alpine` e `anjo-c2`.

**Storage**: Volume nomeado Docker `anjo_pgdata` montado em `/var/lib/postgresql/data` no serviço `postgres`, garantindo persistência de `policies` e `alerts` entre reinícios e recriações.

**Testing**:
- Testes unitários table-driven (`go test -race ./...`) em `cmd/c2/main_test.go` cobrindo `healthcheckURL`, `runHealthcheck` (`httptest.NewServer`: `200 OK`, erro HTTP, destino inacessível) e `envOrDefault`.
- Esteira completa `./scripts/ci-local.sh` (`gofmt`, `go vet ./...`, auditoria de fronteiras DDD, `go test -race -v ./...`, cross-build Windows e binários locais).
- Validação manual de runtime Docker Compose e ponta a ponta com `bin/anjo-agent.exe` documentada em [quickstart.md](./quickstart.md).

**Target Platform**:
- Contêiner do Plano de Controle (`anjo-c2` + `postgres`): qualquer servidor Linux/Docker (`linux/amd64`, `linux/arm64`), com foco no laboratório Proxmox (VM Ubuntu Server).
- Agente Endpoint: Windows 64 bits (`windows/amd64` via `bin/anjo-agent.exe`) e Linux para desenvolvimento.

**Project Type**: Extensão de infraestrutura de deploy e bootstrap (`Dockerfile`, `deployments/`, `cmd/c2/main.go`, `.gitignore`, `.dockerignore`, `README.md`) sobre o Monolito Modular DDD existente, sem alterar `internal/domain` ou `internal/application`.

**Performance Goals**:
- Startup completo (`postgres` saudável + migrations + cache RAM do `anjo-c2` pronto) em menos de 3 minutos na primeira subida e poucos segundos nas seguintes (`SC-001`).
- Sonda `--healthcheck` com timeout máximo de 3 segundos.

**Constraints**:
- Zero alteração nas camadas `internal/domain` e `internal/application` (regras DDD intactas).
- Zero portas do PostgreSQL publicadas para fora da rede `anjo_internal` na configuração padrão (`FR-005`, `SC-003`).
- Processo do `anjo-c2` operando como `nonroot` (`65532:65532`), sistema de arquivos raiz somente leitura (`read_only: true`), `cap_drop: [ALL]` e `no-new-privileges:true`.
- Segredos nunca embutidos na imagem ou versionados no Git (`deployments/.env` ignorado; `deployments/.env.example` versionado com placeholders).

**Scale/Scope**: 1 `Dockerfile`, 2 arquivos Compose (`docker-compose.yml` e `docker-compose.dev.yml`), 1 modelo `.env.example`, atualização pontual em `cmd/c2/main.go` + `cmd/c2/main_test.go`, endurecimento de `.gitignore`/`.dockerignore` e atualização do `README.md`.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

Verificado contra [.specify/memory/constitution.md](../../.specify/memory/constitution.md) (v1.2.0):

| Gate Constitucional (v1.2.0) | Pré-Design | Pós-Design (Phase 1) | Evidência |
|------------------------------|------------|----------------------|-----------|
| **I. Arquitetura DDD e Regra de Dependência** | PASS | PASS | Nenhuma alteração em `internal/domain` ou `internal/application`; sonda `--healthcheck` e fallbacks env ficam estritamente na camada de entrada `cmd/c2/main.go`. |
| **II. Separação Estrita Data Plane / Control Plane** | PASS | PASS | Topologia em contêiner reforça a separação: `anjo-c2` + `postgres` sobem no servidor central; estação Windows mantém decisão local e fila `bbolt`. |
| **III. Integridade de Stream, Inspeção TLS Segura e Fail-Open** | PASS | PASS | Não altera o Data Plane; guia de validação ponta a ponta valida bloqueio `403` e tolerância offline quando o contêiner C2 para. |
| **IV. Privacidade e Segurança por Padrão** | PASS | PASS | Banco isolado sem portas externas, `nonroot`, `read_only`, `cap_drop: ALL`, `no-new-privileges:true`, tokens obrigatórios via `.env` ignorado pelo Git. |
| **V. Modo Didático Obrigatório em Go** | PASS | PASS | `cmd/c2/main.go` incluirá comentários explicando o porquê da sonda `--healthcheck` em `distroless`, `context.WithTimeout` e `defer resp.Body.Close()`. |
| **VI. Entrega Incremental e Validação Verificável** | PASS | PASS | Complementa a Fase 2 na branch `feat/phase2-c2-telemetry` sem invadir Fases 3/4, com comandos exatos em `quickstart.md` e `README.md`. |
| **VII. Testes Automatizados Obrigatórios e CI Local-First** | PASS | PASS | Testes unitários table-driven em `cmd/c2/main_test.go` executados sob `go test -race ./...` dentro de `./scripts/ci-local.sh`. |
| **VIII. Documentação Padrão TruffleHog, Conventional Commits e Branches** | PASS | PASS | `README.md` atualizado mantendo estrutura TruffleHog; entrega mantida na branch `feat/phase2-c2-telemetry` com commits no padrão v1.0.0. |

**Resultado do Gate**: **APROVADO** (8/8 princípios atendidos, zero violações).

## Project Structure

### Documentation (this feature)

```text
specs/002-c2-docker-deployment/
├── spec.md                              # Especificação da entrega Docker do C2
├── plan.md                              # Este plano técnico (/speckit-plan)
├── research.md                          # Decisões técnicas (Phase 0)
├── data-model.md                        # Entidades de configuração, volume e saúde (Phase 1)
├── quickstart.md                        # Roteiro verificável Proxmox/Ubuntu ↔ Windows (Phase 1)
├── contracts/
│   └── docker-deployment.md             # Contrato da imagem, CLI --healthcheck e Compose (Phase 1)
├── checklists/
│   └── requirements.md                  # Checklist de qualidade da especificação (16/16)
└── tasks.md                             # Lista de tarefas (/speckit-tasks)
```

### Source Code (repository root)

```text
.
├── .dockerignore                        # Contexto de build enxuto excluindo docs, specs e deployments
├── .gitignore                           # Mantém .env* ignorado com exceção explícita para .env.example
├── Dockerfile                           # Build multi-stage Go 1.25 -> distroless nonroot + HEALTHCHECK
├── README.md                            # Quick Start Docker + guia Proxmox (Ubuntu) <-> Windows
├── cmd/
│   └── c2/
│       ├── main.go                      # Adiciona --healthcheck, C2_LISTEN e C2_BOOTSTRAP_POLICY
│       └── main_test.go                 # Testes unitários da sonda --healthcheck e helpers env
└── deployments/
    ├── .env.example                     # Modelo seguro de variáveis de ambiente para o C2
    ├── docker-compose.yml               # Pilha principal: postgres (isolado) + anjo-c2
    └── docker-compose.dev.yml           # Override opcional expondo 127.0.0.1:5432 para testes locais
```

**Structure Decision**: A estrutura mantém a organização existente do Monolito Modular DDD (`cmd/c2` na camada de interfaces/bootstrap) e concentra todos os artefatos operacionais de contêiner na raiz (`Dockerfile`) e em `deployments/` (`docker-compose.yml`, `docker-compose.dev.yml`, `.env.example`), preservando intacto o núcleo `internal/`.

## Complexity Tracking

Nenhuma violação à Constituição identificada — tabela não aplicável.
