# Implementation Plan: Interface Web do Plano de Controle (C2)

**Branch**: `002-c2-web-ui` | **Date**: 2026-12-07 | **Spec**: [spec.md](./spec.md)

**Input**: Especificação funcional em [spec.md](./spec.md) (validada após `/speckit-clarify` com 4 decisões registradas) e diretrizes obrigatórias em [AGENTS.md](../../AGENTS.md) e [constitution.md](../../.specify/memory/constitution.md).

## Summary

Integrar uma interface web administrativa para o SOC diretamente no módulo do Plano de Controle (`cmd/c2`), **consumindo exclusivamente a API REST já existente** (`GET /healthz`, `GET /api/v1/policy`, `PUT /api/v1/policy` e `GET /api/v1/alerts`) sem criar novos endpoints de negócio nem alterar `internal/domain` ou `internal/application`. A interface será implementada em **HTML5 semântico + CSS3 + JavaScript ES Modules puro** (zero dependências externas/CDN/npm) e embutida estaticamente no binário `anjo-c2` via `//go:embed` no novo adaptador `internal/infrastructure/c2web`, preservando build Go puro (`CGO_ENABLED=0`), cross-compilation e imagem Docker *distroless*. O `cmd/c2` suportará três modos de exposição (`--web-ui` / `C2_WEB_UI` e `--web-listen` / `C2_WEB_LISTEN`): ativo na mesma porta por padrão, desabilitado ou isolado em porta dedicada ao SOC compartilhando o mesmo estado em memória.

## Technical Context

**Language/Version**: Go 1.25+ (`CGO_ENABLED=0`, cross-compilation Linux → Windows `GOOS=windows GOARCH=amd64`) + Frontend HTML5 / CSS3 / JavaScript ES2022 puro (sem transpilação ou bundler).

**Primary Dependencies**:
- Biblioteca padrão Go apenas (`embed`, `io/fs`, `net/http`, `net`, `context`, `sync`, `strings`, `strconv`, `log/slog`).
- Zero novas dependências Go no `go.mod` e zero bibliotecas JS/CSS externas em tempo de compilação ou execução.

**Storage**:
- Nenhum armazenamento novo no servidor: continua utilizando o PostgreSQL (`pgx/v5`) e o cache *write-through* em RAM do `cmd/c2` por meio da API REST existente.
- No navegador do analista: exclusivamente `window.sessionStorage` (escopo da aba ativa, sobrevive a recarregamentos/F5 e sem expiração automática por inatividade, descartado ao fechar a aba, clicar em Sair ou receber `401`/`403`).

**Testing**: `go test -race ./...` (testes unitários e de composição HTTP em `internal/infrastructure/c2web/handler_test.go` e testes dos modos de inicialização em `cmd/c2/main_test.go`) + esteira local-first `./scripts/ci-local.sh` (`gofmt`, `go vet`, auditoria DDD, `go test -race ./...`, cross-build Windows e builds locais).

**Target Platform**:
- Servidor `anjo-c2`: Linux (`linux/amd64`, contêiner *distroless*) e Windows (`windows/amd64`).
- Cliente Web: navegadores modernos (Chromium, Firefox, Edge) em desktops de SOC e telas menores (notebooks/tablets), inclusive em redes isoladas sem acesso à internet.

**Project Type**: Extensão de módulo existente no Monolito Modular DDD (`internal/infrastructure/c2web` + bootstrap em `cmd/c2`).

**Performance Goals**:
- Acesso, autenticação e visualização do painel inicial em `< 30 s` (`SC-001`).
- Triagem/filtragem e abertura de detalhes de alerta em `< 15 s` (`SC-003`).
- Fluxo completo de edição, simulação local, revisão de diff e publicação de política em `< 2 min` (`SC-004`).
- Assets estáticos servidos diretamente da memória (`embed.FS`), sem I/O de disco ou latência externa.

**Constraints**:
- Consumo estrito da API REST existente em `specs/001-endpoint-dlp-swg/contracts/c2-api.yaml` (`FR-002`).
- Zero alterações em `internal/domain`, `internal/application`, `internal/infrastructure/c2api` ou `cmd/agent`.
- CSP restritiva (`script-src 'self'`, sem inline scripts/styles), renderização estritamente via `textContent` (anti-XSS) e neutralização de CSV Formula Injection (`FR-010`, `FR-017`, `FR-020`).
- Mascaramento de dados sensíveis preservado (`4 chars + *`), credencial administrativa nunca persistida após fechamento da aba (`FR-006`, `FR-017`).
- Modo didático obrigatório em Go nos arquivos novos/modificados (`AGENTS.md` / Constituição Princípio V) e atualização do `README.md` no padrão TruffleHog.

**Scale/Scope**: 1 pacote novo de infraestrutura (`c2web`), 4 User Stories (`P1`–`P4`), 20 requisitos funcionais (`FR-001`–`FR-020`), 7 critérios mensuráveis (`SC-001`–`SC-007`) e suporte a consulta de até `500` alertas por requisição (limite da API).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

Verificado contra a Constituição ativa em [.specify/memory/constitution.md](../../.specify/memory/constitution.md) (v1.2.0) e as diretrizes de [AGENTS.md](../../AGENTS.md):

| Gate Constitucional (v1.2.0) | Pré-Design | Pós-Design | Evidência |
|------------------------------|------------|------------|-----------|
| **I. Arquitetura DDD e Regra de Dependência** | PASS | PASS | `c2web` reside exclusivamente em `internal/infrastructure/c2web` como adaptador de apresentação HTTP. `internal/domain` e `internal/application` permanecem intactos, sem nenhum import novo. |
| **II. Separação Estrita Data Plane / Control Plane** | PASS | PASS | A interface web interage somente com `cmd/c2` (Control Plane); `cmd/agent` e o caminho crítico de inspeção não são modificados. |
| **III. Integridade de Stream, Inspeção TLS Segura e Fail-Open** | PASS | PASS | Não aplicável ao fluxo do Data Plane; no C2, a rota dedicada opcional preserva isoladamente a porta dos agentes sem alterar comportamento de rede. |
| **IV. Privacidade e Segurança por Padrão** | PASS | PASS | Autenticação validada contra `GET /api/v1/alerts?limit=1` (`RequireAdmin`, rejeitando `C2_AGENT_TOKEN` com `403`); token mantido apenas em `sessionStorage`; CSP estrita, `textContent` e neutralização de CSV preservam dados mascarados. |
| **V. Modo Didático Obrigatório em Go** | PASS | PASS | Código Go novo (`c2web/handler.go`, `cmd/c2/main.go`) documentará de forma didática `//go:embed`, `embed.FS`, `fs.Sub`, `http.FileServerFS`, composição de `http.Handler` e shutdown gracioso de múltiplos servidores com `context`/`sync.WaitGroup`. |
| **VI. Entrega Incremental e Validação Verificável** | PASS | PASS | Plano acompanhado por cenários ponta a ponta copiáveis em [quickstart.md](./quickstart.md) e validações automatizadas. |
| **VII. Testes Automatizados Obrigatórios e CI Local-First** | PASS | PASS | Testes `-race` para `c2web` (headers, roteamento composto, método HTTP, auditoria estática de assets) e `cmd/c2` (modos integrado/desabilitado/porta dedicada), validados por `./scripts/ci-local.sh` + cross-build Windows. |
| **VIII. Documentação TruffleHog, Conventional Commits e Branches** | PASS | PASS | Trabalho em branch dedicada (`002-c2-web-ui` ou `feat/c2-web-ui`), commits Conventional Commits (`c2`, `c2web`, `spec`, `docs`) e atualização das seções relevantes do `README.md`. |

**Resultado do Gate**: **APROVADO** (8/8 princípios constitucionais atendidos sem violações).

## Project Structure

### Documentation (this feature)

```text
specs/002-c2-web-ui/
├── spec.md                           # Especificação funcional e clarificações (/speckit-specify + /speckit-clarify)
├── plan.md                           # Este plano técnico (/speckit-plan)
├── research.md                       # Decisões técnicas e alternativas avaliadas (Fase 0)
├── data-model.md                     # Modelos de configuração, sessão, rascunho, diff, simulador e alertas (Fase 1)
├── quickstart.md                     # Guia verificável ponta a ponta dos cenários de aceitação (Fase 1)
├── contracts/
│   └── web-ui-hosting.md             # Contrato de flags/env, roteamento HTTP, headers de segurança e consumo da API
├── checklists/
│   └── requirements.md               # Checklist de qualidade da especificação (16/16)
└── tasks.md                          # A ser gerado por /speckit-tasks
```

### Source Code (repository root — Monolito Modular DDD)

```text
cmd/
└── c2/
    ├── main.go                       # [MODIFICAR] Flags/env --web-ui / --web-listen e orquestração dos 3 modos de exposição
    └── main_test.go                  # [CRIAR/EXP.] Testes dos modos integrado, desabilitado e porta dedicada SOC

internal/
├── domain/                           # [INTOCADO] Núcleo puro
├── application/                      # [INTOCADO] Casos de uso compartilhados
└── infrastructure/
    ├── c2api/                        # [INTOCADO] API REST /healthz e /api/v1/* já desenvolvida
    └── c2web/                        # [NOVO] Adaptador de apresentação Web embutido via //go:embed
        ├── handler.go                # embed.FS, cabeçalhos de segurança (CSP), NewHandler() e NewCompositeHandler()
        ├── handler_test.go           # Testes de rotas, headers, isolamento /api/* e auditoria estática dos assets
        └── static/
            ├── index.html            # Shell único da SPA SOC (pt-BR, sem scripts/estilos inline)
            └── assets/
                ├── styles.css        # Tema operacional SOC responsivo (desktop/notebook/tablet) sem fontes/CDNs externos
                ├── api.js            # Cliente HTTP da API C2 (/healthz, /api/v1/policy com ETag, /api/v1/alerts)
                ├── policy-logic.js   # Motor puro espelhando domínio Go: normalização, bypass>monitored, simulador e diff
                ├── alerts-export.js  # Filtro local nos alertas carregados + exportação JSON e CSV anti-formula-injection
                └── app.js            # Controlador de estado da UI (sessão sessionStorage, visão geral, alertas e política)

deployments/
├── .env.example                      # [MODIFICAR] Variáveis opcionais C2_WEB_UI e C2_WEB_LISTEN documentadas
└── docker-compose.yml                # [MODIFICAR] Repasse opcional de C2_WEB_UI e C2_WEB_LISTEN ao contêiner anjo-c2

README.md                             # [MODIFICAR] Documentar acesso à Interface Web SOC, flags e isolamento de porta
```

**Structure Decision**: A interface web é isolada no novo pacote `internal/infrastructure/c2web`, atuando como **adaptador de entrada de apresentação** conectado exclusivamente em `cmd/c2/main.go`. Nem `internal/domain`, nem `internal/application`, nem `internal/infrastructure/c2api` precisam conhecer a interface web: `c2web` apenas entrega os arquivos estáticos embutidos e compõe rotas HTTP com `c2api` sem duplicar lógica de negócio no servidor.

### Pontos Didáticos Obrigatórios em Go (Princípio V)

Durante a implementação desta entrega, os comentários de código e explicações técnicas abordarão de forma prática:
1. **`//go:embed` e `embed.FS` + `fs.Sub`**: como o compilador incorpora arquivos estáticos no binário único e por que `fs.Sub` remove o prefixo `"static"` da árvore embutida.
2. **`http.FileServerFS` e wrapping de `http.Handler`**: uso de funções *middleware* em Go para injetar cabeçalhos de segurança (CSP, `nosniff`, `X-Frame-Options`) e restringir métodos HTTP.
3. **Composição de roteadores (`http.ServeMux` / prefix dispatching)**: separação determinística entre rotas da API (`/healthz`, `/api/`) e rotas da SPA.
4. **Ciclo de vida de múltiplos `http.Server` com `context.Context` e `sync.WaitGroup`**: inicialização paralela em goroutines e encerramento gracioso coordenado no modo de porta dedicada (`--web-listen`).

## Complexity Tracking

Nenhuma violação de constituição ou complexidade injustificada identificada. Zero novos endpoints no servidor, zero dependências externas no `go.mod` e zero dependências npm.
