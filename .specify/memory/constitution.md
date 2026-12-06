# Anjo — Agente Endpoint DLP / Local SWG Constitution

## Core Principles

### I. Arquitetura DDD e Regra de Dependência (NON-NEGOTIABLE)

O repositório MUST ser estruturado como um Monolito Modular seguindo rigorosamente Domain-Driven Design (DDD) com Inversão de Dependência (`cmd/` → `internal/application` → `internal/domain` ← `internal/infrastructure`). A camada `internal/domain` MUST conter zero dependências de frameworks, bibliotecas de terceiros, HTTP concreto, WinDivert, Telegram ou APIs do Windows. A camada `internal/application` MUST depender exclusivamente de `internal/domain`. Adaptadores concretos em `internal/infrastructure` MUST satisfazer interfaces definidas no domínio via interfaces implícitas do Go.

### II. Separação Estrita Data Plane / Control Plane (NON-NEGOTIABLE)

O caminho crítico de inspeção de tráfego web (Data Plane) MUST tomar decisões 100% localmente a partir de cache em memória *thread-safe* (`sync.RWMutex`) contendo expressões regulares pré-compiladas. O Data Plane MUST NEVER realizar chamadas de rede síncronas ao Plano de Controle (C2) ou ao Telegram durante o processamento de uma requisição. A sincronização de políticas MUST ocorrer de forma assíncrona em segundo plano, mantendo a última política válida em operação caso o C2 fique offline ou retorne política inválida. O envio de alertas MUST ocorrer de forma assíncrona por meio de fila limitada não-bloqueante.

### III. Integridade de Stream, Inspeção TLS Segura e Fail-Open

Domínios listados em `bypass_tls_domains` MUST ter precedência máxima sobre `monitored_domains` e ser tunelados sem decriptação TLS para preservar aplicações com *Certificate Pinning*. Sempre que o corpo de uma requisição (`r.Body`) for lido para inspeção em fluxos permitidos ou `alert_only`, o stream MUST ser restaurado integralmente sem corromper o payload enviado ao destino, respeitando limite máximo configurável (padrão 2 MB com *fail-open* parcial em streaming). No modo de interceptação transparente (WinDivert), o tráfego originado pelo PID do próprio agente MUST ser ignorado para prevenir loops infinitos, e qualquer parada ou falha do agente MUST restaurar imediatamente o roteamento direto da estação (Fail-Open).

### IV. Privacidade e Segurança por Padrão

Todo dado sensível detectado MUST ser mascarado antes de sair da estação ou ser exibido em alertas do SOC/Telegram, exibindo exclusivamente os 4 primeiros caracteres seguidos de `*` para o restante (ou `****` para correspondências de até 4 caracteres). A comunicação com a API do Plano de Controle MUST exigir autenticação Bearer com segregação de privilégios (token de agente restrito a leitura de política e envio de alertas; token administrativo do SOC autorizado a alterar políticas). Comandos administrativos recebidos via Bot do Telegram MUST ser restritos a uma *allowlist* explícita de `chat_id`(s) autorizados.

### V. Modo Didático Obrigatório em Go

Como o mantenedor possui base sólida em programação, redes e cibersegurança mas está aprendendo Go ao longo do projeto, toda entrega de código ou explicação técnica MUST explicar de forma clara e objetiva os conceitos idiomáticos de Go introduzidos (goroutines, channels, interfaces implícitas, ponteiros, `defer`, structs/receivers, slices, `sync.RWMutex`, tratamento explícito `if err != nil`, `io.ReadCloser` e `context.Context`). Ao criar arquivos ou pastas, o agente MUST justificar a camada DDD e a direção das dependências, além de comentar explicitamente trechos críticos de rede, TLS, manipulação de stream, concorrência e WinDivert.

### VI. Entrega Incremental e Validação Verificável

O desenvolvimento MUST avançar estritamente uma fase por vez, validando cada fase antes de iniciar a seguinte: Fase 1 (Core DDD + Proxy MITM Explícito), Fase 2 (Control Plane C2 + Cache + Bot Telegram + Telemetria Assíncrona), Fase 3 (Interceptação Transparente WinDivert + PID + Fail-Open) e Fase 4 (Serviço Windows `SYSTEM` + Provisionamento). Toda entrega MUST ser acompanhada de testes automatizados (com `-race` quando suportado) e comandos exatos de compilação, execução e validação ponta a ponta.

### VII. Testes Automatizados Obrigatórios e CI Local-First (NON-NEGOTIABLE)

Toda regra de negócio em `internal/domain` e caso de uso em `internal/application` MUST possuir testes unitários automatizados (preferencialmente *table-driven tests* em Go cobrindo caminhos felizes, casos de borda, mascaramento, precedência bypass/monitorado e conflito entre regras). Componentes concorrentes (cache `sync.RWMutex`, fila assíncrona de telemetria, sync C2) e fluxos críticos de integração (proxy MITM, restauração de `r.Body`, `403 Forbidden`, bypass TLS e autenticação da API C2) MUST possuir testes executados com o detector de corrida de dados (`go test -race ./...`). O repositório MUST fornecer uma esteira de CI executável localmente antes de qualquer commit ou push ao Git — espelhando os mesmos portões de um CI remoto: verificação de formatação (`gofmt`), análise estática (`go vet ./...`), auditoria de fronteiras DDD, execução completa de `go test -race ./...` e validação de cross-compilation (`CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...`).

### VIII. Documentação Padrão TruffleHog, Conventional Commits e Estratégia de Branches (NON-NEGOTIABLE)

A documentação pública, o histórico Git e o fluxo de branches do repositório MUST seguir padrões profissionais de engenharia de segurança:

- **Padrão de `README.md` (modelo `trufflesecurity/trufflehog`)**: O `README.md` na raiz MUST adotar uma estrutura clara, orientada a uso rápido e legível tanto para engenheiros quanto para equipes de segurança/SOC, contendo obrigatoriamente:
  1. **Cabeçalho visual conciso**: nome do projeto, badges de status/versão Go/licença e proposta de valor direta em 1–2 frases.
  2. **O que é o Anjo?** (*What is Anjo?*): visão objetiva organizada em pilares de capacidade (ex.: *Interceptação*, *Inspeção*, *Bloqueio & Mascaramento*, *Controle & Telemetria*).
  3. **Demo / Quick Start**: exemplo mínimo copiável de ponta a ponta demonstrando o agente em ação (incluindo saída esperada de bloqueio `403` e alerta mascarado).
  4. **Instalação**: opções claras por ambiente (build via Go, cross-compilation Windows, Docker Compose para o C2/PostgreSQL e provisionamento como Windows Service).
  5. **Uso e Comandos**: exemplos práticos de CLI/flags (`--help`, modo proxy explícito, modo transparente, servidor C2 e comandos do Bot Telegram).
  6. **Configuração e Políticas**: contrato de política JSON (`monitored_domains`, `bypass_tls_domains`, `regex_rules`) e variáveis de ambiente sem expor segredos reais.
  7. **Arquitetura, Segurança e Contribuição**: resumo das camadas DDD, garantias de Fail-Open/privacidade e referência à esteira de CI local e ao fluxo de contribuição.
  O `README.md` MUST ser atualizado ao concluir cada fase para que todos os comandos e exemplos permaneçam executáveis e fiéis ao código atual.
- **Conventional Commits (v1.0.0)**: Todo commit MUST seguir estritamente o formato `<tipo>(<escopo opcional>)<! opcional>: <descrição curta no imperativo>`, utilizando exclusivamente os tipos `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore` e `revert`. Escopos SHOULD refletir os módulos do Monolito Modular DDD (`domain`, `application`, `proxy`, `c2`, `telegram`, `storage`, `windivert`, `winsvc`, `ci`, `spec`, `constitution`). Mudanças incompatíveis MUST ser sinalizadas com `!` após o tipo/escopo e/ou rodapé `BREAKING CHANGE:`. Commits MUST ser atômicos e jamais incluir credenciais, chaves privadas reais ou artefatos temporários.
- **Estratégia de Branches**: A branch `main` MUST permanecer sempre estável, compilável e com todos os portões de CI local verdes, sendo proibidos commits diretos em `main` durante o desenvolvimento regular. Todo trabalho MUST ocorrer em branches dedicadas em *kebab-case* seguindo os prefixos: `feat/<slug>` (ou `<NNN>-<slug>` quando criada pelo fluxo Spec Kit, ex.: `001-endpoint-dlp-swg`), `fix/<slug>`, `docs/<slug>`, `refactor/<slug>`, `test/<slug>`, `chore/<slug>`, `ci/<slug>` e `hotfix/<slug>`. Branches MUST ter escopo focado (uma entrega ou fase) e ser integradas em `main` somente após validação completa dos portões de qualidade.

## Restrições Técnicas e de Segurança

- **Linguagem e Build**: Go 1.22+ com compilação pura (`CGO_ENABLED=0`), suportando cross-compilation Linux → Windows (`GOOS=windows GOARCH=amd64`). Integrações nativas do Windows (`WinDivert.dll`, `wtsapi32.dll`, Windows Service) MUST ser isoladas com *build tags* (`//go:build windows` / `//go:build !windows`) e *lazy-loading* de DLLs via `golang.org/x/sys/windows`.
- **Plano de Controle Escalável**: O C2 MUST operar como módulo do monolito modular expondo API REST (`/api/v1/*`) reutilizável por futura plataforma web e Bot do Telegram compartilhando os mesmos casos de uso de `internal/application`, com cache de leitura *write-through* em memória e suporte a validação condicional (`ETag` / `304 Not Modified`).
- **Operação Corporativa no Windows**: O binário do agente MUST suportar execução interativa e como Serviço do Windows (`SYSTEM`), resolvendo o usuário da sessão interativa ativa (`DOMÍNIO\usuário`, com fallback `SYSTEM`) para rastreabilidade e futuro enriquecimento via LDAP/AD.

## Fluxo de Desenvolvimento e Portões de Qualidade

- **Fluxo Spec-Driven**: Toda funcionalidade segue a sequência `spec.md` → `plan.md` → `tasks.md` → implementação incremental por fase em branch dedicada conforme a estratégia de branches do Princípio VIII.
- **Portões Obrigatórios (CI Local-First, Git e Transição de Fase)**:
  1. Formatação e análise estática limpas (`gofmt` sem diffs e `go vet ./...` sem avisos).
  2. Verificação de dependência DDD: zero imports de `internal/infrastructure` ou bibliotecas externas dentro de `internal/domain`; zero imports de `internal/infrastructure` dentro de `internal/application`.
  3. Suíte completa de testes automatizados verde (`go test -race ./...`).
  4. Validação de cross-compilation Linux → Windows (`CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...`).
  5. Conformidade Git e Documentação: branch nomeada segundo a convenção do Princípio VIII, commits no padrão Conventional Commits v1.0.0 e `README.md` atualizado no padrão TruffleHog ao encerrar cada fase.
  6. Validação manual ponta a ponta dos cenários de aceitação da fase atual documentados no `quickstart.md`.
- **Guia Operacional**: O arquivo `AGENTS.md` na raiz do repositório detalha a aplicação prática destas regras durante o desenvolvimento cotidiano.

## Governance

Esta Constituição prevalece sobre práticas ad-hoc e convenções informais neste repositório. Todos os planos (`/speckit-plan`), análises (`/speckit-analyze`) e revisões de código MUST verificar conformidade com os oito princípios centrais acima. Qualquer exceção de complexidade MUST ser documentada e justificada explicitamente antes da implementação.

Alterações nesta Constituição exigem registro da justificativa e incremento de versão segundo versionamento semântico:
- **MAJOR**: remoção ou redefinição incompatível de princípios ou garantias de segurança/arquitetura.
- **MINOR**: adição de novo princípio, nova seção normativa ou expansão material de diretrizes.
- **PATCH**: esclarecimentos, correções de redação ou refinamentos não semânticos.

**Version**: 1.2.0 | **Ratified**: 2026-12-06 | **Last Amended**: 2026-12-06
