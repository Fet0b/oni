# Research: Empacotamento Portátil e Implantação em Contêiner do Plano de Controle (C2)

**Feature**: `002-c2-docker-deployment` | **Date**: 2026-12-06 | **Spec**: [spec.md](./spec.md)

Este documento consolida as decisões técnicas da Fase 0 para empacotar e orquestrar o Plano de Controle (`cmd/c2`) e seu banco PostgreSQL em contêineres seguros e portáteis.

---

### R1 — Imagem Multi-Stage Minimalista (`golang:1.25-alpine` → `gcr.io/distroless/static-debian12:nonroot`)

- **Decision**: Compilar o binário estático `anjo-c2` em um estágio builder `golang:1.25-alpine` com `CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w"` e copiar apenas o binário e `configs/policy.example.json` para a imagem final `gcr.io/distroless/static-debian12:nonroot` executando como usuário `nonroot:nonroot` (`65532:65532`).
- **Rationale**:
  - Alinha exatamente com `go 1.25.0` definido em `go.mod` e mantém zero dependências de C (`CGO_ENABLED=0`).
  - A imagem `distroless/static-debian12:nonroot` inclui `/etc/ssl/certs/ca-certificates.crt` (indispensável para chamadas HTTPS de saída à API do Bot do Telegram), usuário não-root pré-configurado (`65532`) e **zero shell (`sh`/`bash`), `apk` ou compiladores**, reduzindo a superfície de ataque e mantendo a imagem final enxuta (~15–20 MB).
  - `-trimpath -ldflags="-s -w"` remove caminhos locais de build e tabelas de debug, mantendo o artefato reproduzível e compacto.
- **Alternatives considered**:
  - `alpine:3.21`: adiciona gerenciador de pacotes `apk` e shell `ash`, aumentando superfície de ataque pós-exploração sem necessidade operacional.
  - `scratch`: imagem vazia exigiria copiar manualmente `/etc/ssl/certs` e `/etc/passwd` para suportar HTTPS (Telegram) e usuário *non-root*.

---

### R2 — Healthcheck Nativo no Binário Go (`--healthcheck`) e Fallbacks de Ambiente (`C2_LISTEN`, `C2_BOOTSTRAP_POLICY`)

- **Decision**: Adicionar a flag `--healthcheck` e suporte às variáveis de ambiente `C2_LISTEN` e `C2_BOOTSTRAP_POLICY` em `cmd/c2/main.go`. Quando invocada com `--healthcheck`, a CLI executa uma requisição HTTP `GET` local para `http://127.0.0.1:<porta>/healthz` com timeout de 3 segundos, saindo com código `0` em `200 OK` e `1` em qualquer falha.
- **Rationale**:
  - Como a imagem `distroless` não possui `curl`, `wget` nem `/bin/sh`, usar o próprio binário `anjo-c2 --healthcheck` permite configurar `HEALTHCHECK CMD ["/usr/local/bin/anjo-c2", "--healthcheck"]` diretamente sem comprometer o endurecimento da imagem.
  - Avaliar `--healthcheck` antes de validar `DATABASE_URL`, `C2_AGENT_TOKEN` e `C2_ADMIN_TOKEN` garante que o comando funcione em execuções manuais de diagnóstico (`docker exec anjo-c2 /usr/local/bin/anjo-c2 --healthcheck`) e no `HEALTHCHECK` sem depender de argumentos extras.
  - `C2_LISTEN` e `C2_BOOTSTRAP_POLICY` eliminam a necessidade de sobrescrever `command:` no Compose apenas para apontar o caminho da política dentro do contêiner.
- **Alternatives considered**:
  - Instalar `curl` em imagem Alpine: violaria o princípio de menor superfície de ataque do `distroless`.
  - Deixar o contêiner sem `HEALTHCHECK`: impediria o orquestrador de detectar travamentos da API HTTP e reiniciá-la automaticamente (`FR-004`).

---

### R3 — Isolamento de Rede do PostgreSQL + Override Opcional de Desenvolvimento

- **Decision**: Configurar `deployments/docker-compose.yml` com uma rede bridge privada dedicada (`anjo_internal`) conectando `postgres` e `anjo-c2`, **sem nenhuma publicação de porta (`ports:`) no serviço `postgres`** (`FR-005`, `SC-003`). Manter um arquivo opcional `deployments/docker-compose.dev.yml` que publica `127.0.0.1:5432:5432` exclusivamente quando o desenvolvedor deseja rodar testes locais (`TEST_DATABASE_URL`) contra o banco no host.
- **Rationale**:
  - Em servidores dedicados (como uma VM Ubuntu no Proxmox), publicar a porta `5432` no host exporia o banco de dados na rede ou exigiria regras extras de firewall. Mantê-la sem `ports:` garante 0 portas do banco acessíveis externamente por padrão, enquanto `anjo-c2` resolve `postgres:5432` pelo DNS interno da rede `anjo_internal`.
  - O arquivo `deployments/docker-compose.dev.yml` preserva o fluxo existente de testes de integração PostgreSQL para desenvolvedores locais ligando apenas `127.0.0.1:5432`.
- **Alternatives considered**:
  - Publicar `127.0.0.1:5432:5432` no `docker-compose.yml` principal: aumentaria o acoplamento com loopback do host e dificultaria auditoria de exposição de portas em ambiente real.

---

### R4 — Higiene de Segredos e Contexto de Build Docker

- **Decision**: Fornecer `deployments/.env.example` com placeholders seguros, manter `.env` e `.env.*` ignorados em `.gitignore` com exceção explícita para `!.env.example` e `!deployments/.env.example`, e endurecer `.dockerignore` excluindo `deployments/`, `docs/`, `specs/`, `scripts/`, `.specify/`, `.agents/` e `*.md` do contexto de build.
- **Rationale**:
  - Permite que `deployments/.env.example` seja versionado como modelo copiável no PR, enquanto `deployments/.env` (com senhas e tokens reais) permanece estritamente fora do Git.
  - Excluir documentação, specs e arquivos de deploy do contexto de build acelera o `docker build` e impede que um eventual `deployments/.env` criado no host vaze para o daemon/camadas da imagem durante o `COPY`.
- **Alternatives considered**:
  - Manter apenas `.env` ignorado sem whitelist de `.env.example`: impediria versionar `deployments/.env.example` por causa da regra `.env.*` já existente no `.gitignore`.

---

### R5 — Política Inicial Padrão Sem Rebuild da Imagem

- **Decision**: Copiar `configs/policy.example.json` para `/app/configs/policy.example.json` (permissão `0444`) dentro da imagem e definir `C2_BOOTSTRAP_POLICY` com padrão `/app/configs/policy.example.json` no `docker-compose.yml`, permitindo ainda montar outro arquivo JSON em modo somente leitura (`:ro`) via volume caso o operador deseje customizar a semente inicial.
- **Rationale**:
  - No primeiro boot com banco vazio (`ServiceHealthState`), o `anjo-c2` lê `--bootstrap-policy` (`C2_BOOTSTRAP_POLICY`), valida todas as regexes e grava a política semente no PostgreSQL (`FR-009`).
  - Se o banco já possuir política ativa persistida no volume `anjo_pgdata`, o `anjo-c2` preserva integralmente a política existente entre reinícios/recriações.
- **Alternatives considered**:
  - Embutir a política em código Go: dificultaria customizar a política inicial via montagem de arquivo sem recompilar.
