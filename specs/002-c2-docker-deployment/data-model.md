# Data Model: Empacotamento Portátil e Implantação em Contêiner do Plano de Controle (C2)

**Feature**: `002-c2-docker-deployment` | **Date**: 2026-12-06 | **Spec**: [spec.md](./spec.md)

Este documento define as entidades operacionais de configuração, persistência e integridade previstas na especificação desta entrega, com seus campos, tipos, valores padrão e regras de validação.

---

## 1. `DeploymentEnvConfig`

Conjunto de parâmetros externos injetados em tempo de execução via variáveis de ambiente (`deployments/.env` no runtime ou flags CLI equivalentes), nunca embutidos na imagem distribuível (`FR-007`, `FR-008`).

| Campo | Tipo | Obrigatório | Valor Padrão | Regras de Validação e Restrições |
|-------|------|-------------|--------------|----------------------------------|
| `DeploymentEnvConfig.POSTGRES_USER` | `string` | Não | `anjo` | Identificador não vazio do usuário do banco PostgreSQL dentro da rede `anjo_internal`. |
| `DeploymentEnvConfig.POSTGRES_PASSWORD` | `string` | **Sim** | — *(obrigatório via `:?`)* | Senha não vazia; recomenda-se caracteres alfanuméricos/`-`/`_` (*URL-safe*) porque compõe a `DATABASE_URL` sem *percent-encoding*. |
| `DeploymentEnvConfig.POSTGRES_DB` | `string` | Não | `anjo_c2` | Nome do banco PostgreSQL criado automaticamente na inicialização do volume. |
| `DeploymentEnvConfig.C2_AGENT_TOKEN` | `string` | **Sim** | — *(obrigatório via `:?`)* | Segredo Bearer exclusivo de agentes (`GET /api/v1/policy`, `POST /api/v1/alerts`); rejeita vazio no boot do C2 e deve ser distinto de `C2_ADMIN_TOKEN`. |
| `DeploymentEnvConfig.C2_ADMIN_TOKEN` | `string` | **Sim** | — *(obrigatório via `:?`)* | Segredo Bearer administrativo do SOC (`PUT /api/v1/policy`, `GET /api/v1/alerts`); rejeita vazio no boot do C2 e deve ser distinto de `C2_AGENT_TOKEN`. |
| `DeploymentEnvConfig.C2_PORT` | `uint16` (string numérica) | Não | `9090` | Porta TCP publicada no servidor hospedeiro mapeada para `:9090` do contêiner `anjo-c2` (`1..65535`). |
| `DeploymentEnvConfig.C2_BIND_ADDR` | `string` (IPv4/IPv6) | Não | `0.0.0.0` | Endereço de bind no servidor hospedeiro (`0.0.0.0` para rede/VM externa; `127.0.0.1` atrás de reverse proxy local). |
| `DeploymentEnvConfig.C2_LISTEN` | `string` (`host:port`) | Não | `:9090` | Endereço interno de escuta do servidor HTTP dentro do contêiner `anjo-c2`; utilizado também como alvo padrão pelo `--healthcheck`. |
| `DeploymentEnvConfig.C2_BOOTSTRAP_POLICY` | `string` (caminho) | Não | `/app/configs/policy.example.json` | Caminho legível dentro do contêiner para o JSON de política semente aplicada somente quando o banco não possui política ativa (`FR-009`). |
| `DeploymentEnvConfig.TELEGRAM_BOT_TOKEN` | `string` | Não | `""` | Token do Bot Telegram; se vazio, a integração Telegram é desabilitada graciosamente sem impedir o boot (`US1` cenário 3). |
| `DeploymentEnvConfig.TELEGRAM_ALLOWED_CHAT_IDS` | `string` (CSV de `int64`) | Não | `""` | Lista de `chat_id`s separados por vírgula; cada entrada não vazia deve ser um inteiro `int64` válido (`parseChatIDs`). |

---

## 2. `PersistentDataVolume`

Unidade de armazenamento nomeada desacoplada do ciclo de vida dos contêineres (`FR-005`, `SC-002`).

| Campo / Atributo | Tipo | Valor / Caminho | Regras e Comportamento |
|------------------|------|-----------------|------------------------|
| `PersistentDataVolume.anjo_pgdata` | Volume nomeado Docker | Montado em `/var/lib/postgresql/data` no serviço `postgres` | Preserva tabelas `policies` e `alerts` através de `docker compose restart`, `stop`/`start` e `down` + `up -d` (sem `-v`). |

---

## 3. `ServiceHealthState`

Modelo de prontidão e integridade monitorado pelo orquestrador para ordenar o startup (`FR-003`) e detectar falhas em runtime (`FR-004`).

| Campo / Sinal | Serviço | Mecanismo de Verificação | Transições e Critério |
|---------------|---------|--------------------------|-----------------------|
| `ServiceHealthState.postgres_ready` | `postgres` | `pg_isready -U ${POSTGRES_USER:-anjo} -d ${POSTGRES_DB:-anjo_c2}` | `starting` → `healthy` quando o PostgreSQL aceita conexões e autenticações; bloqueia o início de `anjo-c2` via `depends_on: condition: service_healthy`. |
| `ServiceHealthState.c2_healthy` | `anjo-c2` | `/usr/local/bin/anjo-c2 --healthcheck` (HTTP `GET http://127.0.0.1:<porta>/healthz`) | `starting` → `healthy` quando `/healthz` retorna HTTP `200 OK` em `< 3s` (após migrations automáticas e aquecimento do cache RAM); `unhealthy` em timeout ou status `!= 200`. |
