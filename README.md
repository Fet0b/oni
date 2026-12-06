<div align="center">

![Anjo — Endpoint DLP & Local SWG](docs/assets/anjo-banner.png)

**Agente Endpoint DLP e Local Secure Web Gateway (SWG) em Go puro com decisão 100% local, inspeção TLS autorizada, fila offline transacional (`bbolt`) e Plano de Controle centralizado.**

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![CGO](https://img.shields.io/badge/CGO-0%20(Pure%20Go)-10B981?style=flat-square)](#instala%C3%A7%C3%A3o)
[![Architecture](https://img.shields.io/badge/Architecture-DDD%20Modular-0EA5E9?style=flat-square)](#arquitetura-seguran%C3%A7a-e-contribui%C3%A7%C3%A3o)
[![Status](https://img.shields.io/badge/Status-Fase%202%20Conclu%C3%ADda-22C55E?style=flat-square)](#o-que-%C3%A9-o-anjo)
[![Tests](https://img.shields.io/badge/Tests-Race%20%2B%20E2E-6366F1?style=flat-square)](#port%C3%B5es-de-qualidade-e-fluxo-git)

[O que é o Anjo?](#o-que-%C3%A9-o-anjo) •
[Quick Start](#demo--quick-start) •
[Deploy e Topologia](#deploy-e-topologia-de-rede) •
[Uso e Comandos](#uso-e-comandos) •
[Contratos](#configura%C3%A7%C3%A3o-pol%C3%ADticas-e-contratos) •
[Arquitetura](#arquitetura-seguran%C3%A7a-e-contribui%C3%A7%C3%A3o)

</div>

---

> **Status Atual**: **Fase 2 concluída** — Core DDD + Proxy HTTP/HTTPS MITM explícito (`127.0.0.1:8080`) + Plano de Controle `cmd/c2` (API REST `/api/v1/*`, PostgreSQL + cache *write-through* `ETag`/`304`, Bot Telegram SOC) + Fila offline *store-and-forward* em `bbolt` + Contratos JSON Schema versionados.

---

## O que é o Anjo?

Assim como ferramentas de detecção de segredos inspecionam repositórios antes do vazamento, o **Anjo** protege a estação de trabalho na saída web (HTTP/HTTPS), interceptando credenciais, chaves privadas e padrões corporativos sensíveis em tempo real:

- **Interceptação & Bypass TLS**: Proxy MITM local com assinatura dinâmica de certificados via Root CA própria, preservando integralmente domínios em `bypass_tls_domains` (ex.: bancos e apps com *Certificate Pinning*) sem quebrar TLS.
- **Inspeção Local de Alta Velocidade**: Avalia URL completa, cabeçalhos e corpo (até `2 MB` configuráveis) contra expressões regulares RE2 pré-compiladas em cache `sync.RWMutex`, sem nenhuma chamada de rede síncrona durante a navegação.
- **Bloqueio & Integridade de Stream**: Retorna `403 Forbidden` imediato quando uma regra `block` é acionada; em fluxos permitidos ou `alert_only`, restaura 100% do `r.Body` via `io.MultiReader` entregando o payload original byte a byte ao destino.
- **Resiliência Offline & Telemetria SOC**: Fila em dois estágios no agente (canal RAM não-bloqueante + banco embarcado `bbolt` FIFO *store-and-forward* com `DELETE` imediato pós-`202 Accepted`), sincronização condicional (`304 Not Modified`), persistência idempotente no PostgreSQL e alertas mascarados no Telegram (`4` primeiros caracteres visíveis + `*`).

---

## Demo / Quick Start

### 1. Subir PostgreSQL + Plano de Controle (C2)

```bash
# Subir PostgreSQL 16 local (migrations aplicadas automaticamente no boot do C2)
docker compose -f deployments/docker-compose.yml up -d postgres

export DATABASE_URL="postgres://anjo:anjo-dev-pass@127.0.0.1:5432/anjo_c2?sslmode=disable"
export C2_AGENT_TOKEN="agent-secret-token"
export C2_ADMIN_TOKEN="soc-admin-token"
# Opcional — integra Bot do Telegram SOC:
export TELEGRAM_BOT_TOKEN="<seu-bot-token>"
export TELEGRAM_ALLOWED_CHAT_IDS="<seu-chat-id>"

./scripts/ci-local.sh
./bin/anjo-c2 --listen :9090 --bootstrap-policy configs/policy.example.json
```

### 2. Subir o Agente conectado ao C2 com fila offline `bbolt`

```bash
./bin/anjo-agent --listen 127.0.0.1:8080 \
  --state-db ./data/agent-state.db \
  --c2-url http://127.0.0.1:9090 \
  --c2-token "agent-secret-token" \
  --sync-interval 15s \
  --ca-cert certs/ca.crt \
  --ca-key certs/ca.key \
  --gen-ca
```

### 3. Validar bloqueio, restauração de stream, bypass TLS e consulta SOC

```bash
# Cenário A — Bloqueio 403 Forbidden (regra AWS_KEY) + envio assíncrono ao C2/Telegram
curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://pastebin.com/api/api_post.php \
  -d "secret=AKIAIOSFODNN7EXAMPLE"

# Cenário B — alert_only com restauração íntegra do r.Body
curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://httpbin.org/post \
  -d "pass=MinhaEmpresa@2026"

# Cenário C — Bypass TLS (certificado original preservado)
curl -v -x http://127.0.0.1:8080 https://update.microsoft.com

# Cenário D — Consultar alertas centralizados no C2 (Admin Token)
curl -s -H "Authorization: Bearer soc-admin-token" \
  "http://127.0.0.1:9090/api/v1/alerts?action=block&limit=10"
```

---

## Deploy e Topologia de Rede

![Topologia de Deploy do Anjo](docs/assets/anjo-topology-banner.png)

**Não — você NÃO precisa manter tudo na mesma rede local (LAN).**

A arquitetura separa o **Plano de Dados** (estação do usuário) do **Plano de Controle** (servidor central):

- **`anjo-agent` (em cada estação)**: escuta apenas localmente em `127.0.0.1:8080` (nunca exposto para a rede externa). Toma 100% das decisões em memória e continua protegendo mesmo offline, em home-office ou sem VPN, gravando políticas e alertas pendentes no `bbolt`. Apenas ele inicia conexões de saída até o C2 (`--c2-url`).
- **`anjo-c2` + `PostgreSQL` (servidor central)**: rodam juntos em uma única máquina/VPS (o PostgreSQL permanece privado em `127.0.0.1` ou na rede interna do Docker, sem exposição direta à internet).
- **Bot do Telegram**: utiliza *long-polling* de saída (`GET /getUpdates` e `POST /sendMessage` sobre HTTPS), logo **não exige porta pública de entrada nem webhook** para o Telegram.

### Topologias Suportadas

| Cenário | Como conectar Agente → C2 | Quando usar |
|---------|---------------------------|-------------|
| **1. VPS / Cloud com HTTPS** | Reverse proxy TLS (`Caddy`, `Nginx` ou `Cloudflare Tunnel`) na frente de `anjo-c2` (`https://c2.suaempresa.com`) | Estações remotas / home-office sem VPN corporativa |
| **2. VPN Mesh (`Tailscale` / `WireGuard`)** | `anjo-c2` acessível apenas pelo IP/DNS privado da VPN (ex.: `http://anjo-c2.tailnet:9090` ou via HTTPS interno) | Homelab, pequenas equipes ou infra sem expor portas na internet |
| **3. LAN Corporativa (On-Premise)** | Servidor interno na rede da empresa com TLS interno ou VPN corporativa para notebooks externos | Rede local corporativa tradicional |

### Checklist de Segurança para Produção

1. **TLS obrigatório fora da VPN**: sempre publique `anjo-c2` atrás de HTTPS (`Caddy`/`Nginx`) para proteger os tokens Bearer e os payloads de alertas/políticas em trânsito.
2. **Tokens segregados e fortes**: use segredos distintos e longos para `C2_AGENT_TOKEN` (compartilhado pelos endpoints) e `C2_ADMIN_TOKEN` (restrito ao SOC).
3. **Isolamento de rotas administrativas**: restrinja `PUT /api/v1/policy` e `GET /api/v1/alerts` por IP/VPN do SOC no reverse proxy, deixando expostas aos agentes apenas `GET /api/v1/policy` e `POST /api/v1/alerts`.
4. **Proteção da Root CA**: distribua apenas `ca.crt` (público) para o repositório confiável das estações e proteja `ca.key` com ACL restrita.

---

## Instalação

### Compilar a partir do código-fonte (Linux / macOS)

```bash
git clone git@github.com:Fet0b/anjo.git
cd anjo
CGO_ENABLED=0 go build -o bin/anjo-agent ./cmd/agent
CGO_ENABLED=0 go build -o bin/anjo-c2 ./cmd/c2
```

### Cross-Compilation para Windows 64 bits (sem CGO)

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-agent.exe ./cmd/agent
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-c2.exe ./cmd/c2
```

---

## Uso e Comandos

### Flags do Agente (`anjo-agent`)

| Flag | Padrão | Descrição |
|------|--------|-----------|
| `--listen` | `127.0.0.1:8080` | Endereço TCP de escuta do proxy explícito |
| `--policy` | `configs/policy.example.json` | Política JSON local de bootstrap/fallback |
| `--ca-cert` | `certs/ca.crt` | Certificado público da Root CA corporativa (PEM) |
| `--ca-key` | `certs/ca.key` | Chave privada da Root CA corporativa (PEM) |
| `--max-body-bytes` | `2097152` (2 MB) | Limite máximo de leitura do corpo (*fail-open* parcial acima disso) |
| `--gen-ca` | `false` | Gera um par Root CA de desenvolvimento se os arquivos não existirem |
| `--state-db` | `data/agent-state.db` *(quando C2 ativo)* | Banco local `bbolt` (`alerts_outbox` + `policy_cache`) |
| `--c2-url` | `env ANJO_C2_URL` | URL base do servidor C2 (vazio = modo standalone da Fase 1) |
| `--c2-token` | `env C2_AGENT_TOKEN` | Bearer token exclusivo do agente |
| `--sync-interval` | `60s` | Intervalo de polling condicional (`If-None-Match` → `304`) |
| `--max-pending-alerts` | `10000` | Teto de alertas retidos em disco se o C2 ficar offline |

### Flags do Plano de Controle (`anjo-c2`)

| Flag / Env | Padrão | Descrição |
|------------|--------|-----------|
| `--listen` | `:9090` | Porta HTTP da API REST `/api/v1/*` e `/healthz` |
| `--database-url` / `DATABASE_URL` | — | String de conexão PostgreSQL 16+ |
| `--agent-token` / `C2_AGENT_TOKEN` | — | Bearer token de agentes (`GET /policy`, `POST /alerts`) |
| `--admin-token` / `C2_ADMIN_TOKEN` | — | Bearer token administrativo (`PUT /policy`, `GET /alerts`) |
| `--bootstrap-policy` | `configs/policy.example.json` | Política semente aplicada caso o banco esteja vazio |
| `--telegram-token` / `TELEGRAM_BOT_TOKEN` | — | Token do Bot Telegram (opcional) |
| `--telegram-chat-ids` / `TELEGRAM_ALLOWED_CHAT_IDS` | — | *Allowlist* de `chat_id`s separados por vírgula |

### Comandos do Bot Telegram (SOC)

Apenas `chat_id`s listados em `TELEGRAM_ALLOWED_CHAT_IDS` podem executar comandos:

- `/status` — versão da política ativa, modo, contadores e total de alertas recentes
- `/policy` — resumo da política ativa (domínios monitorados, bypass e regras)
- `/mode <block|alert_only>` — alterna o modo global gerando nova versão
- `/add_domain <dominio>` / `/remove_domain <dominio>` — gerencia `monitored_domains`
- `/add_rule <id> <block|alert_only> <regex>` / `/remove_rule <id>` — gerencia regras RE2 com validação atômica

---

## Configuração, Políticas e Contratos

Os contratos formais de dados estão versionados em:
- [policy.schema.json](contracts/schemas/policy.schema.json) — Schema JSON Draft 2020-12 da política
- [rule.schema.json](contracts/schemas/rule.schema.json) — Schema JSON Draft 2020-12 da regra RE2
- [security-alert.schema.json](contracts/schemas/security-alert.schema.json) — Schema JSON Draft 2020-12 do evento de alerta
- [c2-api.yaml](specs/001-endpoint-dlp-swg/contracts/c2-api.yaml) — Especificação OpenAPI 3.0.3 da API REST do C2
- [telegram-bot.md](specs/001-endpoint-dlp-swg/contracts/telegram-bot.md) — Formato de alertas e comandos SOC

**Regras de Precedência**:
1. `bypass_tls_domains` tem precedência máxima sobre `monitored_domains`.
2. Quando `monitored_domains` está vazia (`[]`), todo tráfego fora de `bypass_tls_domains` é inspecionado.
3. Múltiplas regras acionadas: `block` sempre prevalece sobre `alert_only` (exceto quando o `mode` global é `"alert_only"`).

---

## Arquitetura, Segurança e Contribuição

O projeto é um **Monolito Modular em Go (DDD)** com separação estrita entre o **Plano de Dados (decisão 100% local na estação)** e o **Plano de Controle (C2 centralizado + PostgreSQL + Telegram)**.

### Visão em Tempo de Execução (Data Plane vs. Control Plane)

```mermaid
flowchart LR
  subgraph Endpoint["Estacao Endpoint (cmd/agent - Data Plane 100% Local)"]
    Apps["Navegador / Apps Corporativos"] --> Intercept["Proxy MITM (Fase 1) / WinDivert PID + Fail-Open (Fase 3)"]
    Intercept -->|"bypass_tls_domains (Precedencia Maxima)"| RawTunnel["Tunel TCP Bruto (Sem Quebrar TLS)"]
    Intercept -->|"Dominio Monitorado"| TLS["Root CA + Certificados Dinamicos + Restauracao r.Body (2 MB MultiReader)"]
    TLS --> UseCase["InspectRequestUseCase"]
    PolicyCache["Cache RAM (sync.RWMutex)"] -->|"RLock()"| UseCase
    UseCase -->|"block"| Block["HTTP 403 Forbidden"]
    UseCase -->|"allow / alert_only"| Forward["Encaminha Payload Original Intacto"]
    UseCase -->|"Alerta Mascarado (4 chars + *)"| MemChan["chan Non-Blocking (RAM)"]
    MemChan --> Spool["bbolt Store-and-Forward (DELETE pos-202)"]
    Sync["SyncPolicy Loop"] -->|"Lock() atomico + policy_cache"| PolicyCache
  end

  RawTunnel --> Internet["Internet / Destinos Web"]
  Forward --> Internet

  subgraph ControlPlane["Plano de Controle Centralizado (cmd/c2)"]
    API["API REST (/api/v1/* + Bearer Agent/Admin)"]
    C2Cache["Cache Write-Through RAM (ETag / 304)"]
    PG[("PostgreSQL (alerts idempotente + historico policies)")]
    TG["Bot Telegram SOC (Alertas + Comandos allowlist chat_id)"]

    API <--> C2Cache
    C2Cache <--> PG
    API -->|"POST /alerts (novo ID)"| PG
    API -->|"Notificacao Assincrona"| TG
    TG -->|"Comandos SOC"| C2Cache
  end

  Sync -->|"GET /api/v1/policy (If-None-Match)"| API
  Spool -->|"POST /api/v1/alerts -> 202 Accepted"| API
```

### Camadas DDD e Regra de Dependência

```mermaid
flowchart LR
  CmdAgent["cmd/agent (Bootstrap & WinSvc)"] --> App["internal/application (Casos de Uso)"]
  CmdC2["cmd/c2 (API & Telegram)"] --> App
  App --> Domain["internal/domain (Nucleo Puro - Zero Deps Externas)"]
  Infra["internal/infrastructure (Proxy, Cache, bbolt, Postgres, c2api, Telegram)"] -->|"Implementa Portas"| Domain
  Infra -->|"Invoca Casos de Uso"| App
```

### Portões de Qualidade e Fluxo Git

Antes de qualquer commit, execute a esteira local-first (incluindo integração opcional contra PostgreSQL real com `TEST_DATABASE_URL`):

```bash
./scripts/ci-local.sh
```

- **Branches**: nunca commitar direto na `main`; usar branches focadas em *kebab-case* (`feat/<slug>`, `fix/<slug>`).
- **Commits**: seguir obrigatoriamente **Conventional Commits v1.0.0**.
