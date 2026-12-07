<div align="center">

![Oni — Endpoint DLP & Local SWG](docs/assets/oni-banner.png)

**Proteção de saída web em Go puro: decisão 100% local, inspeção TLS seletiva, fila offline `bbolt` e Plano de Controle centralizado.**

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-8B5CF6?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![CGO](https://img.shields.io/badge/CGO-0%20(Pure%20Go)-111118?style=flat-square&labelColor=07060B&color=8B5CF6)](#instala%C3%A7%C3%A3o)
[![Architecture](https://img.shields.io/badge/Architecture-DDD%20Modular-C084FC?style=flat-square&labelColor=111118)](#arquitetura-e-refer%C3%AAncias)
[![Theme](https://img.shields.io/badge/Theme-Purple%20Editorial-FFFFFF?style=flat-square&labelColor=8B5CF6)](#oni-em-a%C3%A7%C3%A3o)
[![Tests](https://img.shields.io/badge/Tests-Race%20%2B%20E2E-8B5CF6?style=flat-square&labelColor=07060B)](#port%C3%B5es-de-qualidade)

[Oni em Ação](#oni-em-a%C3%A7%C3%A3o) •
[Destaques](#por-que-oni) •
[Quick Start](#quick-start-em-2-passos) •
[Topologia](#topologia-de-deploy) •
[Referências Técnicas](#arquitetura-e-refer%C3%AAncias)

</div>

---

## Oni em Ação

<div align="center">

![Demo animada do Oni bloqueando exfiltração e preservando bypass TLS](docs/assets/oni-demo.gif)

</div>

- **`BLOCK 403`**: bloqueia vazamentos na borda da estação antes do envio externo, devolvendo página HTML temática para navegadores ou texto enxuto para CLIs.
- **`ALERT_ONLY`**: preserva 100% do `r.Body` byte a byte via `io.MultiReader` e despacha alerta mascarado (`4` primeiros caracteres + `*`) sem travar a navegação.
- **`BYPASS TLS`**: domínios em `bypass_tls_domains` (como bancos ou apps com *Certificate Pinning*) são tunelados sem quebra de TLS.

---

## Por que Oni?

| Pilar | O que entrega na prática |
|-------|--------------------------|
| **Data Plane 100% Local** | Regexes RE2 pré-compiladas em cache `sync.RWMutex`: nenhuma chamada síncrona ao C2 durante a navegação. |
| **Zero Proxy Config (WinDivert)** | No Windows (`--transparent`), captura portas `80`/`443` via SNI com prevenção de loop por PID e *Fail-Open* imediato. |
| **Resiliência Offline (`bbolt`)** | Canal não-bloqueante em RAM + fila FIFO persistente em disco com entrega `store-and-forward` pós-`202 Accepted`. |
| **Controle Centralizado (`cmd/c2`)** | PostgreSQL, cache write-through com `ETag`/`304`, Console Web SOC embutido (`//go:embed`) e Bot Telegram. |

> **Nota de compatibilidade**: A identidade visual da plataforma é **Oni**; o módulo Go (`github.com/Fet0b/anjo`), os binários (`anjo-agent`, `anjo-c2`) e as variáveis de ambiente (`ANJO_C2_URL`, `C2_*`) foram preservados para manter compatibilidade com scripts e deploys existentes.

---

## Quick Start em 2 Passos

### 1. Suba o Plano de Controle (`anjo-c2` + PostgreSQL)

```bash
cp deployments/.env.example deployments/.env
# Defina POSTGRES_PASSWORD, C2_AGENT_TOKEN e C2_ADMIN_TOKEN em deployments/.env

docker compose -f deployments/docker-compose.yml --env-file deployments/.env up -d --build
```

### 2. Compile e inicie o Agente (`anjo-agent`)

```bash
CGO_ENABLED=0 go build -o bin/anjo-agent ./cmd/agent

./bin/anjo-agent --listen 127.0.0.1:8080 \
  --state-db ./data/agent-state.db \
  --c2-url http://127.0.0.1:9090 \
  --c2-token "agent-secret-token" \
  --sync-interval 15s \
  --ca-cert certs/ca.crt \
  --ca-key certs/ca.key \
  --gen-ca
```

```bash
# Validar bloqueio 403 (CLI vs. navegador), alert_only e bypass TLS
curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://pastebin.com/api/api_post.php -d "secret=AKIAIOSFODNN7EXAMPLE"

curl -i -H "Accept: text/html" -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://pastebin.com/api/api_post.php -d "secret=AKIAIOSFODNN7EXAMPLE"

curl -v -x http://127.0.0.1:8080 https://update.microsoft.com
```

---

## Topologia de Deploy

<div align="center">

![Topologia de Deploy do Oni](docs/assets/oni-topology-banner.png)

</div>

A estação (**Data Plane**) inicia apenas conexões de saída para o servidor central (**Control Plane**), funcionando normalmente em **VPS com HTTPS**, **VPN Mesh (Tailscale/WireGuard)** ou **LAN Corporativa**, mesmo quando desconectada.

---

## Arquitetura e Referências

<details>
<summary><strong>Arquitetura em Tempo de Execução e Camadas DDD (Mermaid)</strong></summary>

<br>

```mermaid
flowchart LR
  subgraph Endpoint["Estacao Endpoint (cmd/agent - Data Plane 100% Local)"]
    Apps["Navegador / Apps Corporativos"] --> Intercept["Proxy MITM (Fase 1) / WinDivert PID + Fail-Open (Fase 3)"]
    Intercept -->|"bypass_tls_domains (Precedencia Maxima)"| RawTunnel["Tunel TCP Bruto (Sem Quebrar TLS)"]
    Intercept -->|"Dominio Monitorado"| TLS["Root CA + Certificados Dinamicos + Restauracao r.Body (2 MB MultiReader)"]
    TLS --> UseCase["InspectRequestUseCase"]
    PolicyCache["Cache RAM (sync.RWMutex)"] -->|"RLock()"| UseCase
    UseCase -->|"block"| Block["HTTP 403 Forbidden (HTML / Texto)"]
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

```mermaid
flowchart LR
  CmdAgent["cmd/agent (Bootstrap & WinSvc)"] --> App["internal/application (Casos de Uso)"]
  CmdC2["cmd/c2 (API & Telegram)"] --> App
  App --> Domain["internal/domain (Nucleo Puro - Zero Deps Externas)"]
  Infra["internal/infrastructure (Proxy, Cache, bbolt, Postgres, c2api, Telegram)"] -->|"Implementa Portas"| Domain
  Infra -->|"Invoca Casos de Uso"| App
```

</details>

<details>
<summary><strong>Instalação & Cross-Compilation (Linux, macOS e Windows)</strong></summary>

<br>

```bash
# Build local (Linux / macOS)
CGO_ENABLED=0 go build -o bin/anjo-agent ./cmd/agent
CGO_ENABLED=0 go build -o bin/anjo-c2 ./cmd/c2

# Cross-compilation para Windows 64 bits (sem CGO)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-agent.exe ./cmd/agent
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-c2.exe ./cmd/c2
```

</details>

<details>
<summary><strong>Modo Transparente no Windows (WinDivert — Sem Configurar Proxy)</strong></summary>

<br>

- **Requisitos**: executar como **Administrador** com `WinDivert.dll` e `WinDivert64.sys` (WinDivert 2.2+) ao lado de `anjo-agent.exe` e a Root CA (`ca.crt`) instalada em `Cert:\LocalMachine\Root`.
- **Prevenção de Loop por PID**: a camada `WINDIVERT_LAYER_FLOW` ignora 100% do tráfego originado pelo `os.Getpid()` do próprio agente.
- **Fail-Open**: encerramento (`Ctrl+C`) ou queda abrupta fecha os handles WinDivert e restaura o tráfego direto em menos de 3s.

```powershell
.\anjo-agent.exe --transparent `
  --state-db .\data\agent-state.db `
  --policy .\policy.example.json `
  --c2-url http://<IP-C2>:9090 `
  --c2-token "<C2_AGENT_TOKEN>" `
  --ca-cert .\certs\ca.crt --ca-key .\certs\ca.key --gen-ca
```

</details>

<details>
<summary><strong>Flags Completas do Agente (<code>anjo-agent</code>) e do C2 (<code>anjo-c2</code>)</strong></summary>

<br>

#### `anjo-agent`

| Flag | Padrão | Descrição |
|------|--------|-----------|
| `--listen` | `127.0.0.1:8080` | Endereço TCP de escuta do proxy explícito |
| `--policy` | `configs/policy.example.json` | Política JSON local de bootstrap/fallback |
| `--ca-cert` / `--ca-key` | `certs/ca.crt` / `certs/ca.key` | Certificado público e chave privada da Root CA |
| `--max-body-bytes` | `2097152` (2 MB) | Limite de inspeção do corpo (*fail-open* parcial acima disso) |
| `--gen-ca` | `false` | Gera Root CA de desenvolvimento se os arquivos não existirem |
| `--state-db` | `data/agent-state.db` | Banco local `bbolt` (`alerts_outbox` + `policy_cache`) |
| `--c2-url` / `--c2-token` | `ANJO_C2_URL` / `C2_AGENT_TOKEN` | URL base e Bearer token do agente |
| `--sync-interval` | `60s` | Polling condicional (`If-None-Match` → `304`) |
| `--max-pending-alerts` | `10000` | Teto de alertas retidos em disco offline |
| `--transparent` | `false` | Interceptação transparente portas `80`/`443` via WinDivert |
| `--transparent-http-listen` | `0.0.0.0:18080` | Listener transparente HTTP local |
| `--transparent-https-listen` | `0.0.0.0:18443` | Listener transparente HTTPS/SNI local |

#### `anjo-c2`

| Flag / Env | Padrão | Descrição |
|------------|--------|-----------|
| `--listen` / `C2_LISTEN` | `:9090` | Porta HTTP da API REST `/api/v1/*` e `/healthz` |
| `--database-url` / `DATABASE_URL` | — | String de conexão PostgreSQL 16+ |
| `--agent-token` / `C2_AGENT_TOKEN` | — | Bearer token dos agentes (`GET /policy`, `POST /alerts`) |
| `--admin-token` / `C2_ADMIN_TOKEN` | — | Bearer token administrativo SOC (`PUT /policy`, `GET /alerts`) |
| `--bootstrap-policy` / `C2_BOOTSTRAP_POLICY` | `configs/policy.example.json` | Política inicial se o banco estiver vazio |
| `--telegram-token` / `TELEGRAM_BOT_TOKEN` | — | Token do Bot Telegram (opcional) |
| `--telegram-chat-ids` / `TELEGRAM_ALLOWED_CHAT_IDS` | — | Allowlist de `chat_id`s autorizados |
| `--web-ui` / `C2_WEB_UI` | `true` | Habilita/desabilita o Console Web SOC |
| `--web-listen` / `C2_WEB_LISTEN` | `""` | Endereço exclusivo do Console SOC (ex.: `127.0.0.1:9091`) |
| `--healthcheck` | `false` | Sonda local em `/healthz` para contêineres *distroless* |

</details>

<details>
<summary><strong>Console Web SOC, Bot Telegram & Lab Proxmox</strong></summary>

<br>

- **Console Web SOC**: acesse `http://127.0.0.1:9090/` (ou `--web-listen 127.0.0.1:9091`) e autentique com `C2_ADMIN_TOKEN`. Inclui filtros de alertas, exportação segura CSV/JSON, editor visual com simulador local RE2, detecção de conflito via `ETag` e diff pré-publicação.
- **Comandos Telegram (Allowlist `TELEGRAM_ALLOWED_CHAT_IDS`)**:
  - `/status` • `/policy` • `/mode <block|alert_only>`
  - `/add_domain <dominio>` / `/remove_domain <dominio>`
  - `/add_rule <id> <block|alert_only> <regex>` / `/remove_rule <id>`
- **Lab Real (Proxmox + VM Windows)**: suba o `docker-compose.yml` na VM Linux, compile `anjo-agent.exe` com `GOOS=windows GOARCH=amd64`, importe `ca.crt` em `Cert:\LocalMachine\Root` e aponte `--c2-url` para o IP da VM Linux.

</details>

<details>
<summary><strong>Contratos Formais e Precedência de Políticas</strong></summary>

<br>

1. [policy.schema.json](contracts/schemas/policy.schema.json) — Schema JSON Draft 2020-12 da política
2. [rule.schema.json](contracts/schemas/rule.schema.json) — Schema JSON Draft 2020-12 da regra RE2
3. [security-alert.schema.json](contracts/schemas/security-alert.schema.json) — Schema JSON Draft 2020-12 do evento de alerta
4. [c2-api.yaml](specs/001-endpoint-dlp-swg/contracts/c2-api.yaml) — OpenAPI 3.0.3 da API REST do C2
5. [telegram-bot.md](specs/001-endpoint-dlp-swg/contracts/telegram-bot.md) — Formato de alertas e comandos SOC

**Precedência**: `bypass_tls_domains` vence sempre → `monitored_domains` vazia inspeciona tudo fora de bypass → `block` prevalece sobre `alert_only` (exceto quando `mode` global é `alert_only`).

</details>

---

## Portões de Qualidade

```bash
./scripts/ci-local.sh
```

- **Branches**: usar branches em *kebab-case* (`feat/<slug>`, `fix/<slug>`), sem commits diretos na `main`.
- **Commits**: seguir obrigatoriamente **Conventional Commits v1.0.0**.
