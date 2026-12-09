<div align="center">

![Oni — Endpoint DLP & Local SWG](docs/assets/oni-banner.png)

**Blueprint Técnico — Endpoint DLP & Local Secure Web Gateway (SWG) em Go puro (`CGO_ENABLED=0`) com inspeção TLS local, interceptação transparente WinDivert, fila offline `bbolt` e Plano de Controle `cmd/c2`.**

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-8B5CF6?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![CGO](https://img.shields.io/badge/CGO-0%20Pure%20Go-07060B?style=for-the-badge&labelColor=8B5CF6)](#compila%C3%A7%C3%A3o-e-execu%C3%A7%C3%A3o)
[![Architecture](https://img.shields.io/badge/DDD-Strict%20Boundaries-C084FC?style=for-the-badge&labelColor=07060B)](#arquitetura-ddd-e-fluxo-em-tempo-de-execu%C3%A7%C3%A3o)
[![Blueprint](https://img.shields.io/badge/Mode-Cyber%20Ops%20Blueprint-FFFFFF?style=for-the-badge&labelColor=8B5CF6)](#ficha-t%C3%A9cnica-da-plataforma)

[Ficha Técnica](#ficha-t%C3%A9cnica-da-plataforma) •
[Modos de Interceptação](#modos-de-intercepta%C3%A7%C3%A3o-comparativo) •
[Telemetria ao Vivo](#telemetria--inspe%C3%A7%C3%A3o-em-tempo-real) •
[Arquitetura DDD](#arquitetura-ddd-e-fluxo-em-tempo-de-execu%C3%A7%C3%A3o) •
[Operação & Flags](#opera%C3%A7%C3%A3o-e-flags) •
[Contratos & CI](#contratos-e-port%C3%B5es-de-qualidade)

</div>

---

## Ficha Técnica da Plataforma

| Componente | Papel no Sistema | Stack / Contrato |
|------------|------------------|------------------|
| **`cmd/agent`** (`oni-agent`) | Data Plane local na estação (decisão 100% em RAM) | Go puro (`CGO_ENABLED=0`), `sync.RWMutex`, RE2 pré-compiladas, Root CA dinâmica |
| **Motor MITM (`proxy`)** | Inspeção HTTP/HTTPS, restauração de `r.Body` (até `2 MB` via `io.MultiReader`) e `403` adaptativo | `net/http` + `bufio` + `crypto/tls` + negociação `Accept` (HTML/texto) |
| **Driver Transparente (`windivert`)** | DNAT/SNAT portas `80`/`443` no Windows sem proxy no navegador | `WinDivert.dll` via `windows.NewLazyDLL`, `LAYER_FLOW` (PID guard) + Fail-Open |
| **Outbox Offline (`storage`)** | Persistência resiliente de alertas e cache da última política válida | `go.etcd.io/bbolt` FIFO *store-and-forward* (`DELETE` pós-`202 Accepted`) |
| **`cmd/c2`** (`oni-c2`) | Control Plane centralizado, API REST, Console Web e Bot Telegram | PostgreSQL 16 (`pgx/v5`), cache write-through `ETag`/`304`, SPA `//go:embed` |

---

## Modos de Interceptação (Comparativo)

| Critério | Proxy Explícito (`--listen 127.0.0.1:8080`) | Transparente WinDivert (`--transparent`) |
|----------|---------------------------------------------|------------------------------------------|
| **Configuração no SO/Navegador** | Exige configurar proxy (`HTTP_PROXY` / WinINET) | Zero configuração no navegador ou CLI |
| **Portas Cobertas** | Qualquer porta enviada via HTTP ou `CONNECT` | Portas TCP de saída `80` (HTTP) e `443` (HTTPS/SNI) |
| **Descoberta de Domínio** | Cabeçalho `Host` / alvo do método `CONNECT` | Cabeçalho `Host` (HTTP) + `PeekClientHelloSNI` (TLS) + `NATTable` |
| **Prevenção de Loop** | `Transport.Proxy = nil` | Camada `WINDIVERT_LAYER_FLOW` ignora `os.Getpid()` (`IsSelfFlow`) |
| **Tráfego Não-TLS na 443** | Tunelado pelo `CONNECT` quando fora de inspeção | Detectado antes do handshake e tunelado bruto sem corromper bytes |
| **Privilégios & SO** | Usuário comum (Linux / macOS / Windows) | Windows como **Administrador** + `WinDivert.dll` / `WinDivert64.sys` |
| **Fail-Open** | Encerrar o agente fecha o socket local | Encerramento ou crash fecha handles WFP e restaura rede direta (`< 3s`) |

---

## Telemetria & Inspeção em Tempo Real

<div align="center">

![Telemetria ao vivo do Oni no Data Plane](docs/assets/oni-demo.gif)

</div>

### Matriz de Decisão do Data Plane

| Ação / Decisão | Precedência | Efeito na Requisição | Efeito no Control Plane / Telemetria |
|----------------|-------------|----------------------|----------------------------|
| **`bypass_tls_domains`** | **1 (Máxima)** | Túnel TCP bruto sem terminar TLS (preserva certificado original e *pinning*) | Nenhum payload inspecionado |
| **`block`** | **2** | Interrompe envio ao destino e responde **`HTTP 403 Forbidden`** (HTML tema Oni para navegadores; `text/plain` para CLI). Em modo global `alert_only`, é rebaixada para `alert_only` | Enfileira alerta mascarado + contexto sanitizado do prompt (até `max_context_bytes`, padrão `8 KB`, teto `32 KB` quando `capture_context` ativo e payload textual UTF-8) + `raw_secret` (somente para `/reveal` auditado no Control Plane); Telegram permanece estritamente mascarado |
| **`replace`** | **3** | Substitui *in-place* todas as ocorrências casadas pelo texto `replacement` da regra (URL, texto, JSON com escape e `gzip` até `2 MB`), preservando ordem original e `Content-Length`. **Continua ativa mesmo em modo global `alert_only`** | Enfileira alerta `action: "replace"` com `masked_snippet`, contexto sanitizado usando `replacement` e `raw_secret` para resposta a incidentes no Control Plane |
| **`alert_only`** | **4** | Restaura `r.Body` byte a byte (`io.MultiReader`) e encaminha íntegro ao destino | Enfileira alerta mascarado assíncrono (`202 Accepted`) |
| **`allow` / `passthrough`** | **5** | Encaminha sem alteração (`monitored_domains` vazia = inspeciona tudo fora de bypass) | Sem evento gerado |

### Comandos de Validação Ponta a Ponta

```bash
# 1. Bloqueio 403 texto puro (CLI / automação)
curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://pastebin.com/api/api_post.php \
  -d "secret=AKIAIOSFODNN7EXAMPLE"

# 2. Bloqueio 403 HTML tematizado (simulação de navegador via Accept: text/html)
curl -i -H "Accept: text/html" -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://pastebin.com/api/api_post.php \
  -d "secret=AKIAIOSFODNN7EXAMPLE"

# 3. Regra alert_only com restauração íntegra do r.Body
curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://httpbin.org/post \
  -d "pass=MinhaEmpresa@2026"

# 4. Regra replace em JSON (substituição in-place antes de sair da estação)
curl -s -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -H "Content-Type: application/json" \
  -X POST https://httpbin.org/post \
  -d '{"prompt":"Chave: exemplo-secreto-substituido"}'

# 5. Regra replace com payload comprimido em gzip
printf '{"prompt":"Token exemplo-secreto-gzip"}' | gzip | \
  curl -s -x http://127.0.0.1:8080 --cacert certs/ca.crt \
    -H "Content-Type: application/json" -H "Content-Encoding: gzip" \
    --data-binary @- https://httpbin.org/post

# 6. Bypass TLS (certificado original do destino preservado)
curl -v -x http://127.0.0.1:8080 https://update.microsoft.com

# 7. Consulta mascarada, detalhe sob demanda (contexto sanitizado) e revelação auditada no Control Plane (Admin Token)
curl -s -H "Authorization: Bearer soc-admin-token" \
  "http://127.0.0.1:9090/api/v1/alerts?action=block&limit=10"

curl -s -H "Authorization: Bearer soc-admin-token" \
  "http://127.0.0.1:9090/api/v1/alerts/<ALERT_ID>"

curl -s -X POST -H "Authorization: Bearer soc-admin-token" \
  "http://127.0.0.1:9090/api/v1/alerts/<ALERT_ID>/reveal"
```

---

## Topologia de Rede e Isolamento

<div align="center">

![Topologia de Deploy do Oni](docs/assets/oni-topology-banner.png)

</div>

| Topologia | Ligação Endpoint → Control Plane | Observações de Segurança |
|-----------|----------------------------------|--------------------------|
| **VPS / Cloud HTTPS** | Reverse proxy TLS (`Caddy`/`Nginx`/`Cloudflare Tunnel`) na frente de `oni-c2` | Obrigatório fora de VPN para proteger Bearer tokens em trânsito |
| **VPN Mesh (`Tailscale` / `WireGuard`)** | `oni-c2` acessível apenas via IP/DNS privado da malha VPN | Ideal para homelab e equipes distribuídas sem expor portas públicas |
| **LAN Corporativa** | Servidor interno + PostgreSQL isolado na rede privada do Docker | Console do Control Plane pode rodar isolado em `--web-listen 127.0.0.1:9091` |

---

## Arquitetura DDD e Fluxo em Tempo de Execução

### Runtime: Data Plane vs. Control Plane

```mermaid
flowchart LR
  subgraph Endpoint["Estacao Endpoint (cmd/agent - Data Plane 100% Local)"]
    Apps["Navegador / Apps Corporativos"] --> Intercept["Proxy MITM (Fase 1) / WinDivert PID + Fail-Open (Fase 3)"]
    Intercept -->|"bypass_tls_domains (Precedencia Maxima)"| RawTunnel["Tunel TCP Bruto (Sem Quebrar TLS)"]
    Intercept -->|"Dominio Monitorado"| TLS["Root CA + Certificados Dinamicos + Restauracao r.Body (2 MB MultiReader)"]
    TLS --> UseCase["InspectRequestUseCase"]
    PolicyCache["Cache RAM (sync.RWMutex)"] -->|"RLock()"| UseCase
    UseCase -->|"block"| Block["HTTP 403 Forbidden (HTML / Texto)"]
    UseCase -->|"replace"| Replace["Substitui in-place + Encaminha Sanitizado"]
    UseCase -->|"allow / alert_only"| Forward["Encaminha Payload Original Intacto"]
    UseCase -->|"Alerta (Mascarado + RawSecret)"| MemChan["chan Non-Blocking (RAM)"]
    MemChan --> Spool["bbolt Store-and-Forward (DELETE pos-202)"]
    Sync["SyncPolicy Loop"] -->|"Lock() atomico + policy_cache"| PolicyCache
  end

  RawTunnel --> Internet["Internet / Destinos Web"]
  Replace --> Internet
  Forward --> Internet

  subgraph ControlPlane["Plano de Controle Centralizado (cmd/c2)"]
    API["API REST (/api/v1/* + Bearer Agent/Admin)"]
    C2Cache["Cache Write-Through RAM (ETag / 304)"]
    PG[("PostgreSQL (alerts + audit_logs + policies)")]
    TG["Bot Telegram (Estritamente Mascarado + allowlist chat_id)"]

    API <--> C2Cache
    C2Cache <--> PG
    API -->|"POST /alerts (novo ID)"| PG
    API -->|"Notificacao Assincrona"| TG
    TG -->|"Comandos Control Plane"| C2Cache
  end

  Sync -->|"GET /api/v1/policy (If-None-Match)"| API
  Spool -->|"POST /api/v1/alerts -> 202 Accepted"| API
```

### Regra de Dependência DDD

```mermaid
flowchart LR
  CmdAgent["cmd/agent (Bootstrap & WinSvc)"] --> App["internal/application (Casos de Uso)"]
  CmdC2["cmd/c2 (API & Telegram)"] --> App
  App --> Domain["internal/domain (Nucleo Puro - Zero Deps Externas)"]
  Infra["internal/infrastructure (Proxy, Cache, bbolt, Postgres, c2api, Telegram)"] -->|"Implementa Portas"| Domain
  Infra -->|"Invoca Casos de Uso"| App
```

---

## Operação e Flags

### Compilação e Execução

```bash
# Build local (Linux / macOS)
CGO_ENABLED=0 go build -o bin/oni-agent ./cmd/agent
CGO_ENABLED=0 go build -o bin/oni-c2 ./cmd/c2

# Cross-compilation Linux -> Windows 64 bits (zero CGO)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/oni-agent.exe ./cmd/agent
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/oni-c2.exe ./cmd/c2
```

#### Subir Control Plane (`oni-c2` + PostgreSQL)

```bash
cp deployments/.env.example deployments/.env
# Edite POSTGRES_PASSWORD, C2_AGENT_TOKEN e C2_ADMIN_TOKEN
docker compose -f deployments/docker-compose.yml --env-file deployments/.env up -d --build
docker compose -f deployments/docker-compose.yml ps
```

#### Subir Agente (Proxy Explícito ou Transparente Windows)

```bash
# Linux / macOS / Windows (Proxy Explícito)
./bin/oni-agent --listen 127.0.0.1:8080 \
  --state-db ./data/agent-state.db \
  --c2-url http://127.0.0.1:9090 \
  --c2-token "agent-secret-token" \
  --sync-interval 15s \
  --ca-cert certs/ca.crt --ca-key certs/ca.key --gen-ca
```

```powershell
# Windows como Administrador (Transparente via WinDivert 2.2+ sem configurar proxy)
.\oni-agent.exe --transparent `
  --state-db .\data\agent-state.db `
  --policy .\policy.example.json `
  --c2-url http://<IP-C2>:9090 `
  --c2-token "<C2_AGENT_TOKEN>" `
  --ca-cert .\certs\ca.crt --ca-key .\certs\ca.key --gen-ca
```

### Flags de `oni-agent`

| Flag | Padrão | Descrição |
|------|--------|-----------|
| `--listen` | `127.0.0.1:8080` | Endereço TCP de escuta do proxy explícito |
| `--policy` | `configs/policy.example.json` | Política JSON local de bootstrap/fallback |
| `--ca-cert` | `certs/ca.crt` | Certificado público da Root CA corporativa (PEM) |
| `--ca-key` | `certs/ca.key` | Chave privada da Root CA corporativa (PEM) |
| `--max-body-bytes` | `2097152` (2 MB) | Limite de leitura de corpo (*fail-open* parcial acima disso) |
| `--gen-ca` | `false` | Gera par Root CA de desenvolvimento se os arquivos não existirem |
| `--state-db` | `data/agent-state.db` *(com Control Plane ativo)* | Banco embarcado `bbolt` (`alerts_outbox` + `policy_cache`) |
| `--c2-url` | `env ONI_C2_URL` | URL base do Control Plane (vazio = modo standalone) |
| `--c2-token` | `env C2_AGENT_TOKEN` | Bearer token do agente |
| `--sync-interval` | `60s` | Intervalo de polling condicional (`If-None-Match` → `304`) |
| `--max-pending-alerts` | `10000` | Teto de alertas retidos em disco offline |
| `--transparent` | `false` | Ativa interceptação transparente portas `80`/`443` via WinDivert |
| `--transparent-http-listen` | `0.0.0.0:18080` | Listener transparente HTTP local (porta 80) |
| `--transparent-https-listen` | `0.0.0.0:18443` | Listener transparente HTTPS/SNI local (porta 443) |
| `--service-name` | `OniDLPAgent` | Nome do Serviço do Windows registrado no SCM |
| `--log-file` | `""` *(stdout)* | Arquivo opcional de log estruturado com rotação automática (recomendado como Serviço do Windows) |
| `--log-max-bytes` | `10485760` *(10 MB)* | Tamanho máximo de `--log-file` antes de rotacionar |
| `--log-max-backups` | `3` | Quantidade máxima de arquivos históricos rotacionados (`.1`..`.3`) |

### Serviço do Windows (`OniDLPAgent`), Identidade AD e Provisionamento

- **Ciclo de Vida SCM (`internal/infrastructure/winsvc`)**: no startup, `svc.IsWindowsService()` detecta automaticamente se o processo foi iniciado pelo *Service Control Manager* (rodando como `LocalSystem`) ou em terminal interativo. Comandos `Stop`/`Shutdown` cancelam o `context.Context` e acionam o fechamento prioritário do WinDivert (**Fail-Open**).
- **Identidade Corporativa (`internal/infrastructure/identity`)**: em Windows (`//go:build windows`), o `SystemResolver` consulta a sessão interativa de console ativa via `kernel32.dll` (`WTSGetActiveConsoleSessionId`) + `wtsapi32.dll` (`WTSQuerySessionInformationW` + `WTSFreeMemory`) com cache curto (`5s`, `sync.RWMutex`), reportando `DOMÍNIO\usuário` nos alertas em vez de `NT AUTHORITY\SYSTEM` (com fallback automático para `SYSTEM` sem sessão de console ativa).
- **Logs Rotacionados (`--log-file`)**: no modo Serviço do Windows, os logs estruturados são gravados em `%ProgramData%\Oni\logs\oni-agent.log` com rotação automática por tamanho (`10 MB` por arquivo, mantendo até `3` backups rotacionados).
- **Provisionamento Seguro (`scripts/windows/`)**:
  - `install.ps1`: instala a Root CA de forma idempotente em `Cert:\LocalMachine\Root`, copia binários/WinDivert para `C:\Program Files\Oni` e dados/certificados para `C:\ProgramData\Oni` com ACLs restritas (`*S-1-5-18` + `*S-1-5-32-544`), grava `C2_AGENT_TOKEN` exclusivamente na chave protegida `Environment` do serviço no Registro (nunca em `binPath`), aplica SDDL que impede parada por usuários padrão e configura reinício automático escalonado em falhas (`5s`/`10s`/`30s`, incluindo código de saída não-zero).
  - `uninstall.ps1`: executa parada graciosa (Fail-Open), remove o serviço do SCM, pergunta interativamente se deseja remover a Root CA (e aceita `-RemoveRootCA` ou `-KeepRootCA` para execuções automatizadas não-interativas) e limpa binários/dados.

```powershell
# Instalação como Administrador no Windows (modo transparente + C2)
.\scripts\windows\install.ps1 `
  -BinaryPath .\bin\oni-agent.exe `
  -CACertPath .\certs\ca.crt `
  -CAKeyPath .\certs\ca.key `
  -PolicyPath .\configs\policy.example.json `
  -WinDivertDir .\bin `
  -C2Url "https://c2.corp.local" `
  -C2Token "<C2_AGENT_TOKEN>"

# Verificar estado e remoção limpa
Get-Service OniDLPAgent
.\scripts\windows\uninstall.ps1 -RemoveRootCA
```

### Flags de `oni-c2`

| Flag / Env | Padrão | Descrição |
|------------|--------|-----------|
| `--listen` / `C2_LISTEN` | `:9090` | Porta HTTP da API REST `/api/v1/*` e `/healthz` |
| `--database-url` / `DATABASE_URL` | — | String de conexão PostgreSQL 16+ |
| `--agent-token` / `C2_AGENT_TOKEN` | — | Bearer token dos agentes (`GET /policy`, `POST /alerts`) |
| `--admin-token` / `C2_ADMIN_TOKEN` | — | Bearer token administrativo do Control Plane (`PUT /policy`, `GET /alerts`) |
| `--bootstrap-policy` / `C2_BOOTSTRAP_POLICY` | `configs/policy.example.json` | Política inicial quando o banco está vazio |
| `--telegram-token` / `TELEGRAM_BOT_TOKEN` | — | Token do Bot Telegram (opcional) |
| `--telegram-chat-ids` / `TELEGRAM_ALLOWED_CHAT_IDS` | — | Allowlist de `chat_id`s separados por vírgula |
| `--web-ui` / `C2_WEB_UI` | `true` | Habilita/desabilita a interface web do Control Plane |
| `--web-listen` / `C2_WEB_LISTEN` | `""` | Endereço dedicado exclusivo da interface web (ex.: `127.0.0.1:9091`) |
| `--healthcheck` | `false` | Sonda em `/healthz` para contêineres *distroless* |

### Console Web do Control Plane & Bot Telegram

- **Console Web do Control Plane (`internal/infrastructure/c2web`)**: entregue embutido no binário (`//go:embed`) com CSP restritiva (`script-src 'self'`, `style-src 'self'`), sessão restrita à aba (`C2_ADMIN_TOKEN`), listagem leve de alertas (`has_context`, `context_truncated`, sem `raw_secret` nem `sanitized_context`), carregamento sob demanda via `GET /api/v1/alerts/{id}` com extração limpa de prompt no servidor (`domain.SitePromptParser` com URL obrigatória — parser específico para `chatgpt.com` / `chat.openai.com` + extrator `generic` + fallback automático ao payload bruto sanitizado em eventos de telemetria/NDJSON/truncados) e botão **Ver bruto** exclusivo do painel (alternância instantânea e segura via `.textContent`), ação **Revelar / Copiar** auditada (`POST /api/v1/alerts/{id}/reveal`), exportação auditada (CSV anti-*formula injection* e JSON via `GET /api/v1/alerts/export` com `sanitized_context`), editor de política com controles `capture_context` (padrão `true`) e `max_context_bytes` (`256..32768`, padrão `8192`) + regras `replace` + simulador local, controle de concorrência via `ETag`, diff pré-publicação e modal de **Configurações** com alternância instantânea de tema (**Oni Purple Ops** / **Corporativo Clássico**) persistida localmente no navegador (`oni_cp_theme`).
- **Logs de Auditoria (`audit_logs`) & Persistência**: todas as ações administrativas sensíveis (`reveal_secret`, `export_alerts`, `publish_policy`) gravam registro imutável no PostgreSQL (migrations `002_replace_cleartext_audit.sql` e `003_alert_prompt_context.sql`) com comportamento *fail-closed* para revelação e exportação; credenciais capturadas, contexto completo do prompt e tokens Bearer jamais são gravados em logs técnicos ou enviados ao Telegram (mantido estritamente mascarado).
- **Comandos Telegram (`TELEGRAM_ALLOWED_CHAT_IDS`)**: `/status`, `/policy`, `/mode <block|alert_only>`, `/add_domain <dominio>`, `/remove_domain <dominio>`, `/add_rule <id> <block|alert_only> <regex>`, `/remove_rule <id>`.

---

## Contratos e Portões de Qualidade

- [policy.schema.json](contracts/schemas/policy.schema.json) — Schema JSON Draft 2020-12 da política (`capture_context`, `max_context_bytes`)
- [rule.schema.json](contracts/schemas/rule.schema.json) — Schema JSON Draft 2020-12 da regra RE2 (`block`, `replace`, `alert_only`)
- [security-alert.schema.json](contracts/schemas/security-alert.schema.json) — Schema JSON Draft 2020-12 do evento de alerta (`masked_snippet`, `raw_secret`, `sanitized_context` e `context_truncated` opcionais)
- [control-plane-api.yaml](specs/005-panel-prompt-parsing/contracts/control-plane-api.yaml) — OpenAPI 3.0.3 da extensão de `GET /api/v1/alerts/{id}` (`parsed_prompt`, `parse_mode`, `parser_name`, `sanitized_context`)
- [prompt-parser-interface.md](specs/005-panel-prompt-parsing/contracts/prompt-parser-interface.md) — Contrato padrão extensível `SitePromptParser` (URL obrigatória) para adicionar novos sites no Painel
- [telegram-bot.md](specs/001-endpoint-dlp-swg/contracts/telegram-bot.md) — Formato de alertas e comandos SOC

```bash
# Esteira completa obrigatória: gofmt, go vet, auditoria DDD, go test -race e builds Linux/Windows
./scripts/ci-local.sh
```

- **Branches**: nunca commitar direto na `main`; usar branches focadas em *kebab-case* (`feat/<slug>`, `fix/<slug>`).
- **Commits**: seguir obrigatoriamente **Conventional Commits v1.0.0**.
