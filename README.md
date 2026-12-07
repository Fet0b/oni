<div align="center">

![Oni — Endpoint DLP & Local SWG](docs/assets/oni-banner.png)

**Oni — Agente Endpoint DLP e Local Secure Web Gateway (SWG) em Go puro com decisão 100% local, inspeção TLS autorizada, fila offline transacional (`bbolt`) e Plano de Controle centralizado.**

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-10B981?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![CGO](https://img.shields.io/badge/CGO-0%20(Pure%20Go)-059669?style=flat-square)](#instala%C3%A7%C3%A3o)
[![Architecture](https://img.shields.io/badge/Architecture-DDD%20Modular-10B981?style=flat-square)](#arquitetura-seguran%C3%A7a-e-contribui%C3%A7%C3%A3o)
[![Status](https://img.shields.io/badge/Status-Fase%203%20Conclu%C3%ADda-F59E0B?style=flat-square)](#o-que-%C3%A9-o-oni)
[![Tests](https://img.shields.io/badge/Tests-Race%20%2B%20E2E-F59E0B?style=flat-square)](#port%C3%B5es-de-qualidade-e-fluxo-git)

[O que é o Oni?](#o-que-%C3%A9-o-oni) •
[Quick Start](#demo--quick-start) •
[Deploy e Topologia](#deploy-e-topologia-de-rede) •
[Uso e Comandos](#uso-e-comandos) •
[Contratos](#configura%C3%A7%C3%A3o-pol%C3%ADticas-e-contratos) •
[Arquitetura](#arquitetura-seguran%C3%A7a-e-contribui%C3%A7%C3%A3o)

</div>

---

> **Status Atual**: **Fase 3 concluída** — Core DDD + Proxy HTTP/HTTPS MITM explícito (`127.0.0.1:8080`) + Interceptação Transparente Windows via WinDivert (`--transparent`, portas `80`/`443` por SNI, prevenção de loop por PID e Fail-Open) + Plano de Controle `cmd/c2` (Docker/PostgreSQL + cache `ETag`/`304` + Bot Telegram + Console SOC Terminal/Cyber Ops) + Fila offline `bbolt`.
>
> **Nota de compatibilidade**: A identidade visual da plataforma agora é **Oni**, mantendo o módulo Go (`github.com/Fet0b/anjo`), os binários (`anjo-agent`, `anjo-c2`) e as variáveis de ambiente (`ANJO_C2_URL`, `C2_*`) preservados para compatibilidade retroativa com scripts e ambientes existentes.

---

## O que é o Oni?

Assim como ferramentas de detecção de segredos inspecionam repositórios antes do vazamento, o **Oni** protege a estação de trabalho na saída web (HTTP/HTTPS), interceptando credenciais, chaves privadas e padrões corporativos sensíveis em tempo real:

- **Interceptação & Bypass TLS**: Proxy MITM local com assinatura dinâmica de certificados via Root CA própria, preservando integralmente domínios em `bypass_tls_domains` (ex.: bancos e apps com *Certificate Pinning*) sem quebrar TLS.
- **Inspeção Local de Alta Velocidade**: Avalia URL completa, cabeçalhos e corpo (até `2 MB` configuráveis) contra expressões regulares RE2 pré-compiladas em cache `sync.RWMutex`, sem nenhuma chamada de rede síncrona durante a navegação.
- **Bloqueio & Integridade de Stream**: Retorna `403 Forbidden` imediato quando uma regra `block` é acionada; em fluxos permitidos ou `alert_only`, restaura 100% do `r.Body` via `io.MultiReader` entregando o payload original byte a byte ao destino.
- **Resiliência Offline & Telemetria SOC**: Fila em dois estágios no agente (canal RAM não-bloqueante + banco embarcado `bbolt` FIFO *store-and-forward* com `DELETE` imediato pós-`202 Accepted`), sincronização condicional (`304 Not Modified`), persistência idempotente no PostgreSQL e alertas mascarados no Telegram (`4` primeiros caracteres visíveis + `*`).

---

## Demo / Quick Start

### 1. Subir PostgreSQL + Plano de Controle (C2) com Docker Compose

```bash
# 1. Criar arquivo de ambiente a partir do modelo (deployments/.env é ignorado pelo Git)
cp deployments/.env.example deployments/.env
# Edite POSTGRES_PASSWORD (URL-safe), C2_AGENT_TOKEN e C2_ADMIN_TOKEN em deployments/.env

# 2. Construir e subir PostgreSQL 16 (isolado na rede interna) + anjo-c2 (non-root)
docker compose -f deployments/docker-compose.yml --env-file deployments/.env up -d --build
docker compose -f deployments/docker-compose.yml ps
```

*(Opcional para desenvolvimento local com `anjo-c2` rodando fora do Docker: use o override `-f deployments/docker-compose.dev.yml` para publicar `127.0.0.1:5432:5432`, rode `./scripts/ci-local.sh` e execute `./bin/anjo-c2 --listen :9090 --bootstrap-policy configs/policy.example.json`.)*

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

![Topologia de Deploy do Oni](docs/assets/oni-topology-banner.png)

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

### Lab Real: Proxmox (VM Ubuntu + Docker) ↔ VM Windows

Para validar o sistema distribuído em rede real (ex.: C2 rodando em contêiner numa VM Ubuntu no Proxmox e agente rodando em uma VM Windows):

1. **Na VM Ubuntu (Servidor C2)**:
   ```bash
   git clone -b feat/phase2-c2-telemetry git@github.com:Fet0b/anjo.git
   cd anjo
   cp deployments/.env.example deployments/.env
   # Defina POSTGRES_PASSWORD, C2_AGENT_TOKEN e C2_ADMIN_TOKEN em deployments/.env
   docker compose -f deployments/docker-compose.yml --env-file deployments/.env up -d --build

   # Verificar saúde e isolamento (porta 5432 não é publicada externamente)
   curl -s http://127.0.0.1:9090/healthz
   docker compose -f deployments/docker-compose.yml port postgres 5432 || echo "PostgreSQL isolado"
   ```
2. **Gerar o executável Windows (na máquina de build)**:
   ```bash
   CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-agent.exe ./cmd/agent
   ```
3. **Na VM Windows (Estação de Trabalho — PowerShell)**:
   Copie `anjo-agent.exe` e `configs/policy.example.json` para `C:\anjo\` e inicie o agente apontando para o IP da VM Ubuntu:
   ```powershell
   cd C:\anjo
   .\anjo-agent.exe --listen 127.0.0.1:8080 --state-db .\data\agent-state.db `
     --policy .\policy.example.json --c2-url http://<IP-VM-UBUNTU>:9090 `
     --c2-token "<C2_AGENT_TOKEN>" --sync-interval 15s `
     --ca-cert .\certs\ca.crt --ca-key .\certs\ca.key --gen-ca
   ```
   *(Para testar no navegador Chrome/Edge, importe `.\certs\ca.crt` como Administrador: `Import-Certificate -FilePath .\certs\ca.crt -CertStoreLocation Cert:\LocalMachine\Root` e configure o proxy do Windows para `127.0.0.1:8080`.)*
4. **Validar bloqueio, alerta mascarado e fila offline `bbolt` (outro PowerShell)**:
   ```powershell
   curl.exe -i -x http://127.0.0.1:8080 --cacert .\certs\ca.crt `
     -X POST https://pastebin.com/api/api_post.php -d "secret=AKIAIOSFODNN7EXAMPLE"

   curl.exe -s -H "Authorization: Bearer <C2_ADMIN_TOKEN>" `
     "http://<IP-VM-UBUNTU>:9090/api/v1/alerts?action=block&limit=5"
   ```
   *(Para testar tolerância a quedas, rode `docker compose -f deployments/docker-compose.yml stop anjo-c2` na VM Ubuntu, repita o `curl.exe` de bloqueio e depois rode `start anjo-c2`: o agente continua bloqueando localmente e drena o alerta pendente do `bbolt` ao retornar.)*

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
| `--transparent` | `false` | Ativa interceptação transparente portas `80`/`443` via WinDivert (Windows, requer Admin) |
| `--transparent-http-listen` | `0.0.0.0:18080` | Listener transparente HTTP local (destino do DNAT da porta 80) |
| `--transparent-https-listen` | `0.0.0.0:18443` | Listener transparente HTTPS/SNI local (destino do DNAT da porta 443) |

### Modo Transparente no Windows (WinDivert — Fase 3)

Sem configurar proxy no navegador ou no sistema operacional, o agente captura pacotes TCP de saída nas portas `80` e `443` usando `WinDivert.dll` (carregada dinamicamente via `NewLazyDLL`, zero CGO):

- **Requisitos**: executar como **Administrador** com `WinDivert.dll` e `WinDivert64.sys` (WinDivert 2.2+) no mesmo diretório de `anjo-agent.exe` e a Root CA (`ca.crt`) instalada em `Cert:\LocalMachine\Root`.
- **Prevenção de Loop por PID**: a camada `WINDIVERT_LAYER_FLOW` mapeia `(IP/porta local/remota) → PID` e ignora 100% do tráfego originado pelo `os.Getpid()` do próprio agente (conexões upstream, sync com C2 e Telegram).
- **Garantia de Fail-Open**: em encerramento (`Ctrl+C`) ou queda abrupta (`Stop-Process -Name anjo-agent -Force`), o fechamento dos handles WinDivert restaura imediatamente (< 3s) a conectividade direta da estação.

```powershell
# PowerShell como Administrador (sem proxy configurado no Windows)
.\anjo-agent.exe --transparent `
  --state-db .\data\agent-state.db `
  --policy .\policy.example.json `
  --c2-url http://<IP-VM-UBUNTU>:9090 `
  --c2-token "<C2_AGENT_TOKEN>" `
  --ca-cert .\certs\ca.crt --ca-key .\certs\ca.key --gen-ca

# Em outro terminal (sem -x proxy!): esperado HTTP/1.1 403 Forbidden
curl.exe -i -X POST https://pastebin.com/api/api_post.php -d "secret=AKIAIOSFODNN7EXAMPLE"

# Teste de Fail-Open abrupto: encerrar processo e validar retorno imediato da rede direta
Stop-Process -Name anjo-agent -Force
curl.exe -I https://example.com
```

### Flags do Plano de Controle (`anjo-c2`)

| Flag / Env | Padrão | Descrição |
|------------|--------|-----------|
| `--listen` / `C2_LISTEN` | `:9090` | Porta HTTP da API REST `/api/v1/*` e `/healthz` |
| `--database-url` / `DATABASE_URL` | — | String de conexão PostgreSQL 16+ |
| `--agent-token` / `C2_AGENT_TOKEN` | — | Bearer token de agentes (`GET /policy`, `POST /alerts`) |
| `--admin-token` / `C2_ADMIN_TOKEN` | — | Bearer token administrativo (`PUT /policy`, `GET /alerts`) |
| `--bootstrap-policy` / `C2_BOOTSTRAP_POLICY` | `configs/policy.example.json` | Política semente aplicada caso o banco esteja vazio |
| `--telegram-token` / `TELEGRAM_BOT_TOKEN` | — | Token do Bot Telegram (opcional) |
| `--telegram-chat-ids` / `TELEGRAM_ALLOWED_CHAT_IDS` | — | *Allowlist* de `chat_id`s separados por vírgula |
| `--web-ui` / `C2_WEB_UI` | `true` | Habilita (`true`) ou desabilita (`false`) a interface web administrativa do SOC |
| `--web-listen` / `C2_WEB_LISTEN` | `""` | Endereço dedicado exclusivo do SOC (ex.: `127.0.0.1:9091`); vazio usa a mesma porta de `--listen` |
| `--healthcheck` | `false` | Sonda local em `/healthz` (sai `0` se saudável, `1` se falhar) para uso em contêineres *distroless* |

### Interface Web do C2 (Console SOC)

O binário `anjo-c2` embute uma interface web administrativa autocontida (zero dependências externas ou CDN) consumindo diretamente os endpoints REST `/healthz`, `/api/v1/policy` e `/api/v1/alerts`:

- **Acesso padrão**: abra `http://127.0.0.1:9090/` no navegador e autentique-se com o **`C2_ADMIN_TOKEN`** (tokens de agente são recusados com `403`). A sessão permanece ativa na aba atual (sobrevive a `F5`) e é descartada ao sair ou fechar a aba.
- **Recursos SOC**: painel de saúde e política ativa, consulta/filtragem de alertas com busca local e exportação segura (CSV anti-*formula injection* e JSON), editor visual de domínios/regras com simulador local, detecção de conflito via `ETag`/`If-None-Match`, resumo de alterações pré-publicação e importação/exportação JSON.
- **Isolamento em produção**: use `--web-listen 127.0.0.1:9091` para remover a interface web da porta exposta aos agentes (`--listen`) e servir o console SOC exclusivamente em loopback/VPN, ou `--web-ui=false` para desabilitá-la completamente.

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

O projeto **Oni** é um **Monolito Modular em Go (DDD)** com separação estrita entre o **Plano de Dados (decisão 100% local na estação)** e o **Plano de Controle (C2 centralizado + PostgreSQL + Telegram)**.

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
