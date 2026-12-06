# Anjo

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)](https://go.dev/)
[![Architecture](https://img.shields.io/badge/Architecture-DDD%20Modular-blue)](#arquitetura-seguran%C3%A7a-e-contribui%C3%A7%C3%A3o)
[![Build](https://img.shields.io/badge/CGO-0%20(Pure%20Go)-brightgreen)](#instala%C3%A7%C3%A3o)

**Anjo** é um agente corporativo de **Endpoint DLP (Data Loss Prevention)** e **Local Secure Web Gateway (SWG)** escrito em Go puro para estações Windows e ambientes de desenvolvimento Linux, projetado com decisão **100% local**, inspeção TLS autorizada e latência mínima no caminho crítico.

> **Status Atual**: **Fase 1 (MVP)** concluída — Core DDD puro + Proxy HTTP/HTTPS MITM explícito (`127.0.0.1:8080`) com bypass TLS, restauração íntegra de stream (`2 MB` fail-open parcial) e mascaramento automático de segredos.

---

## O que é o Anjo?

Assim como ferramentas de detecção de segredos inspecionam repositórios antes do vazamento, o **Anjo** protege a estação de trabalho na saída web (HTTP/HTTPS), interceptando credenciais, chaves privadas e padrões corporativos sensíveis em tempo real:

- **Interceptação & Bypass TLS**: Atua como proxy MITM local com assinatura dinâmica de certificados via Root CA própria, preservando integralmente domínios em `bypass_tls_domains` (ex.: bancos e apps com *Certificate Pinning*) sem quebrar TLS.
- **Inspeção Local de Alta Velocidade**: Avalia URL completa, cabeçalhos e corpo (até `2 MB` configuráveis) contra expressões regulares RE2 pré-compiladas em cache `sync.RWMutex`, sem nenhuma chamada de rede síncrona durante a navegação.
- **Bloqueio & Integridade de Stream**: Retorna `403 Forbidden` imediato quando uma regra `block` é acionada; em fluxos permitidos ou `alert_only`, restaura 100% do `r.Body` via `io.MultiReader` entregando o payload original byte a byte ao destino.
- **Mascaramento por Padrão**: Todo dado sensível registrado ou enviado em alertas é mascarado localmente antes de sair da estação (`4` primeiros caracteres visíveis + `*`, ou `****` se tiver até `4` caracteres).

---

## Demo / Quick Start

Execute um teste completo local em menos de 1 minuto (gerando automaticamente a Root CA de desenvolvimento):

```bash
# 1. Validar toda a suíte (gofmt, go vet, fronteiras DDD, testes -race e cross-build Windows)
./scripts/ci-local.sh

# 2. Subir o agente em modo proxy explícito com Root CA gerada automaticamente
./bin/anjo-agent --listen 127.0.0.1:8080 \
  --policy configs/policy.example.json \
  --ca-cert certs/ca.crt \
  --ca-key certs/ca.key \
  --gen-ca
```

Em outro terminal, valide os três cenários principais com `curl`:

```bash
# Cenário A — Bloqueio 403 Forbidden (regra AWS_KEY)
curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://pastebin.com/api/api_post.php \
  -d "secret=AKIAIOSFODNN7EXAMPLE"
# Saída esperada: HTTP/1.1 403 Forbidden + alerta local com masked_snippet=AKIA****************

# Cenário B — alert_only com restauração íntegra do r.Body
curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -X POST https://httpbin.org/post \
  -d "pass=MinhaEmpresa@2026"
# Saída esperada: HTTP/1.1 200 OK com payload ecoado intacto + alerta masked_snippet=Minh*************

# Cenário C — Bypass TLS (certificado original preservado)
curl -v -x http://127.0.0.1:8080 https://update.microsoft.com
```

---

## Instalação

### Compilar a partir do código-fonte (Linux / macOS)

```bash
git clone git@github.com:Fet0b/anjo.git
cd anjo
CGO_ENABLED=0 go build -o bin/anjo-agent ./cmd/agent
```

### Cross-Compilation para Windows 64 bits (sem CGO)

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-agent.exe ./cmd/agent
```

---

## Uso e Comandos

Consulte todas as opções disponíveis via `--help`:

```bash
./bin/anjo-agent --help
```

| Flag | Padrão | Descrição |
|------|--------|-----------|
| `--listen` | `127.0.0.1:8080` | Endereço TCP de escuta do proxy explícito |
| `--policy` | `configs/policy.example.json` | Caminho do arquivo JSON de política de segurança |
| `--ca-cert` | `certs/ca.crt` | Certificado público da Root CA corporativa (PEM) |
| `--ca-key` | `certs/ca.key` | Chave privada da Root CA corporativa (PEM) |
| `--max-body-bytes` | `2097152` (2 MB) | Limite máximo de leitura do corpo para inspeção (*fail-open* parcial acima disso) |
| `--gen-ca` | `false` | Gera um par Root CA de desenvolvimento se os arquivos ainda não existirem |

---

## Configuração e Políticas

As políticas seguem um contrato JSON validado na inicialização (qualquer regex inválida rejeita a carga antes de afetar o tráfego):

```json
{
  "version": "2026-12-06-v1",
  "mode": "block",
  "monitored_domains": ["pastebin.com", "httpbin.org", "*.transfer.sh"],
  "bypass_tls_domains": ["update.microsoft.com", "*.banco.com.br"],
  "regex_rules": [
    { "id": "AWS_KEY", "pattern": "AKIA[0-9A-Z]{16}", "action": "block" },
    { "id": "CORP_PASS", "pattern": "MinhaEmpresa@[0-9]{4}", "action": "alert_only" }
  ]
}
```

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
    MemChan --> Spool["bbolt Store-and-Forward (Fase 2: DELETE pos-202)"]
    Sync["SyncPolicy Loop (60s)"] -->|"Lock() atomico"| PolicyCache
  end

  RawTunnel --> Internet["Internet / Destinos Web"]
  Forward --> Internet

  subgraph ControlPlane["Plano de Controle Centralizado (cmd/c2 - Fase 2)"]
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
  Infra["internal/infrastructure (Proxy, Cache, bbolt, Postgres, WinDivert)"] -->|"Implementa Portas"| Domain
  Infra -->|"Invoca Casos de Uso"| App
```

- `internal/domain`: núcleo 100% puro (zero dependências externas e zero `net/http`).
- `internal/application`: orquestração de casos de uso (`InspectRequestUseCase`).
- `internal/infrastructure`: cache `sync.RWMutex`, proxy MITM + CA dinâmica, carregador JSON e resolvedores multiplataforma (e nas próximas fases: `bbolt`, `pgx/v5`, `c2api`, `telegram`, `windivert` e `winsvc`).

### Portões de Qualidade e Fluxo Git

Antes de qualquer commit, execute a esteira local-first:

```bash
./scripts/ci-local.sh
```

- **Branches**: nunca commitar direto na `main`; usar branches focadas em *kebab-case* (`feat/<slug>`, `fix/<slug>`, `001-endpoint-dlp-swg`).
- **Commits**: seguir obrigatoriamente **Conventional Commits v1.0.0** (ex.: `feat(proxy): implement explicit MITM server with stream restoration`).
