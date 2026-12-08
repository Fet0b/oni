# Quickstart & Guia de Validação Ponta a Ponta

**Feature**: `001-endpoint-dlp-swg` | **Referências**: [spec.md](./spec.md), [data-model.md](./data-model.md), [c2-api.yaml](./contracts/c2-api.yaml), [telegram-bot.md](./contracts/telegram-bot.md)

Este guia descreve os comandos de validação para cada uma das 4 fases incrementais após a implementação.

---

## Pré-requisitos
- Go **1.22+** instalado (`go version`).
- Docker / Docker Compose (para subir o PostgreSQL 16 local do servidor C2 na Fase 2).
- `openssl` (ou utilitário Go incluso) para gerar a Root CA de testes (`ca.crt` e `ca.key`).
- `curl` para validação das Fases 1 e 2.
- Para Fases 3 e 4: estação Windows 64 bits com privilégios administrativos e binários do WinDivert 2.2+ (`WinDivert.dll` e `WinDivert64.sys`) no mesmo diretório do `anjo-agent.exe`.

---

## Fase 1 — Core DDD + Proxy MITM Explícito

### 1. Esteira de CI Local-First e detector de corrida de dados
```bash
./scripts/ci-local.sh
```
**Esperado**: `gofmt`, `go vet ./...`, auditoria de fronteiras DDD, `go test -race -v ./...` e cross-compilation `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...` passam 100% verdes.

### 2. Compilar e iniciar o agente em modo proxy explícito (política local)
```bash
go build -o bin/anjo-agent ./cmd/agent
./bin/anjo-agent --listen 127.0.0.1:8080 --policy configs/policy.example.json --ca-cert certs/ca.crt --ca-key certs/ca.key
```

### 3. Validação ponta a ponta com `curl`
- **Cenário A — Bloqueio `403 Forbidden` (regra `block`)**:
  ```bash
  curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
    -X POST https://pastebin.com/api/api_post.php \
    -d "secret=AKIAIOSFODNN7EXAMPLE"
  ```
  **Esperado**: `HTTP/1.1 403 Forbidden` imediato, sem envio ao servidor de destino.

- **Cenário B — `alert_only` com restauração íntegra do `r.Body`**:
  ```bash
  curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
    -X POST https://httpbin.org/post \
    -d "pass=MinhaEmpresa@2026"
  ```
  **Esperado**: `HTTP/1.1 200 OK` e o corpo ecoado pelo destino contém exatamente `pass=MinhaEmpresa@2026`, enquanto o log local registra alerta com trecho mascarado `Minh*************`.

- **Cenário C — Bypass TLS (`bypass_tls_domains`)**:
  ```bash
  curl -v -x http://127.0.0.1:8080 https://update.microsoft.com
  ```
  **Esperado**: handshake TLS concluído com o certificado original da Microsoft (não assinado pela Root CA local).

---

## Fase 2 — Control Plane (C2 com PostgreSQL) + Fila Offline `bbolt` + Telegram

### 1. Subir o PostgreSQL centralizado e iniciar o servidor C2
```bash
docker compose -f deployments/docker-compose.yml up -d postgres

export DATABASE_URL="postgres://anjo:anjo-dev-pass@127.0.0.1:5432/anjo_c2?sslmode=disable"
export C2_AGENT_TOKEN="agent-secret-token"
export C2_ADMIN_TOKEN="soc-admin-token"
export TELEGRAM_BOT_TOKEN="<seu-bot-token>"
export TELEGRAM_ALLOWED_CHAT_IDS="<seu-chat-id>"

go build -o bin/anjo-c2 ./cmd/c2
./bin/anjo-c2 --listen :9090
```
*(No boot, o `anjo-c2` aplica automaticamente as migrations SQL embutidas para criar as tabelas `policies` e `alerts` e aquece o cache write-through em memória).*

### 2. Iniciar o agente apontando para o C2 e banco embarcado `bbolt`
```bash
./bin/anjo-agent --listen 127.0.0.1:8080 \
  --state-db ./data/agent-state.db \
  --c2-url http://127.0.0.1:9090 \
  --c2-token "agent-secret-token" \
  --sync-interval 15s \
  --ca-cert certs/ca.crt --ca-key certs/ca.key
```

### 3. Validar sincronização, cache `304`, PostgreSQL e fila *store-and-forward* (`bbolt`)
- **Publicar nova política via API Web (`PUT /api/v1/policy` com token admin)**:
  ```bash
  curl -i -X PUT http://127.0.0.1:9090/api/v1/policy \
    -H "Authorization: Bearer soc-admin-token" \
    -H "Content-Type: application/json" \
    -d @configs/policy.example.json
  ```
  **Esperado**: `200 OK` (persistido no PostgreSQL + cache RAM atualizado); próximo ciclo do agente aplica a nova versão, persiste no `bbolt` (`policy_cache`) e ciclos seguintes recebem `304 Not Modified`.
- **Validar isolamento de privilégio**: tentar `PUT /api/v1/policy` com `agent-secret-token` → esperado `403 Forbidden`.
- **Validar alerta mascarado no PostgreSQL, API (`GET /api/v1/alerts`) e Telegram**: disparar uma regra `block` → alerta chega em < 5s no Telegram e na consulta filtrada `GET /api/v1/alerts?action=block` com segredo mascarado (4 chars + `*`).
- **Validar resiliência offline + fila transacional *store-and-forward* (`DELETE` pós-`202`)**:
  1. Parar o `anjo-c2` (`Ctrl+C`).
  2. Disparar 3 requisições com credencial sensível pelo proxy do agente → o agente bloqueia imediatamente (`403 Forbidden` em < 50 ms) e grava os 3 alertas pendentes no bucket `alerts_outbox` do `agent-state.db` (`bbolt`).
  3. (Opcional) Reiniciar o `anjo-agent` ainda com o C2 desligado → o agente recupera do `bbolt` tanto a última política válida quanto os 3 alertas pendentes.
  4. Subir novamente o `anjo-c2` → o worker do agente drena a fila FIFO, recebe `202 Accepted` para cada alerta, executa `DELETE` imediato das chaves no `bbolt` (fila pendente zera no disco local) e os 3 alertas aparecem centralizados no PostgreSQL sem nenhuma duplicação.

---

## Fase 3 — Interceptação Transparente no Windows (WinDivert)

### 1. Cross-compilation Linux → Windows (sem CGO)
```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-agent.exe ./cmd/agent
```

### 2. Validação no Windows (PowerShell como Administrador, sem proxy configurado)
```powershell
.\anjo-agent.exe --transparent --policy .\policy.json --ca-cert .\ca.crt --ca-key .\ca.key
```
- Confirmar que **nenhum proxy** está configurado no navegador ou no sistema.
- Enviar `curl.exe -X POST https://pastebin.com/api/api_post.php -d "k=AKIAIOSFODNN7EXAMPLE"` → esperado `403 Forbidden`.
- Verificar que o tráfego de saída do próprio `anjo-agent.exe` (encaminhamento upstream + sync C2) não entra em loop.
- Encerrar o agente abruptamente (`Stop-Process -Name anjo-agent -Force`) e testar acesso web imediatamente → esperado retorno imediato da conectividade direta (**Fail-Open** < 3s).

---

## Fase 4 — Empacotamento como Serviço do Windows e Provisionamento

### 1. Instalar Root CA e Serviço Windows (`SYSTEM`) como Administrador
```powershell
.\scripts\windows\install.ps1 -BinaryPath ".\bin\oni-agent.exe" -CACertPath ".\certs\ca.crt"
```
- Verificar serviço ativo: `Get-Service OniDLPAgent` → `Running`, e confirmar geração de log estruturado em `C:\ProgramData\Oni\logs\oni-agent.log` (rotação automática a cada `10 MB`, mantendo até `3` backups).
- Reiniciar o Windows e validar que o serviço sobe automaticamente (< 30s) e que o campo `username` nos alertas reporta o usuário logado na sessão de console ativa (`DOMÍNIO\usuário`, com fallback `SYSTEM` sem sessão de console ativa).
- Tentar parar o serviço com conta de usuário padrão (sem elevação) → esperado `Access is denied`.
- Validar remoção limpa como Administrador (em modo interativo o script pergunta se deve remover a Root CA; para automação use `-RemoveRootCA` ou `-KeepRootCA`):
  ```powershell
  .\scripts\windows\uninstall.ps1
  # ou em execução automatizada:
  .\scripts\windows\uninstall.ps1 -RemoveRootCA
  ```
