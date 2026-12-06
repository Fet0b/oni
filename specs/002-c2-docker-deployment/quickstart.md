# Quickstart: Deploy Docker do C2 e Validação em Ambiente Real (Ubuntu/Proxmox ↔ Windows)

**Feature**: `002-c2-docker-deployment` | **Referências**: [spec.md](./spec.md), [data-model.md](./data-model.md), [docker-deployment.md](./contracts/docker-deployment.md)

---

## 1. Validação Local (CI + Build do Agente Windows)

No repositório local (Linux):

```bash
# 1. Executar todos os portões de qualidade (gofmt, go vet, fronteiras DDD, go test -race e cross-build)
./scripts/ci-local.sh

# 2. Gerar explicitamente o binário do agente para Windows 64 bits
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/anjo-agent.exe ./cmd/agent
file bin/anjo-agent.exe
```

**Esperado**: `./scripts/ci-local.sh` encerra com código `0` e `bin/anjo-agent.exe` é gerado como executável `PE32+ executable (console) x86-64, for MS Windows`.

---

## 2. Subir o Plano de Controle (C2) em Contêiner (VM Ubuntu no Proxmox ou Servidor Linux)

### Pré-requisitos no servidor
- Docker Engine + plugin `docker compose` (`docker compose version`).
- Porta `9090/tcp` (ou `C2_PORT`) liberada no firewall para a sub-rede da estação Windows.

### Passos

```bash
# 1. Clonar o repositório na branch do PR (ou copiar os arquivos)
git clone -b feat/phase2-c2-telemetry git@github.com:Fet0b/anjo.git
cd anjo

# 2. Criar o arquivo de ambiente a partir do modelo e preencher tokens reais
cp deployments/.env.example deployments/.env
# Edite POSTGRES_PASSWORD (use caracteres URL-safe), C2_AGENT_TOKEN e C2_ADMIN_TOKEN
nano deployments/.env

# 3. Construir e subir PostgreSQL + anjo-c2 em um único comando
docker compose -f deployments/docker-compose.yml --env-file deployments/.env up -d --build
```

### Verificação do C2 em contêiner

```bash
# 1. Ambos os serviços devem aparecer como "healthy"
docker compose -f deployments/docker-compose.yml ps

# 2. Verificar endpoint /healthz
curl -s http://127.0.0.1:9090/healthz
# Esperado: {"policy_version":"2026-12-06-v1","status":"ok"}

# 3. Confirmar isolamento do PostgreSQL (nenhuma porta 5432 publicada no host)
docker compose -f deployments/docker-compose.yml port postgres 5432 || echo "OK: PostgreSQL isolado na rede interna"

# 4. Confirmar execução non-root dentro do contêiner anjo-c2
docker inspect --format '{{.Config.User}}' anjo-c2
# Esperado: nonroot:nonroot

# 5. Validar persistência entre recriações
docker compose -f deployments/docker-compose.yml --env-file deployments/.env down
docker compose -f deployments/docker-compose.yml --env-file deployments/.env up -d
```

---

## 3. Validação Ponta a Ponta com Estação de Trabalho Windows

Copie para uma pasta na VM Windows (ex.: `C:\anjo\`) os arquivos:
- `bin/anjo-agent.exe`
- `configs/policy.example.json`

### 1. Subir o agente na VM Windows (PowerShell)

Substitua `<IP-VM-UBUNTU>` e `<C2_AGENT_TOKEN>` pelos valores do seu `deployments/.env`:

```powershell
cd C:\anjo
.\anjo-agent.exe `
  --listen 127.0.0.1:8080 `
  --state-db .\data\agent-state.db `
  --policy .\policy.example.json `
  --c2-url http://<IP-VM-UBUNTU>:9090 `
  --c2-token "<C2_AGENT_TOKEN>" `
  --sync-interval 15s `
  --ca-cert .\certs\ca.crt `
  --ca-key .\certs\ca.key `
  --gen-ca
```

*(Na primeira execução, `--gen-ca` cria `.\certs\ca.crt` e `.\certs\ca.key`. Opcionalmente, importe `.\certs\ca.crt` em `Cert:\LocalMachine\Root` como Administrador para testar no Chrome/Edge.)*

### 2. Testar bloqueio, alerta mascarado e fila offline (`bbolt`)

Em outro PowerShell na VM Windows:

```powershell
# Cenário A: Bloqueio 403 Forbidden (regra AWS_KEY)
curl.exe -i -x http://127.0.0.1:8080 --cacert .\certs\ca.crt `
  -X POST https://pastebin.com/api/api_post.php `
  -d "secret=AKIAIOSFODNN7EXAMPLE"
# Esperado: HTTP/1.1 403 Forbidden

# Cenário B: Consultar alerta mascarado no C2 (use C2_ADMIN_TOKEN)
curl.exe -s -H "Authorization: Bearer <C2_ADMIN_TOKEN>" `
  "http://<IP-VM-UBUNTU>:9090/api/v1/alerts?action=block&limit=5"
# Esperado: masked_snippet = "AKIA****************" e action = "block"
```

### 3. Validar resiliência offline (queda e retorno do contêiner C2)

1. Na VM Ubuntu, pare apenas o `anjo-c2`:
   ```bash
   docker compose -f deployments/docker-compose.yml stop anjo-c2
   ```
2. Na VM Windows, dispare novamente o `curl.exe` com `secret=AKIAIOSFODNN7EXAMPLE`:
   - O agente deve continuar bloqueando localmente com **`403 Forbidden`** em `< 50 ms` e gravar o alerta no `.\data\agent-state.db` (`bbolt`).
3. Na VM Ubuntu, religue o `anjo-c2`:
   ```bash
   docker compose -f deployments/docker-compose.yml start anjo-c2
   ```
4. Aguarde alguns segundos e consulte novamente `GET /api/v1/alerts?action=block&limit=10`: o alerta pendente deve aparecer no PostgreSQL sem duplicação.
