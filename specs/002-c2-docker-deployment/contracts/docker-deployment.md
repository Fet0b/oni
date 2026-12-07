# Contrato de Implantação em Contêiner: `anjo-c2` & Docker Compose

**Feature**: `002-c2-docker-deployment` | **Date**: 2026-12-06 | **Referências**: [spec.md](../spec.md), [data-model.md](../data-model.md), [c2-api.yaml](../../001-endpoint-dlp-swg/contracts/c2-api.yaml)

---

## 1. Contrato da Imagem `anjo-c2` (`Dockerfile`)

| Item | Contrato |
|------|----------|
| **Estágio de build** | `golang:1.25-alpine`, compilação estática `CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/anjo-c2 ./cmd/c2` |
| **Imagem final** | `gcr.io/distroless/static-debian12:nonroot` |
| **Identidade de execução** | `USER nonroot:nonroot` (`uid=65532`, `gid=65532`) |
| **Binário** | `/usr/local/bin/anjo-c2` (`0555`) |
| **Política semente embutida** | `/app/configs/policy.example.json` (`0444`, usada apenas se o banco estiver vazio) |
| **Porta exposta** | `9090/tcp` |
| **Entrypoint** | `["/usr/local/bin/anjo-c2"]` |
| **Healthcheck** | `CMD ["/usr/local/bin/anjo-c2", "--healthcheck"]` (intervalo `15s`, timeout `5s`, start-period `10s`, retries `3`) |

---

## 2. Contrato da CLI `--healthcheck` em `cmd/c2`

- **Flag**: `--healthcheck` (booleana, padrão `false`).
- **Alvo**: resolve o endereço de `--listen` / `C2_LISTEN` substituindo host vazio, `0.0.0.0` ou `::` por `127.0.0.1` e consultando `GET http://127.0.0.1:<porta>/healthz` com timeout de `3s`.
- **Códigos de saída**:
  - `0`: HTTP `200 OK` recebido de `/healthz`.
  - `1`: erro de rede, timeout ou status HTTP diferente de `200` (registra erro em `stderr`/`stdout` antes de sair).
- **Precedência de inicialização**: executada imediatamente após `flag.Parse()`, não exigindo `DATABASE_URL`, `C2_AGENT_TOKEN` ou `C2_ADMIN_TOKEN` no comando da sonda.

---

## 3. Contrato de Orquestração (`deployments/docker-compose.yml`)

### Serviços e Topologia

| Serviço | Imagem / Build | Rede | Portas Publicadas (Padrão) | Persistência | Endurecimento |
|---------|----------------|------|----------------------------|--------------|---------------|
| `postgres` | `postgres:16-alpine` | `anjo_internal` | **Nenhuma** (0 portas externas) | Volume `anjo_pgdata` → `/var/lib/postgresql/data` | `restart: unless-stopped`, `healthcheck` via `pg_isready` |
| `anjo-c2` | `build: ..` (`Dockerfile`) / `anjo-c2:local` | `anjo_internal` | `${C2_BIND_ADDR:-0.0.0.0}:${C2_PORT:-9090}:9090` | Sem estado local (usa `postgres`) | `depends_on: postgres (service_healthy)`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `nonroot` |

### Override Opcional de Desenvolvimento (`deployments/docker-compose.dev.yml`)

- Uso exclusivo para desenvolvimento local no host (ex.: rodar `TEST_DATABASE_URL=... go test ./...`):
  ```bash
  docker compose -f deployments/docker-compose.yml -f deployments/docker-compose.dev.yml --env-file deployments/.env up -d postgres
  ```
- Adiciona apenas `ports: ["127.0.0.1:5432:5432"]` ao serviço `postgres`.

### Variáveis de Ambiente Obrigatórias e Opcionais

Consulte [data-model.md](../data-model.md#1-deploymentenvconfig) para a tabela completa de tipos, padrões e regras de validação. O arquivo modelo versionado fica em `deployments/.env.example`, enquanto `deployments/.env` é ignorado pelo Git.
