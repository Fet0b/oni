# Quickstart & Validação Ponta a Ponta: Parsing de Prompt e Visualização Bruta no Painel

**Feature**: `005-panel-prompt-parsing`  
**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md) | **Data Model**: [data-model.md](data-model.md)  
**Contratos**: [prompt-parser-interface.md](contracts/prompt-parser-interface.md) | [control-plane-api.yaml](contracts/control-plane-api.yaml) | [panel-ui-contract.md](contracts/panel-ui-contract.md)

## 1. Pré-requisitos

- Go `1.25+` com `CGO_ENABLED=0`.
- Stack do Control Plane (`oni-c2` + PostgreSQL) em execução local ou ambiente Docker (`deployments/docker-compose.yml`), com `C2_AGENT_TOKEN` e `C2_ADMIN_TOKEN` configurados.
- Opcional para validação via interface web: navegador apontando para `http://127.0.0.1:9090/` autenticado com `C2_ADMIN_TOKEN`.

---

## 2. Cenários de Validação Ponta a Ponta

### Cenário 1 — Alerta do ChatGPT (`chatgpt.com`, Extrator Específico + Botão "Ver bruto")

1. Simule o envio de um alerta originado do ChatGPT (`/backend-api/f/conversation`) contendo metadados JSON e uma credencial mascarada:
   ```bash
   curl -sS -X POST "http://127.0.0.1:9090/api/v1/alerts" \
     -H "Authorization: Bearer <C2_AGENT_TOKEN>" \
     -H "Content-Type: application/json" \
     -d '{
       "id": "evt-chatgpt-001",
       "username": "CORP\\joao.silva",
       "hostname": "WKS-01",
       "url": "https://chatgpt.com/backend-api/f/conversation",
       "policy_version": "v1",
       "rule_ids": ["AWS_KEY"],
       "action": "block",
       "masked_snippet": "AKIA****************",
       "raw_secret": "AKIAIOSFODNN7EXAMPLE",
       "sanitized_context": "{\"action\":\"next\",\"messages\":[{\"id\":\"msg-1\",\"author\":{\"role\":\"user\"},\"content\":{\"content_type\":\"text\",\"parts\":[\"Por favor revise esta chave AKIA**************** antes do deploy\"]}}],\"model\":\"auto\"}",
       "context_truncated": false
     }'
   ```
2. Consulte o detalhe sob demanda via API (`GET /api/v1/alerts/evt-chatgpt-001`):
   ```bash
   curl -sS -H "Authorization: Bearer <C2_ADMIN_TOKEN>" \
     "http://127.0.0.1:9090/api/v1/alerts/evt-chatgpt-001"
   ```
   - **Esperado na API**:
     - `parse_mode`: `"specific"`
     - `parser_name`: `"chatgpt.com"`
     - `parsed_prompt`: `"Por favor revise esta chave AKIA**************** antes do deploy"`
     - `sanitized_context`: payload JSON completo sanitizado preservado
     - `raw_secret`: **ausente** na resposta
3. No Painel Web (`http://127.0.0.1:9090/` → **Alertas** → **Detalhes** em `evt-chatgpt-001`):
   - **Esperado por padrão**: exibe somente `"Por favor revise esta chave AKIA**************** antes do deploy"`, badge **`Extraído: chatgpt.com`** e botão **`Ver bruto`**.
   - **Ao clicar em `Ver bruto`**: alterna instantaneamente para o JSON completo sanitizado (`sanitized_context`), badge muda para **`Payload bruto`** e botão muda para **`Ver prompt extraído`** (segredo continua mascarado).
   - **Ao clicar em `Ver prompt extraído`**: retorna à exibição limpa do prompt sem recarregar a página.

---

### Cenário 2 — Outra Origem Reconhecida pelo Extrator Genérico

1. Envie um alerta de outro domínio com estrutura comum (ex.: `https://httpbin.org/post` com `{"message":"Senha Minh************* vazada","trace_id":"abc"}`).
2. Abra os detalhes no Painel Web e valide via API:
   - **Esperado**: `parse_mode` = `"generic"`, `parser_name` = `"generic"`, exibição padrão contendo somente `"Senha Minh************* vazada"`, badge **`Extraído: genérico`** e botão **`Ver bruto`** funcional.

---

### Cenário 3 — Fallback Automático para Payload Bruto (Telemetria ChatGPT, JSON Truncado ou Texto Livre)

1. Envie três alertas:
   - `evt-raw-telemetry`: `url` = `https://chatgpt.com/ces/v1/t`, `sanitized_context` contendo evento NDJSON de telemetria (`turn_analytics` / `"logger":{"name":"turn-analytics"}` / `"first_input_to_submit_ms":45453.{CPF}`).
   - `evt-raw-trunc`: `url` = `https://chatgpt.com/backend-api/f/conversation`, `sanitized_context` = `{"action":"next","messages":[{"author":{"role":"user"},"content":{"parts":["texto truncado AKIA****************` (JSON incompleto) e `context_truncated: true`.
   - `evt-raw-plain`: `url` = `https://pastebin.com/raw/1`, `sanitized_context` = `secret=AKIA****************`.
2. Valide na API e no Painel Web:
   - **Esperado**: todos retornam `parse_mode: "raw"`, `parsed_prompt` ausente, nenhuma mensagem interna de telemetria (`"Turn exchange complete"`) é extraída como prompt, painel exibe automaticamente `sanitized_context` com badge **`Payload bruto`** e **sem** o botão `Ver bruto` (e com badge `Truncado no limite da política` para `evt-raw-trunc`).

---

### Cenário 4 — Legado, Reset de Estado, Anti-XSS e Segregação de Auditoria

1. Envie um alerta sem contexto (`has_context: false`) e um alerta do `chatgpt.com` contendo `<script>alert(1)</script>` dentro de `content.parts`.
2. **Esperado**:
   - Alerta legado exibe aviso amigável de indisponibilidade, sem badge de parsing e sem botão `Ver bruto`.
   - Alerta com `<script>` exibe a string literalmente como texto puro inerte (sem execução de script).
   - Clicar em **Ver bruto** em um alerta, fechar o modal e abrir outro alerta exibe o segundo alerta na visão extraída padrão (estado reiniciado).
   - Botão **Revelar Credencial** continua auditado separadamente via `POST /api/v1/alerts/{id}/reveal`.

---

### Cenário 5 — Portões de Qualidade e Escopo (`CI Local-First`)

Execute a esteira completa na raiz do repositório:

```bash
./scripts/ci-local.sh
```

- **Esperado**:
  - `gofmt -l .` limpo, `go vet ./...` sem avisos.
  - Auditoria DDD verde (`internal/domain` sem deps externas; `internal/application` apenas com `internal/domain`).
  - `go test -race -v ./...` 100% verde (incluindo `internal/domain`, `internal/infrastructure/promptparser`, `internal/infrastructure/c2api` e `internal/infrastructure/c2web`).
  - `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...` verde.
  - Confirmação via `git diff --stat` de que `cmd/agent`, `internal/infrastructure/proxy`, `internal/infrastructure/storage` e `internal/infrastructure/telegram` não foram alterados.
