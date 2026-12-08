# Quickstart de Validação Ponta a Ponta (`004-alert-prompt-context`)

Este guia valida todos os requisitos de [spec.md](spec.md) após a implementação e aprovação da esteira local (`./scripts/ci-local.sh`), utilizando os contratos em [contracts/control-plane-api.yaml](contracts/control-plane-api.yaml) e [data-model.md](data-model.md).

## 1. Pré-requisitos e Build

```bash
# 1. Executar todos os portões obrigatórios (gofmt, go vet, auditoria DDD, go test -race, builds)
./scripts/ci-local.sh

# 2. Subir PostgreSQL + oni-c2 (com migration 003_alert_prompt_context.sql aplicada no boot)
docker compose -f deployments/docker-compose.yml --env-file deployments/.env up -d --build

# 3. Subir o agente apontando para o Control Plane
./bin/oni-agent --listen 127.0.0.1:8080 \
  --state-db ./data/agent-state.db \
  --c2-url http://127.0.0.1:9090 \
  --c2-token "<C2_AGENT_TOKEN>" \
  --sync-interval 5s \
  --ca-cert certs/ca.crt --ca-key certs/ca.key --gen-ca
```

---

## 2. Cenário 1 — Contexto Sanitizado em `replace` e `block` + Carregamento Sob Demanda (`US1`)

1. Envie duas requisições textuais através do proxy com credenciais e contexto ao redor:

```bash
# A) Regra replace (OpenAI key) com prompt contextual
curl -s -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -H "Content-Type: application/json" \
  -X POST https://httpbin.org/post \
  -d '{"prompt":"Refatore esse script usando sk-projAlpha1234567890abcd no ambiente prod"}'

# B) Regra block (AWS key) com prompt contextual
curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -H "Content-Type: application/json" \
  -X POST https://pastebin.com/api/api_post.php \
  -d '{"prompt":"Suba o deploy usando AKIAIOSFODNN7EXAMPLE por favor"}'
```

2. Consulte a listagem leve de alertas e confirme que o texto completo não trafega na tabela:

```bash
curl -s -H "Authorization: Bearer <C2_ADMIN_TOKEN>" \
  "http://127.0.0.1:9090/api/v1/alerts?limit=5"
```

- **Esperado**: `has_context: true`, `has_raw_secret: true` e **ausência** de `sanitized_context` e `raw_secret`.

3. Busque os detalhes sob demanda no endpoint dedicado (ou abra o alerta no Painel Web):

```bash
curl -s -i -H "Authorization: Bearer <C2_ADMIN_TOKEN>" \
  "http://127.0.0.1:9090/api/v1/alerts/<ALERT_ID>"
```

- **Esperado**: header `Cache-Control: no-store`, `raw_secret` ausente, e `sanitized_context` exibindo `[CREDENCIAL_REMOVIDA]` no alerta `replace` e `AKIA****************` no alerta `block`.
- Clicando em **Revelar Credencial** (`POST /api/v1/alerts/{id}/reveal`), o segredo original aparece com registro `reveal_secret` em `audit_logs`.

---

## 3. Cenário 2 — Janela Centralizada (`> 8 KB`), Binários, Política e Telegram (`US2`)

1. **Prompt longo (`> 8 KB`) com credencial no final (~15 KB)**:

```bash
python3 -c 'print("{\"prompt\":\"" + ("A " * 7500) + "use AKIAIOSFODNN7EXAMPLE no fim\"}")' | \
  curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
    -H "Content-Type: application/json" \
    --data-binary @- https://pastebin.com/api/api_post.php
```

- **Esperado**: `403 Forbidden`; no detalhe do alerta (`GET /api/v1/alerts/{id}`), `context_truncated: true` e o trecho `... use AKIA**************** no fim` preservado dentro de `<= 8192` bytes.

2. **Upload binário com match na URL**:

```bash
printf '\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR' | \
  curl -i -x http://127.0.0.1:8080 --cacert certs/ca.crt \
    -H "Content-Type: application/octet-stream" \
    --data-binary @- "https://pastebin.com/upload?k=AKIAIOSFODNN7EXAMPLE"
```

- **Esperado**: alerta gerado com `has_context: false` (sem lixo binário).

3. **Validação de política (`capture_context: false` e teto `> 32768`)**:
   - No Painel Web (aba **Política**), tente salvar `max_context_bytes: 65536` → rejeitado com erro de validação (`400 Bad Request` na API).
   - Desmarque **Capturar contexto sanitizado nos alertas** (`capture_context: false`), publique, aguarde o sync e dispare um alerta → `has_context: false`.
4. **Logs & Telegram**: confirme que `docker compose logs oni-c2` e a notificação do Bot Telegram não contêm `sanitized_context` nem `raw_secret`.

---

## 4. Cenário 3 — Exportação Auditada, Alertas Legados e Fila Offline (`US3`)

1. **Alertas legados**: alertas anteriores à migration `003_alert_prompt_context.sql` mostram `has_context: false` e a mensagem `"Contexto de prompt indisponível (evento legado, binário ou captura desativada)."` no modal.
2. **Exportação CSV/JSON**: clique em **Exportar CSV** / **Exportar JSON** e confirme que `sanitized_context` e `context_truncated` aparecem no arquivo (com proteção contra *formula injection* no CSV) e que `audit_logs` registra `export_alerts`.
3. **Fila offline (`bbolt`)**: pare `oni-c2`, envie uma requisição bloqueada com contexto, religue `oni-c2` e confirme que `sanitized_context` chega intacto após a drenagem da fila offline.
