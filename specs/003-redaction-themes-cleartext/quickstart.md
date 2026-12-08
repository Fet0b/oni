# Quickstart de Validação Ponta a Ponta (`003-redaction-themes-cleartext`)

Este guia valida todos os requisitos de [spec.md](spec.md) após a implementação e aprovação da esteira local.

## 1. Pré-requisitos e Build

```bash
# 1. Executar todos os portões obrigatórios (gofmt, go vet, auditoria DDD, go test -race, builds)
./scripts/ci-local.sh

# 2. Subir PostgreSQL + oni-c2 (com migrations 001_init.sql + 002_replace_cleartext_audit.sql aplicadas no boot)
cp deployments/.env.example deployments/.env
# Defina POSTGRES_PASSWORD, C2_AGENT_TOKEN e C2_ADMIN_TOKEN em deployments/.env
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

## 2. Cenário 1 — Substituição de Credenciais em Trânsito (`US1`)

1. Abra `http://127.0.0.1:9090/`, autentique com `<C2_ADMIN_TOKEN>` e vá para a aba **Política**.
2. Adicione uma regra `OPENAI_KEY`:
   - **Pattern**: `sk-[A-Za-z0-9]{20,}`
   - **Ação**: `replace`
   - **Texto substituto**: `[CREDENCIAL_REMOVIDA]`
3. Teste primeiro no **Simulador Local**: informe `httpbin.org` e `"Analise esta chave sk-projTest1234567890abcdef por favor"`.
   - **Esperado**: veredito `replace` e prévia mostrando `"Analise esta chave [CREDENCIAL_REMOVIDA] por favor"`.
4. Publique a política (`PUT /api/v1/policy`) e aguarde o ciclo de sincronização do agente (5s).
5. Envie requisições reais pelo proxy validando **múltiplas ocorrências**, **JSON escaping** e **compressão gzip**:

```bash
# A) JSON com duas credenciais e aspas intactas
curl -s -x http://127.0.0.1:8080 --cacert certs/ca.crt \
  -H "Content-Type: application/json" \
  -X POST https://httpbin.org/post \
  -d '{"prompt":"Chave 1: sk-projAlpha1234567890abcd e Chave 2: sk-projBeta1234567890abcde"}'

# B) Payload comprimido com gzip
printf '{"prompt":"Token sk-projGzip1234567890abcdef"}' | gzip | \
  curl -s -x http://127.0.0.1:8080 --cacert certs/ca.crt \
    -H "Content-Type: application/json" -H "Content-Encoding: gzip" \
    --data-binary @- https://httpbin.org/post
```

- **Resultado esperado**: o destino ecoa `[CREDENCIAL_REMOVIDA]` em todas as ocorrências, JSON válido sem erro de sintaxe, e nenhuma credencial original sai da estação.
- **Modo global `alert_only`**: altere `mode` para `alert_only`, confirme o aviso destacado no painel e repita o teste `A` — a substituição deve continuar ocorrendo.
- **Precedência e Bypass**:
  - Enviando `"sk-projAlpha1234567890abcd e AKIAIOSFODNN7EXAMPLE"` para `pastebin.com`, a regra `block` (`AWS_KEY`) prevalece retornando `403 Forbidden`.
  - Enviando qualquer texto para `update.microsoft.com` (`bypass_tls_domains`), o túnel TLS passa sem alteração nem inspeção.

---

## 3. Cenário 2 — Revelação Sob Demanda, Exportação e Logs de Auditoria (`US2`)

1. Na aba **Alertas**, consulte os alertas recentes (e confirme via DevTools/API que `GET /api/v1/alerts` retorna `masked_snippet` e `has_raw_secret: true`, **sem** `raw_secret`).
2. Abra os detalhes de um alerta e clique em **Revelar / Copiar**:
   - **Esperado**: chama `POST /api/v1/alerts/{id}/reveal`, exibe o valor exato em texto claro (ex.: `sk-projAlpha1234567890abcd`) e permite copiá-lo.
3. Clique em **Exportar CSV** e **Exportar JSON**:
   - **Esperado**: chama `GET /api/v1/alerts/export` e gera os arquivos contendo `raw_secret` (mantendo proteção contra *formula injection* no CSV).
4. Verifique os **Logs de Auditoria** diretamente no PostgreSQL e confirme ausência de segredos nos logs de aplicação:

```bash
docker compose -f deployments/docker-compose.yml exec postgres \
  psql -U oni -d oni_c2 -c "SELECT occurred_at, action, target_type, target_id, details FROM audit_logs ORDER BY occurred_at DESC LIMIT 10;"
```

- **Esperado**: registros presentes para `publish_policy`, `reveal_secret` e `export_alerts`, e zero credenciais em texto claro nos logs de `docker compose logs oni-c2`.
- **Legado**: alertas inseridos sem `raw_secret` (`''`) mostram `"has_raw_secret": false` na API e mensagem informativa no modal sem erros.

---

## 4. Cenário 3 — Botão de Configurações e Alternância de Temas (`US3`)

1. No workspace autenticado, clique em **Configurações** no cabeçalho superior.
2. Alterne para o tema **Corporativo Clássico**:
   - **Esperado**: toda a interface muda instantaneamente para a paleta clara corporativa sem recarregar a página.
3. Vá à aba **Política**, faça uma alteração sem publicar (ex.: adicione um domínio no rascunho), abra **Configurações** e volte para **Oni Purple Ops**:
   - **Esperado**: o rascunho não publicado e os filtros continuam intactos.
4. Pressione `F5` (recarregar página):
   - **Esperado**: o tema selecionado persiste automaticamente.
