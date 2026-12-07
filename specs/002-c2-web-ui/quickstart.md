# Quickstart & End-to-End Validation: Interface Web do Plano de Controle (C2)

**Branch**: `002-c2-web-ui` | **Date**: 2026-12-07 | **Plan**: [plan.md](./plan.md)

Guia verificável para validar a interface web integrada do `anjo-c2`, suas garantias de segurança e os 3 modos de exposição previstos em [web-ui-hosting.md](./contracts/web-ui-hosting.md) e [data-model.md](./data-model.md).

---

## 1. Pré-requisitos

- Go `1.25+` instalado e `CGO_ENABLED=0` suportado.
- PostgreSQL 16 em execução (via `deployments/docker-compose.yml` + `deployments/docker-compose.dev.yml` ou instância local).
- Variáveis configuradas (exemplo local de desenvolvimento — **nunca** reutilize segredos de exemplo em produção):

```bash
export DATABASE_URL="postgres://anjo:troque-esta-senha-url-safe@127.0.0.1:5432/anjo_c2?sslmode=disable"
export C2_AGENT_TOKEN="agent-secret-token"
export C2_ADMIN_TOKEN="soc-admin-token"
```

---

## 2. Validação Automatizada (CI Local-First)

```bash
# Testes unitários e de concorrência específicos do C2 Web e bootstrap
go test -race -v ./internal/infrastructure/c2web/... ./cmd/c2/...

# Esteira completa obrigatória do repositório (gofmt, go vet, fronteiras DDD, -race e cross-build Windows)
./scripts/ci-local.sh
```

**Resultado esperado**: todos os estágios `[1/6]` até `[6/6]` aprovados sem avisos, gerando `bin/anjo-c2` com a interface web embutida.

---

## 3. Cenários Ponta a Ponta Verificáveis

### Cenário 1 — Modo Integrado Padrão, Segurança HTTP e Autenticação SOC (`US1` / `SC-001`, `SC-002`)

1. Subir o C2 no modo padrão (`--web-ui=true` implícito na mesma porta `:9090`):
   ```bash
   ./bin/anjo-c2 --listen 127.0.0.1:9090 --bootstrap-policy configs/policy.example.json
   ```
2. Validar entrega da interface e cabeçalhos de segurança via `curl`:
   ```bash
   curl -i -s http://127.0.0.1:9090/ | head -n 20
   curl -s http://127.0.0.1:9090/healthz
   ```
   - **Esperado**: `/` retorna `200 OK`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` e `Cache-Control: no-store`. `/healthz` retorna JSON `{"status":"ok","policy_version":"..."}`.
3. Abrir `http://127.0.0.1:9090/` no navegador:
   - Tentar autenticar com `token-errado` → acesso negado (`401`, credencial inválida).
   - Tentar autenticar com `agent-secret-token` → acesso negado (`403`, token de agente sem permissão administrativa).
   - Autenticar com `soc-admin-token` → painel operacional carrega com versão da política ativa, modo global, contadores e resumo de alertas.
   - Recarregar a aba (`F5`) → sessão permanece autenticada na aba ativa; clicar em **Sair** → retorna à tela de login e limpa `sessionStorage`.

---

### Cenário 2 — Triagem de Alertas, XSS Literal e Exportação Segura (`US2` / `SC-003`)

1. Injetar dois alertas de teste pela API de agente (incluindo tentativa simulada de XSS na URL e payload de fórmula CSV no campo `hostname`/`url`):
   ```bash
   curl -i -s -X POST http://127.0.0.1:9090/api/v1/alerts \
     -H "Authorization: Bearer agent-secret-token" \
     -H "Content-Type: application/json" \
     -d '{
       "id": "evt-webui-test-01",
       "username": "CORP\\maria.souza",
       "hostname": "WKS-SOC-01",
       "url": "https://pastebin.com/raw?q=<script>alert(1)</script>",
       "policy_version": "2026-12-06-v1",
       "rule_ids": ["AWS_KEY"],
       "action": "block",
       "masked_snippet": "AKIA****************"
     }'

   curl -i -s -X POST http://127.0.0.1:9090/api/v1/alerts \
     -H "Authorization: Bearer agent-secret-token" \
     -H "Content-Type: application/json" \
     -d '{
       "id": "evt-webui-test-02",
       "username": "CORP\\carlos.lima",
       "hostname": "WKS-FIN-02",
       "url": "=CMD('\''calc'\'')!A0",
       "policy_version": "2026-12-06-v1",
       "rule_ids": ["CORP_PASS"],
       "action": "alert_only",
       "masked_snippet": "Minh***************"
     }'
   ```
2. Na aba **Alertas** da interface web:
   - Verificar ordenação decrescente e distinção visual `block` vs. `alert_only`.
   - Clicar no evento `evt-webui-test-01` → a tag `<script>alert(1)</script>` aparece literalmente como texto no detalhe, sem execução no navegador.
   - Aplicar filtro da API (`action=block`, `limit=10`), testar busca textual local (`pastebin` / `AWS_KEY`) e ativar atualização automática.
   - Exportar **CSV** e **JSON**:
     - No JSON, confirmar preservação integral de `masked_snippet`.
     - No CSV, confirmar que a URL iniciada por `=` em `evt-webui-test-02` foi neutralizada com prefixo `'` (`"'=CMD..."`).

---

### Cenário 3 — Editor Visual, Simulador Local, Conflito de Versão e Publicação (`US3` / `SC-004`, `SC-005`, `SC-006`)

1. Na aba **Política**, adicionar o mesmo domínio em `monitored_domains` e `bypass_tls_domains` → confirmar alerta visual de precedência de `bypass_tls_domains`.
2. Abrir o **Simulador Local**:
   - Testar um domínio em bypass e um texto contendo `AKIAIOSFODNN7EXAMPLE` → confirmar decisão esperada antes de publicar.
3. Tentar publicar uma regra com regex inválida (ex.: `[invalida`):
   - **Esperado**: API retorna `400`, interface exibe a causa exata do erro e **preserva o rascunho em edição**.
4. Simular alteração concorrente via `curl` (como se outro analista ou Bot Telegram tivesse publicado nova versão):
   ```bash
   curl -s -X PUT http://127.0.0.1:9090/api/v1/policy \
     -H "Authorization: Bearer soc-admin-token" \
     -H "Content-Type: application/json" \
     -d '{
       "version": "2026-12-07-telegram-v2",
       "mode": "block",
       "monitored_domains": ["pastebin.com"],
       "bypass_tls_domains": ["update.microsoft.com"],
       "regex_rules": [{"id": "AWS_KEY", "pattern": "AKIA[0-9A-Z]{16}", "action": "block"}]
     }'
   ```
5. Corrigir a regex no rascunho ainda aberto no navegador e clicar em **Publicar Política**:
   - **Esperado**: a interface detecta que a versão ativa mudou (`2026-12-07-telegram-v2` vs. versão carregada inicialmente) e solicita decisão (**Recarregar** ou **Sobrescrever**); ao confirmar após revisar o resumo de alterações (diff), o `PUT` retorna `200 OK` e a nova versão aparece ativa em `GET /api/v1/policy`.

---

### Cenário 4 — Importação / Exportação JSON da Política (`US4`)

1. Na seção **JSON Avançado** da aba Política, clicar em **Baixar JSON** (ou **Copiar JSON**).
2. Alterar a versão e adicionar uma regra no arquivo/texto JSON e importar de volta na interface web.
3. **Esperado**: estrutura válida sincroniza imediatamente os campos no editor visual; JSON malformado exibe erro sintático preservando o rascunho anterior.

---

### Cenário 5 — Modo Desabilitado e Porta Dedicada SOC (`FR-001` / `SC-007`)

1. **Modo desabilitado (`--web-ui=false`)**:
   ```bash
   ./bin/anjo-c2 --listen 127.0.0.1:9090 --web-ui=false --bootstrap-policy configs/policy.example.json
   curl -i -s http://127.0.0.1:9090/
   curl -s http://127.0.0.1:9090/healthz
   ```
   - **Esperado**: `/` retorna `404 Not Found`; `/healthz` e `/api/v1/*` continuam respondendo normalmente.
2. **Modo porta dedicada SOC (`--web-listen`)**:
   ```bash
   ./bin/anjo-c2 --listen 0.0.0.0:9090 --web-listen 127.0.0.1:9091 --bootstrap-policy configs/policy.example.json
   curl -i -s http://127.0.0.1:9090/ | head -n 5
   curl -i -s http://127.0.0.1:9091/ | head -n 10
   ```
   - **Esperado**: porta `:9090` responde apenas à API (`/` retorna `404`), enquanto `:9091` serve a interface web e a API na mesma origem para o SOC.
