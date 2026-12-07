# Research & Technical Decisions: Interface Web do Plano de Controle (C2)

**Branch**: `002-c2-web-ui` | **Date**: 2026-12-07 | **Plan**: [plan.md](./plan.md)

Este documento consolida as decisões técnicas da Fase 0 para integrar uma interface web administrativa ao módulo `cmd/c2`, consumindo exclusivamente a API REST já existente (`internal/infrastructure/c2api`) sem violar as fronteiras DDD nem o empacotamento Go puro (`CGO_ENABLED=0`).

---

## 1. Stack Frontend e Empacotamento Autocontido (`//go:embed`)

- **Decision**: Construir uma Single-Page Application (SPA) leve em **HTML5 semântico + CSS3 moderno (zero CDNs externos) + JavaScript ES Modules puro** (sem Node.js, npm ou bundler), embutida diretamente no binário `anjo-c2` por meio de `//go:embed` (`embed.FS`) no pacote `internal/infrastructure/c2web`.
- **Rationale**:
  - Mantém compilação estática em Go puro (`CGO_ENABLED=0`) e cross-compilation Linux → Windows (`GOOS=windows GOARCH=amd64`) sem ferramentas extras no ambiente.
  - Preserva a imagem Docker *distroless* (`gcr.io/distroless/static-debian12:nonroot`) sem shell e sem novos containers/serviços.
  - Atende à operação em redes corporativas isoladas (*air-gapped* / sem acesso à internet pública), pois 100% dos estilos, ícones SVG inline e scripts são servidos a partir do próprio `anjo-c2`.
  - Elimina risco de cadeia de suprimentos de pacotes JavaScript de terceiros e mantém a esteira `./scripts/ci-local.sh` rápida e autônoma.
- **Alternatives considered**:
  - *React/Vue/Vite compilados em etapa multi-stage no Dockerfile*: introduz Node.js/npm no build, exige manutenção de lockfile JS e dificulta `go build ./cmd/c2` direto no host.
  - *Go `html/template` com renderização server-side (SSR)*: exigiria múltiplos formulários POST no servidor (violando a restrição de consumir a API REST existente sem criar novos endpoints de negócio) e tornaria menos fluido o editor de política com rascunho local, simulador e diff pré-publicação.

---

## 2. Modos de Exposição HTTP e Isolamento de Porta para o SOC

- **Decision**: Adicionar ao `cmd/c2/main.go` duas configurações opcionais com suporte a flag e variável de ambiente:
  - `--web-ui` / `C2_WEB_UI` (`bool`, padrão `true`)
  - `--web-listen` / `C2_WEB_LISTEN` (`string`, padrão `""`)

  Combinadas, determinam exatamente 3 modos operacionais:
  1. **Integrado (padrão: `--web-ui=true`, `--web-listen=""`)**: o único `http.Server` em `--listen` (padrão `:9090`) utiliza um handler composto (`c2web.NewCompositeHandler`) onde `/healthz` e `/api/*` são despachados exclusivamente para `c2api.NewRouter(...)` e o restante (`/`, `/assets/*`) é servido por `c2web.NewHandler()`.
  2. **Desabilitado (`--web-ui=false`)**: o servidor em `--listen` monta exclusivamente `c2api.NewRouter(...)`, preservando comportamento idêntico ao anterior (requisições para `/` retornam `404`).
  3. **Porta Dedicada SOC (`--web-ui=true`, `--web-listen` preenchido e diferente de `--listen`)**: o servidor principal em `--listen` expõe **apenas** `c2api.NewRouter(...)` para os agentes (sem interface web), enquanto um segundo `http.Server` escutando em `--web-listen` (ex.: `127.0.0.1:9091`) serve `c2web` + `c2api` compartilhando exatamente as mesmas instâncias em memória (`PolicyCache`, `ManagePolicy`, `IngestAlert`, `AuthConfig`), ambos gerenciados com encerramento gracioso simultâneo via `context.Context` e `sync.WaitGroup`. Caso `--web-listen` seja igual a `--listen`, normaliza automaticamente para o modo Integrado evitando erro de *port bind* duplicado.
- **Rationale**: Atende diretamente à clarificação Q1 (Opção B) e ao requisito `FR-001`. Oferece experiência imediata zero-config em desenvolvimento/homelab e isolamento completo em produção sem precisar configurar CORS (mesma origem na porta dedicada do SOC).
- **Alternatives considered**:
  - *Servir apenas arquivos estáticos na porta dedicada apontando para `--listen` via CORS*: quebraria cenários onde um reverse proxy bloqueia rotas admin na porta pública dos agentes e adicionaria complexidade desnecessária de cabeçalhos CORS.
  - *Exigir porta separada sempre*: pioraria o Quick Start e exigiria publicar mais uma porta no Docker Compose padrão.

---

## 3. Autenticação Administrativa e Sessão na Aba Ativa (`sessionStorage`)

- **Decision**: Validar a credencial informada na tela de login executando uma chamada administrativa real `GET /api/v1/alerts?limit=1` com o cabeçalho `Authorization: Bearer <token>`:
  - `200 OK`: credencial administrativa válida → armazena o token em `window.sessionStorage` (chave `anjo_c2_admin_token`), que sobrevive a recarregamentos (F5) na mesma aba sem expiração automática por inatividade (Q2 Opção B), sendo limpo ao fechar a aba, clicar em **Sair** ou receber `401`/`403` em qualquer requisição subsequente.
  - `401 Unauthorized`: credencial ausente ou inválida → exibe erro específico de autenticação inválida.
  - `403 Forbidden`: credencial reconhecida pelo `RequireAdmin` (`internal/infrastructure/c2api/auth_middleware.go`) como token de agente de estação → recusa o acesso exibindo mensagem explícita de falta de permissão administrativa.
- **Rationale**: `GET /api/v1/policy` aceita tanto token de agente quanto de admin (`RequireAgentOrAdmin`), portanto não distinguiria um token de agente de um token administrativo. Já `GET /api/v1/alerts?limit=1` exige estritamente `RequireAdmin`, cumprindo `FR-004`, `FR-005` e `FR-006` sem criar nenhum endpoint `/login` novo (`FR-002`).
- **Alternatives considered**:
  - *Criar `POST /api/v1/auth/login` com cookie `HttpOnly`*: exigiria alterar o contrato da API existente.
  - *Usar `localStorage`*: persistiria a credencial após fechar o navegador, violando `FR-006`.
  - *Validar contra `GET /api/v1/policy`*: permitiria que um `C2_AGENT_TOKEN` entrasse na interface para só falhar ao carregar alertas ou publicar políticas.

---

## 4. Detecção de Conflito de Versão Antes da Publicação (`ETag` / `If-None-Match`)

- **Decision**: Ao carregar a política ativa no editor, a interface registra `loadedVersion` (`policy.version`). Ao acionar a publicação (`PUT /api/v1/policy`), executa antes uma verificação condicional `GET /api/v1/policy` com `If-None-Match: "<loadedVersion>"`:
  - `304 Not Modified`: a versão no C2 não mudou desde a abertura do editor → exibe o resumo estruturado de alterações (diff) para confirmação explícita e publica.
  - `200 OK` com `version !== loadedVersion`: detecta que a política foi alterada externamente (ex.: por outro analista ou via Bot do Telegram) e exibe alerta de conflito oferecendo **Recarregar política atual** ou **Sobrescrever com meu rascunho mesmo assim**.
- **Rationale**: Reutiliza exatamente o mecanismo de `ETag` / `304` já exposto por `internal/infrastructure/c2api/router.go`, satisfazendo `FR-014` e `SC-006` sem alterar o servidor.
- **Alternatives considered**:
  - *Publicar `PUT /api/v1/policy` diretamente*: poderia sobrescrever silenciosamente alterações feitas pelo SOC via Telegram.
  - *Adicionar suporte a `If-Match` no backend*: alteraria o contrato REST atual.

---

## 5. Simulador Local de Domínios e Regras (`policy-logic.js`)

- **Decision**: Implementar um módulo puro `policy-logic.js` no frontend que replica fielmente as regras de negócio de `internal/domain/policy.go`, `rule.go` e `inspection.go`:
  - Normalização de host (minúsculas, remoção de porta/colchetes IPv6/ponto final) e correspondência exata ou curinga `*.dominio.com` (exigindo o separador `.`).
  - Precedência de domínio: `bypass_tls_domains` vence sempre; `monitored_domains` vazia inspeciona tudo fora de bypass; caso contrário exige match em `monitored_domains`.
  - Precedência de decisão: se `mode === "alert_only"`, todas as regras acionadas resultam em `alert_only`; caso contrário, `block` prevalece sobre `alert_only`.
  - Avaliação das `regex_rules` sobre texto de amostra via `new RegExp(pattern)` protegido por `try/catch`, exibindo aviso transparente sempre que uma expressão utilizar construções exclusivas do motor RE2 do Go (ex.: flags inline `(?i)`, `(?m)`, `(?s)` ou âncoras `\A`, `\z`), lembrando que a validação definitiva ocorre no C2 ao publicar.
- **Rationale**: Atende `FR-019` (Q3 Opção B) 100% localmente sem adicionar novos endpoints de simulação ao backend.
- **Alternatives considered**:
  - *Novo endpoint `POST /api/v1/policy/simulate`*: violaria a restrição de consumir apenas a API já desenvolvida (`FR-002`).

---

## 6. Segurança em Navegador: CSP, Prevenção de XSS e Neutralização de CSV

- **Decision**:
  1. **Cabeçalhos HTTP obrigatórios** emitidos por `internal/infrastructure/c2web/handler.go`:
     - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
     - `X-Content-Type-Options: nosniff`
     - `X-Frame-Options: DENY`
     - `Referrer-Policy: no-referrer`
     - `Cache-Control: no-store` para `index.html` (e `no-cache` para assets estáticos, garantindo atualização imediata após upgrade de versão do `anjo-c2`).
  2. **Renderização DOM segura**: toda inserção de dados vindos da API (`url`, `username`, `hostname`, `masked_snippet`, `rule_ids`, mensagens de erro) deve usar exclusivamente `textContent` / `createTextNode` (proibido `innerHTML` com interpolação de dados dinâmicos).
  3. **Exportação segura**: módulo `alerts-export.js` gerando JSON formatado e CSV compatível com RFC 4180, neutralizando células iniciadas por `=`, `+`, `-`, `@`, `\t` ou `\r` com prefixo `'` antes do escape CSV (*CSV / Formula Injection prevention*).
- **Rationale**: Dados exibidos na tela de alertas vêm de tráfego externo capturado nas estações Windows, sendo superfície direta de XSS armazenado e ataques de planilha (`FR-010`, `FR-017`, `FR-020`).
- **Alternatives considered**:
  - *Sanitização manual via regex para `innerHTML`*: frágil frente a variações de payload HTML/SVG em comparação ao uso estrito de `textContent` + CSP sem `unsafe-inline`.

---

## 7. Testes Automatizados e Garantia de CI Local-First

- **Decision**:
  - `internal/infrastructure/c2web/handler_test.go`: testes *table-driven* verificando entrega do `index.html` e assets, cabeçalhos de segurança obrigatórios, recusa `405` em métodos não-GET/HEAD, `404` em caminhos inexistentes, isolamento estrito de rotas no `NewCompositeHandler` (`/healthz` e `/api/v1/*`, inclusive sub-rotas desconhecidas `/api/v1/nao-existe`, sempre vão para a API e nunca retornam HTML), e verificação estática sobre o `embed.FS` garantindo ausência de referências externas (`http://`/`https://` em tags `<script>`/`<link>`) e ausência de `innerHTML` dinâmico.
  - `cmd/c2/main_test.go`: testes *table-driven* cobrindo os 3 modos de exposição (`integrated`, `disabled`, `dedicated`) com servidores `httptest` / listeners reais efêmeros (`127.0.0.1:0`), confirmando que no modo `dedicated` a porta principal dos agentes bloqueia `/` (`404`) enquanto a porta dedicada serve a UI + API compartilhando o mesmo estado em memória.
- **Rationale**: Garante cobertura automatizada executável com `go test -race ./...` dentro de `./scripts/ci-local.sh` sem depender de navegador headless ou runtime Node.js.
- **Alternatives considered**:
  - *Testes E2E com Playwright/Puppeteer no CI*: introduziria dependência pesada de Node/Chromium fora do ecossistema Go puro do repositório.
