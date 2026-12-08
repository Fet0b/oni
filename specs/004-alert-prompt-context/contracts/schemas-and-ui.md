# Contratos de JSON Schemas e Interface Web (`004-alert-prompt-context`)

## 1. JSON Schemas Oficiais (`contracts/schemas/`)

### 1.1 `contracts/schemas/policy.schema.json`
Manter `additionalProperties: false` e adicionar duas propriedades opcionais compatíveis com políticas existentes:
- `capture_context`:
  - `"type": "boolean"`
  - `"default": true`
  - `"description": "Habilita captura de contexto textual sanitizado nos alertas (padrão true quando omitido)."`
- `max_context_bytes`:
  - `"type": "integer"`
  - `"minimum": 256`
  - `"maximum": 32768`
  - `"default": 8192`
  - `"description": "Tamanho máximo em bytes do contexto sanitizado capturado por alerta (padrão 8192; teto 32768)."`

### 1.2 `contracts/schemas/security-alert.schema.json`
Manter `additionalProperties: false` e adicionar duas propriedades opcionais:
- `sanitized_context`:
  - `"type": "string"`
  - `"description": "Contexto textual sanitizado do prompt/requisição (credenciais substituídas ou mascaradas)."`
- `context_truncated`:
  - `"type": "boolean"`
  - `"description": "Indica se o contexto sanitizado sofreu truncamento para respeitar o limite da política."`

---

## 2. Contrato de Interface Web do Control Plane (`internal/infrastructure/c2web`)

### 2.1 Segurança e CSP (Inviolável)
- Continua obedecendo estritamente `ContentSecurityPolicy` (`script-src 'self'`, `style-src 'self'`, zero inline scripts/styles).
- Renderização de `sanitized_context` em `#alert-context-pre` MUST usar exclusivamente `.textContent` (nunca `.innerHTML`).

### 2.2 Política — Controles de Captura de Contexto (`index.html`, `policy-logic.js`, `app.js`)
- `#policy-capture-context` (`<input type="checkbox">`): marcado por padrão quando `capture_context !== false`.
- `#policy-max-context-bytes` (`<input type="number" min="256" max="32768" step="256">`): valor padrão `8192`, desabilitado visualmente quando `#policy-capture-context` estiver desmarcado (mantendo o valor no JSON ou validando `256..32768` ao publicar/importar em `policy-logic.js`).
- `policy-logic.js`: incluir `capture_context` e `max_context_bytes` no parser/validador, normalização de rascunho e resumo do diff pré-publicação (`describePolicyDiff`).

### 2.3 Listagem de Alertas Leve e Modal Sob Demanda (`api.js`, `app.js`, `index.html`, `styles.css`)
- **Tabela de Alertas (`#alerts-tbody`)**:
  - Exibe coluna/badge discreto indicando disponibilidade (`Contexto` quando `alert.has_context === true` ou `Contexto (truncado)` se `context_truncated === true`, e `—` quando `false`). Não carrega o texto completo na listagem.
- **Cliente API (`api.js`)**:
  - Novo método `getAlertDetail(id)` → `GET /api/v1/alerts/{id}` com Bearer token administrativo.
- **Modal de Detalhes (`#alert-modal`)**:
  - Novo bloco `#alert-context-section` abaixo dos metadados / seção de segredo:
    - Cabeçalho com `#alert-context-truncated-badge` (visível apenas quando `context_truncated === true`: `"Truncado no limite da política"`).
    - `#alert-context-status`: exibe `"Carregando contexto sanitizado..."` durante o fetch, ou aviso `"Contexto de prompt indisponível (evento legado, binário ou captura desativada)."` quando `alert.has_context === false` (sem chamar `GET /api/v1/alerts/{id}`).
    - `<pre id="alert-context-pre">`: recebe o `sanitized_context` exclusivamente via `el.textContent = detail.sanitized_context || ""`, com `white-space: pre-wrap; word-break: break-word; max-height: 260px; overflow-y: auto` estilizado para `[data-theme="oni-purple-ops"]` e `[data-theme="classic-corporate"]`.
    - Caso o fetch falhe por erro de rede/HTTP, exibe mensagem de erro controlada em `#alert-context-status` sem quebrar os demais botões do modal (inclusive **Revelar Credencial**).

### 2.4 Exportação Auditada (`alerts-export.js`, `app.js`)
- Incluir `sanitized_context` e `context_truncated` no JSON e como colunas do CSV exportado (sempre passando `sanitized_context` por `sanitizeCSVCell` para neutralizar `=`, `+`, `-`, `@`, `\t`, `\r` iniciais).
- Alertas legados ou binários exportam `sanitized_context: ""` e `context_truncated: false`.
