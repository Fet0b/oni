# Contratos de JSON Schemas e Interface Web (`003-redaction-themes-cleartext`)

## 1. JSON Schemas Oficiais (`contracts/schemas/`)

### 1.1 `contracts/schemas/rule.schema.json`
- `action.enum`: expandir de `["block", "alert_only"]` para `["block", "replace", "alert_only"]`.
- Novo campo opcional `replacement`:
  - `type: "string"`
  - `description`: texto substituto usado quando `action == "replace"`.
- Restrição condicional Draft 2020-12 (`allOf` / `if` / `then`):
  - Quando `action == "replace"`, `replacement` MUST ser `required` e possuir `pattern: "\\S"` (não vazio e não composto apenas por espaços).

### 1.2 `contracts/schemas/security-alert.schema.json`
- `action.enum`: expandir de `["block", "alert_only"]` para `["block", "replace", "alert_only"]`.
- Novo campo opcional `raw_secret`:
  - `type: "string"`
  - `description`: valor original da credencial capturada em texto claro para revelação/exportação auditada no Control Plane (omitido em eventos legados).

---

## 2. Contrato de Interface Web do Control Plane (`internal/infrastructure/c2web`)

### 2.1 Segurança e CSP (Inviolável)
- Continua obedecendo estritamente `ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"`.
- Zero `<style>`, `style=`, `<script>` inline, `@import` ou URLs externas.
- Zero `.innerHTML`, `.outerHTML`, `document.write`, `eval(` ou `new Function(`.

### 2.2 Botão de Configurações e Seletor de Temas (`US3`)
- Botão `#settings-btn` na `.topbar-right` (visível em todo o workspace autenticado; opcionalmente acessível também no login se útil, mantendo consistência no cabeçalho principal).
- Modal `#settings-modal` com seleção explícita entre:
  - `oni-purple-ops`: **Oni Purple Ops** (tema escuro terminal padrão atual)
  - `classic-corporate`: **Corporativo Clássico** (tema claro empresarial sóbrio, superfícies `#f5f7fa` / `#ffffff`, texto `#111827`, bordas `#d0d7de`, primária `#1d4ed8`, fonte sans-serif corporativa)
- Aplicação instantânea via `document.documentElement.setAttribute("data-theme", theme)` preservando `state.draftPolicy`, filtros e aba ativa.
- Persistência via `localStorage` (`oni_cp_theme`) com fallback em memória quando bloqueado.

### 2.3 Regras de Substituição (`replace`) no Editor e Simulador (`US1`)
- Select `#rule-action-select`: opções `block`, `replace`, `alert_only`.
- Campo `#rule-replacement-input` (exibido/habilitado quando `action === "replace"`, validado como obrigatório não vazio após `trim()`).
- Coluna/detalhe na tabela `#rules-tbody` exibindo o `replacement` configurado quando `action === "replace"`.
- Em `#policy-mode-warning` (quando `mode === "alert_only"`): atualizar mensagem para informar explicitamente que bloqueios estão suspensos, **mas regras de substituição (`replace`) continuam ativas em trânsito**.
- No simulador local (`simulatePolicy`): aplicar `block > replace > alert_only`, ignorar substituição em `bypass_tls_domains` e renderizar a prévia do texto já substituído no bloco `#sim-result-box`.

### 2.4 Revelação Sob Demanda e Exportação Auditada (`US2`)
- Na tabela de alertas (`#alerts-tbody` e `#overview-alerts-tbody`), a coluna exibe `masked_snippet` por padrão.
- No modal de detalhes `#alert-modal`:
  - Exibe `masked_snippet` por padrão.
  - Quando `alert.has_raw_secret === true`: exibe os botões **Revelar Credencial** e **Copiar** habilitados. Se o segredo ainda não tiver sido carregado durante a abertura atual do modal, clicar em qualquer um dos dois dispara `POST /api/v1/alerts/{id}/reveal` uma única vez (gerando 1 registro `reveal_secret` em `audit_logs`) e mantém o `raw_secret` apenas em memória local do modal enquanto aberto (permitindo copiar ou alternar ocultar/exibir sem duplicar registros de auditoria). Ao fechar o modal, o valor em texto claro é descartado da memória.
  - Quando `alert.has_raw_secret === false`: exibe aviso discreto `"Credencial em texto claro indisponível (evento legado)."` mantendo o `masked_snippet`.
- Nos botões `#export-csv-btn` e `#export-json-btn`:
  - Chamam `GET /api/v1/alerts/export` (com os filtros ativos + `format=csv|json`), aplicando em seguida o filtro textual local (`filterAlertsLocally`), preservando `sanitizeCSVCell` e incluindo a coluna/campo `raw_secret`.
