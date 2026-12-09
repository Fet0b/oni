# Contrato de Interface Web do Painel (`c2web`)

**Feature**: `005-panel-prompt-parsing`  
**Escopo**: Modal `#alert-modal` em `internal/infrastructure/c2web/static/` (`index.html`, `assets/styles.css`, `assets/app.js`, `handler_test.go`).

## 1. Elementos DOM em `#alert-context-section`

| Seletor | Tipo | Função |
|---|---|---|
| `#alert-context-section` | Container | Seção dedicada ao contexto sanitizado do prompt dentro de `#alert-modal` |
| `#alert-context-parse-badge` | `<span>` (`badge`) | Exibe discretamente a origem atual (`Extraído: chatgpt.com`, `Extraído: genérico` ou `Payload bruto`) |
| `#alert-context-toggle-raw-btn` | `<button type="button">` | Botão **Ver bruto** (`"Ver bruto"` ↔ `"Ver prompt extraído"`), visível apenas quando `parse_mode !== "raw"` e `parsed_prompt` não vazio |
| `#alert-context-truncated-badge` | `<span>` (`badge badge-warn`) | Mantido da feature 004; indica truncamento quando `context_truncated === true` |
| `#alert-context-status` | `<p>` | Mensagens de carregamento, ausência de contexto legado/binário ou erro de API |
| `#alert-context-pre` | `<pre>` | Área monoespaçada exibindo exclusivamente via `.textContent` o prompt extraído ou o payload bruto sanitizado |

---

## 2. Matriz de Comportamento por Cenário

| Cenário | `#alert-context-pre` | `#alert-context-parse-badge` | `#alert-context-toggle-raw-btn` | `#alert-context-status` |
|---|---|---|---|---|
| **Carregando detalhe** | Oculto (`""`) | Oculto | Oculto | `"Carregando contexto sanitizado..."` |
| **Legado / sem contexto (`has_context === false`)** | Oculto (`""`) | Oculto | Oculto | `"Contexto de prompt indisponível (evento legado, binário ou captura desativada)."` |
| **Parsing específico (`chatgpt.com`) — estado padrão** | `detail.parsed_prompt` | Visível: `"Extraído: chatgpt.com"` | Visível: `"Ver bruto"` | Oculto |
| **Parsing genérico — estado padrão** | `detail.parsed_prompt` | Visível: `"Extraído: genérico"` | Visível: `"Ver bruto"` | Oculto |
| **Usuário clicou em "Ver bruto"** | `detail.sanitized_context` | Visível: `"Payload bruto"` | Visível: `"Ver prompt extraído"` | Oculto |
| **Fallback (`parse_mode === "raw"`)** | `detail.sanitized_context` | Visível: `"Payload bruto"` | Oculto | Oculto |

---

## 3. Invariantes de Segurança, Estado e Temas

1. **Anti-XSS e CSP Estrita (`FR-008`)**:
   - Proibido usar `.innerHTML`, `.outerHTML`, `document.write`, `eval(` ou `new Function(` (`TestEmbeddedAssetsStaticSecurityAudit` deve continuar verde).
   - Tanto `parsed_prompt` quanto `sanitized_context` são atribuídos exclusivamente via `preEl.textContent = ...`.
2. **Segregação de Segredos em Texto Claro (`FR-007`)**:
   - O botão **Ver bruto** nunca invoca `POST /api/v1/alerts/{id}/reveal` nem exibe `raw_secret`.
3. **Reset de Estado (`FR-010`)**:
   - Abrir qualquer alerta no modal ou fechar `#alert-modal` reinicia `alertModalContextView.showingRaw = false` antes da nova renderização.
4. **Temas**:
   - Badges e botão **Ver bruto** devem usar exclusivamente CSS custom properties existentes (`--surface`, `--border`, `--text`, `--accent`, etc.) compatíveis com `[data-theme="oni-purple-ops"]` e `[data-theme="classic-corporate"]`.
