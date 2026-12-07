# Data Model: Interface Web do Plano de Controle (C2)

**Branch**: `002-c2-web-ui` | **Date**: 2026-12-07 | **Plan**: [plan.md](./plan.md)

Este documento descreve as entidades de estado, configuração e exibição manipuladas pela interface web do C2 e pelo seu adaptador de hospedagem (`internal/infrastructure/c2web`), espelhando integralmente os contratos existentes em [c2-api.yaml](../../specs/001-endpoint-dlp-swg/contracts/c2-api.yaml) sem introduzir novas tabelas ou endpoints no servidor.

---

## 1. Configuração de Hospedagem (`WebUIConfig` — `cmd/c2`)

Controla como o binário `anjo-c2` expõe a interface web em tempo de execução.

| Campo | Flag / Env | Tipo | Padrão | Validação / Regra |
|-------|------------|------|--------|-------------------|
| `Enabled` | `--web-ui` / `C2_WEB_UI` | `bool` | `true` | Quando `false`, nenhuma rota web é montada (apenas `c2api`). |
| `DedicatedListenAddr` | `--web-listen` / `C2_WEB_LISTEN` | `string` | `""` | Endereço `host:port` exclusivo do SOC. Se igual ao `--listen` após normalização, colapsa para o modo integrado. |
| `ExposureMode` *(derivado)* | — | `enum` | `integrated` | `disabled` (`!Enabled`); `dedicated` (`Enabled && DedicatedListenAddr != "" && != ListenAddr`); `integrated` (caso contrário). |

---

## 2. Sessão Administrativa do SOC (`SOCSession` — Navegador)

Estado mantido exclusivamente na aba ativa do navegador via `window.sessionStorage` (chave `anjo_c2_admin_token`).

| Campo | Tipo | Descrição |
|-------|------|-----------|
| `token` | `string` | Credencial Bearer administrativa informada no login (`sessionStorage`, nunca `localStorage`, nunca URL). |
| `authenticated` | `boolean` | Indica se o token passou por validação contra `GET /api/v1/alerts?limit=1`. |
| `authError` | `string \| null` | Mensagem exibida no formulário de login (diferenciando `401` credencial inválida de `403` token de agente). |

### Transições de Estado

```text
[Unauthenticated]
   │ (Submete token → GET /api/v1/alerts?limit=1)
   ▼
[Validating] ──(401 / 403 / erro rede)──▶ [Unauthenticated + authError]
   │ (200 OK → grava sessionStorage)
   ▼
[Authenticated]
   ├─(Recarrega página / F5)──────────────▶ Revalida silenciosamente token do sessionStorage → [Authenticated]
   ├─(Qualquer chamada API retorna 401/403)▶ Limpa sessionStorage + estado em memória → [Unauthenticated + aviso]
   └─(Clique em "Sair" ou fechar aba)──────▶ Limpa sessionStorage + estado em memória → [Unauthenticated]
```

---

## 3. Status Operacional do C2 (`C2HealthStatus`)

Obtido via `GET /healthz` (público, consultado na tela de login, na barra superior e sob demanda).

| Campo | Origem JSON | Tipo | Descrição |
|-------|-------------|------|-----------|
| `status` | `status` | `"ok" \| "offline" \| "error"` | Saúde do servidor C2. |
| `policyVersion` | `policy_version` | `string` | Versão da política ativa atualmente em memória no C2. |
| `checkedAt` | *(cliente)* | `Date` | Instante da última verificação no navegador. |

---

## 4. Política de Segurança Ativa e Rascunho (`Policy` & `PolicyDraft`)

Espelha o contrato `Policy` de `c2-api.yaml`:

| Campo | Tipo | Regras de Domínio (espelhadas de `internal/domain`) |
|-------|------|------------------------------------------------------|
| `version` | `string` | Obrigatório, não vazio após `trim`. Sugestão automática no cliente quando houver edições: `<YYYYMMDDTHHMMSSZ>-web` ou incremento sequencial distinto de `loadedVersion`. |
| `mode` | `"block" \| "alert_only"` | Obrigatório. Quando `"alert_only"`, todas as regras acionadas são rebaixadas para auditoria sem bloqueio. |
| `monitored_domains` | `string[]` | Domínios exatos (`pastebin.com`) ou curingas (`*.transfer.sh`). Lista vazia `[]` é válida e significa inspecionar todo tráfego fora de `bypass_tls_domains`. |
| `bypass_tls_domains` | `string[]` | Domínios exatos ou curingas com **precedência máxima** sobre `monitored_domains`. |
| `regex_rules` | `RegexRule[]` | Lista de objetos `{ id: string, pattern: string, action: "block" \| "alert_only" }`. `id` deve ser único e não vazio; `pattern` não vazio e válido em RE2 (validado atomicamente pelo C2 no `PUT`). |

### Estado de Edição do Editor (`PolicyEditorState`)

| Campo | Tipo | Descrição |
|-------|------|-----------|
| `activePolicy` | `Policy \| null` | Último retrato confirmado pelo C2. |
| `loadedVersion` | `string` | Versão original carregada ao abrir/recarregar o editor (usada no `If-None-Match` para detecção de conflito). |
| `draftPolicy` | `Policy` | Cópia mutável editada pelo analista no editor visual ou no modo JSON avançado. |
| `isDirty` | `boolean` | Verdadeiro quando `draftPolicy` difere estruturalmente de `activePolicy`. |
| `domainOverlaps` | `string[]` | Padrões normalizados presentes simultaneamente em `monitored_domains` e `bypass_tls_domains` (gera alerta visual de precedência). |
| `rawJSONText` | `string` | Representação textual formatada sincronizada com `draftPolicy` para importação/exportação/edição avançada. |

### Ciclo de Publicação com Prevenção de Conflito

```text
[Clean] ──(Edição visual ou importação JSON válida)──▶ [Dirty]
                                                          │
                                          (Clique em "Publicar Política")
                                                          ▼
                                            [CheckingConflict: GET If-None-Match]
                                             ├──(200 com version != loadedVersion)──▶ [ConflictPrompt: Recarregar ou Sobrescrever]
                                             └──(304 Not Modified ou confirmação)───▶ [ConfirmDiffModal]
                                                                                          │
                                                                             (Confirmação explícita → PUT /api/v1/policy)
                                                                              ├──(200 OK)──▶ [Clean (nova activePolicy)]
                                                                              └──(400/5xx)─▶ [Dirty + ErrorBanner intacto]
```

---

## 5. Resumo de Alterações Pré-Publicação (`PolicyDiffSummary`)

Calculado no cliente comparando `activePolicy` vs. `draftPolicy` antes da confirmação de envio (`FR-014`):

- `versionChange`: `{ from: string, to: string, sameVersionWarning: boolean }`
- `modeChange`: `{ changed: boolean, from: PolicyMode, to: PolicyMode, downgradeToAuditWarning: boolean }`
- `monitoredDomains`: `{ added: string[], removed: string[] }`
- `bypassDomains`: `{ added: string[], removed: string[] }`
- `regexRules`: `{ added: RegexRule[], removed: RegexRule[], modified: Array<{ before: RegexRule, after: RegexRule }> }`

---

## 6. Simulador Local (`SimulationInput` & `SimulationResult`)

Opera exclusivamente sobre `draftPolicy` no navegador (`FR-019`):

| Estrutura | Campos | Observação |
|-----------|--------|------------|
| `SimulationInput` | `sampleDomain: string`, `sampleText: string` | Aceita host com ou sem porta/URL parcial; normaliza antes de comparar. |
| `SimulationResult` | `normalizedHost: string`, `domainDecision: "bypass_tls" \| "inspect" \| "passthrough"`, `matchedDomainPattern: string \| null`, `matchedRules: Array<{ id, pattern, ruleAction, effectiveAction, matchPreview }>`, `finalAction: "allow" \| "alert_only" \| "block"`, `warnings: string[]` | Em `warnings`, sinaliza padrões inválidos em JS RegExp ou construções exclusivas RE2 (`(?i)`, `(?m)`, `(?s)`, `\A`, `\z`) cuja validação final cabe ao motor do C2. |

---

## 7. Alertas de Segurança, Filtros e Exportação (`SecurityAlert`, `AlertQueryFilter`, `Export`)

Espelha `SecurityAlert` de `c2-api.yaml`:

| Campo | Tipo | Regra de Exibição e Segurança |
|-------|------|-------------------------------|
| `id` | `string` | Texto literal (`textContent`). |
| `timestamp` | `string (ISO-8601)` | Exibido formatado no fuso local com timestamp completo no detalhe. |
| `username` | `string` | Texto literal (ex.: `CORP\joao.silva` ou `SYSTEM`). |
| `hostname` | `string` | Texto literal. |
| `url` | `string` | Texto literal; nunca convertido em link clicável `javascript:` ou HTML não-escapado. |
| `policy_version` | `string` | Texto literal. |
| `rule_ids` | `string[]` | Lista de identificadores de regras acionadas. |
| `action` | `"block" \| "alert_only"` | Badge visual distinguindo bloqueio de auditoria. |
| `masked_snippet` | `string` | Exibido integralmente como recebido (já mascarado: 4 chars + `*` ou `****`). |

### Filtros e Busca Local

- **Parâmetros enviados à API (`GET /api/v1/alerts`)**: `hostname` (exato), `username` (exato), `action` (`"" \| "block" \| "alert_only"`), `limit` (`1..500`, padrão `50`).
- **Controles exclusivamente locais (cliente)**:
  - `localSearch`: texto livre *case-insensitive* aplicado sobre `url`, `rule_ids`, `policy_version`, `hostname`, `username` e `masked_snippet`.
  - `autoRefreshEnabled`: booleano (padrão `false`) com intervalo selecionável (`10s`, `30s`, `60s`, padrão `30s`).
  - `selectedAlertId`: identificador do alerta aberto no painel/modal de detalhes.

### Contrato de Exportação (`alerts-export.js`)

- **JSON**: array dos alertas atualmente visíveis após filtro da API + busca local, mantendo todos os campos originais mascarados.
- **CSV (RFC 4180 + Anti-Formula-Injection)**:
  - Colunas: `id,timestamp,action,username,hostname,policy_version,rule_ids,url,masked_snippet` (`rule_ids` unidas por `|`).
  - Qualquer valor string que comece com `=`, `+`, `-`, `@`, `\t` ou `\r` recebe o prefixo `'` antes de ser envolvido por aspas duplas (escapando `"` como `""`), neutralizando execução de fórmulas em Excel/LibreOffice/Sheets (`FR-020`).
