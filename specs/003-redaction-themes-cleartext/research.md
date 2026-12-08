# Phase 0 Research: Configurações de Tema, Substituição de Credenciais em Trânsito e Exibição em Texto Claro no Painel

**Feature**: `003-redaction-themes-cleartext`  
**Date**: 2026-12-07  
**Spec**: [spec.md](spec.md)

## 1. Substituição de Credenciais em Trânsito (`replace`) no Domínio e Proxy

- **Decision**: Introduzir `RuleActionReplace = "replace"` em `internal/domain/rule.go` com campo `Replacement string \`json:"replacement,omitempty"\`` (obrigatório quando `action == "replace"`, validado em `Compile()` via `ErrEmptyRuleReplacement`) e promover `DecisionReplace = "replace"` em `internal/domain/alert.go` e `internal/domain/inspection.go`. No motor de avaliação (`Policy.Evaluate`), aplicar precedência determinística `block > replace > alert_only > allow`; em modo global `PolicyModeAlertOnly`, apenas `RuleActionBlock` é rebaixado para `RuleActionAlertOnly`, preservando `RuleActionReplace` ativa (`FR-008`).
- **Rationale**: Manter a regra de precedência e a compilação/validação RE2 inteiramente em `internal/domain` preserva o isolamento de domínio puro (zero deps externas) e garante que decisões em RAM continuem 100% locais e *thread-safe* no Data Plane. Rebaixar somente `block` em `alert_only` atende diretamente `FR-008`, garantindo que ferramentas de IA não recebam credenciais mesmo durante janelas de auditoria.
- **Alternatives considered**:
  - *Rebaixar `replace` para `alert_only` em modo global `alert_only`*: rejeitada por decisão do mantenedor (`Q1: C`), pois exporia tokens reais a IAs durante testes de política.
  - *Executar a substituição apenas em `internal/infrastructure/proxy`*: rejeitada por violar o Princípio I (regras de negócio e validação devem residir em `internal/domain`, permitindo inclusive testes unitários puros e espelhamento no simulador).

## 2. Reescrita Segura de Payloads HTTP/HTTPS (Texto, JSON, Gzip e URL)

- **Decision**:
  1. Usar `re.ReplaceAllLiteralString` *in-place* (nunca `ReplaceAllString`) para impedir que caracteres `$1`/`$name` no texto substituto sejam interpretados como *backreferences* de regex e preservar rigorosamente a ordem original do texto/prompt enviado pelo usuário.
  2. Quando `Content-Type` for JSON (`application/json` ou sufixo `+json`), escapar o texto substituto para string JSON válida (`"`, `\`, `\n`, `\r`, `\t`) antes de substituir o trecho casado, evitando quebrar prompts estruturados enviados a APIs de IA.
  3. Quando `Content-Encoding` for `gzip` (em conteúdos inspecionados dentro do teto `maxInspectBytes`), descompactar a amostra com `compress/gzip` protegido por `io.LimitReader(gz, maxInspectBytes+1)` (prevenção contra *zip bomb*), aplicar as substituições sobre o texto descompactado, recomprimir com `gzip.NewWriter` caso modificado e atualizar `Content-Length` / `ContentLength` no `outReq` removendo `Transfer-Encoding` incompatível. Payloads binários ou truncados (`BodyTruncated == true`) não sofrem reescrita parcial (*fail-open* de reescrita mantendo envio íntegro e gerando alerta se aplicável).
  4. Para matches em `LocationURL`, substituir as ocorrências literais na URL encaminhada (`ReplacedURL`), mantendo `MaskedURL` mascarada no alerta registrado.
- **Rationale**: Clientes modernos e APIs de IA frequentemente enviam prompts em `application/json` e/ou comprimidos com `gzip`. Sem escaping JSON e recompressão/recálculo de `Content-Length`, o servidor de destino rejeitaria a requisição com `400 Bad Request` ou falharia na decodificação de frame HTTP.
- **Alternatives considered**:
  - *Recusar ou remover `Accept-Encoding` / não suportar `gzip` em requests*: inviável em clientes HTTP que já enviam o corpo comprimido na origem.
  - *Reescrever stream via `io.MultiReader` quando `BodyTruncated == true`*: arriscaria corromper payloads grandes ou JSON parcial; preservar a integridade byte a byte acima do teto respeita o Princípio III.

## 3. Captura, Armazenamento, Revelação Sob Demanda e Exportação Auditada em Texto Claro

- **Decision**:
  1. Adicionar `RawSecret string \`json:"raw_secret,omitempty"\`` em `domain.SecurityAlert`, preenchido na origem por `InspectRequestUseCase` consolidando todos os segredos únicos capturados na requisição na ordem exata de aparição enviada pelo usuário (separados por `\n` quando houver múltiplos), e persistido na fila offline `bbolt` e no PostgreSQL (`alerts.raw_secret TEXT NOT NULL DEFAULT ''`).
  2. **Segregação na API do Control Plane**:
     - `GET /api/v1/alerts`: **omite** `raw_secret` na listagem padrão e retorna `has_raw_secret: bool` junto de `masked_snippet` para evitar exposição passiva na tela/rede.
     - `POST /api/v1/alerts/{id}/reveal` (Admin Bearer): retorna `{alert_id, masked_snippet, raw_secret}` com `Cache-Control: no-store` e grava evento `reveal_secret` em `audit_logs` de forma síncrona/transacional antes de responder. Retorna `404` se o alerta não existir ou for legado (`raw_secret == ""`).
     - `GET /api/v1/alerts/export` (Admin Bearer, com filtros + `format=csv|json`): grava evento `export_alerts` em `audit_logs` e retorna os alertas completos incluindo `raw_secret` (quando disponível) com `Cache-Control: no-store`.
     - `PUT /api/v1/policy` (Admin Bearer): passa a gravar evento `publish_policy` em `audit_logs` após persistência bem-sucedida.
  3. **Proteção de logs técnicos & Telegram**: nenhuma linha de `slog` ou erro pode registrar `RawSecret` ou `Authorization`. O pacote `internal/infrastructure/telegram/` permanece congelado/inalterado usando apenas `MaskedSnippet`.
- **Rationale**: Atende integralmente ao Princípio IV da Constituição v2.0.0 (`mascarado por padrão`, `revelação sob demanda auditada`, `exportação autorizada` e `Telegram estritamente mascarado`) e evita que o navegador baixe centenas de segredos em texto claro ao simplesmente abrir a tabela de alertas.
- **Alternatives considered**:
  - *Retornar `raw_secret` diretamente no `GET /api/v1/alerts`*: rejeitada por expor todos os segredos em memória do navegador sem saber qual foi efetivamente consultado e por inviabilizar auditoria granular de revelação.
  - *Gerar CSV/JSON direto no backend*: descartada para exportação por já existir `alerts-export.js` testado com proteção anti-*formula injection* (`sanitizeCSVCell`) no frontend; usar `GET /api/v1/alerts/export` mantém o registro de auditoria autoritativo no servidor reutilizando a serialização segura do cliente.

## 4. Evolução do Esquema PostgreSQL (`002_replace_cleartext_audit.sql`)

- **Decision**: Adicionar a migration SQL embutida `internal/infrastructure/storage/postgres/migrations/002_replace_cleartext_audit.sql` executada automaticamente por `RunMigrations`:
  - Remover o constraint antigo de `alerts.action` (`alerts_action_check`) e recriar permitindo `('block', 'replace', 'alert_only')`.
  - Adicionar `raw_secret TEXT NOT NULL DEFAULT ''` na tabela `alerts`.
  - Criar tabela `audit_logs` (`id`, `occurred_at`, `actor`, `action`, `target_type`, `target_id`, `details JSONB`) com índices `idx_audit_logs_occurred_at` e `idx_audit_logs_action`.
- **Rationale**: `postgres.RunMigrations` já aplica migrations ordenadas por nome de arquivo de forma idempotente dentro de transações usando `schema_migrations`, garantindo zero impacto em registros históricos (linhas antigas recebem `raw_secret = ''` automaticamente).
- **Alternatives considered**:
  - *Alterar `001_init.sql` diretamente*: quebraria bancos já migrados porque `schema_migrations` já marcou `001_init.sql` como aplicada.

## 5. Alternância de Temas e Modal de Configurações (`c2web`)

- **Decision**:
  - Implementar seletor de temas baseado exclusivamente em CSS custom properties via atributo `data-theme` em `document.documentElement` (`oni-purple-ops` como padrão e `classic-corporate` como tema claro corporativo de alto contraste, com `font-sans` corporativa sem dependências externas).
  - Adicionar botão **Configurações** (`#settings-btn`) na `.topbar-right` de `index.html` abrindo o modal `#settings-modal` com duas opções visuais de tema e feedback imediato sem recarregar a página nem alterar `state.draftPolicy` / filtros ativos.
  - Persistir em `window.localStorage` sob a chave `oni_cp_theme` encapsulada em `try/catch` (fallback em memória se `localStorage` estiver bloqueado pelo navegador).
  - Aplicar o tema inicial na inicialização de `app.js` (mantendo zero `<script>`/`<style>`/`style=` inline no HTML para continuar passando 100% no `TestEmbeddedAssetsStaticSecurityAudit` e na CSP estrita).
- **Rationale**: Preserva integralmente a arquitetura *air-gapped* e os portões de segurança estáticos existentes em `handler_test.go`, oferecendo troca instantânea (<10ms) sem rebuild ou reload.
- **Alternatives considered**:
  - *Salvar preferência de tema no servidor PostgreSQL*: desnecessário para uma preferência visual por navegador/operador (já que a autenticação atual usa um token compartilhado `C2_ADMIN_TOKEN`, não contas individuais de usuário) e contrariaria o requisito `FR-004` de não afetar outros operadores.
