# Contrato do Bot do Telegram (SOC — Fase 2)

Este contrato define o formato dos alertas entregues ao SOC e os comandos administrativos básicos suportados pelo módulo de Telegram do Plano de Controle (`cmd/c2`).

## 1. Autorização
- Todas as mensagens de entrada (comandos) são validadas contra uma *allowlist* de `chat_id`s autorizados (`TELEGRAM_ALLOWED_CHAT_IDS`).
- Mensagens de qualquer `chat_id` fora da lista são silenciosamente ignoradas e registradas em log de auditoria no C2.
- Todos os comandos administrativos invocam os **mesmos casos de uso** de `internal/application` que a API Web REST (atualizando persistência + cache *write-through* e incrementando/atualizando a versão da política).

## 2. Formato de Alerta de Incidente (C2 → Telegram)

```text
🚨 [DLP BLOCK] Regra: AWS_KEY
👤 Usuário: CORP\joao.silva
💻 Host: WKS-FIN-042
🌐 URL: https://pastebin.com/api/api_post.php
🔎 Trecho: AKIA****************
📋 Política: 2026-12-06-v1
🕒 Horário: 2026-12-06T01:45:00Z
```

- Para `action == "alert_only"`, o cabeçalho usa `⚠️ [DLP ALERT]`.
- O campo `Trecho` respeita obrigatoriamente a regra de mascaramento (`FR-014`): apenas os 4 primeiros caracteres visíveis + `*` no restante (ou `****` se `<= 4` caracteres).

## 3. Comandos Administrativos Suportados (SOC → C2)

| Comando | Descrição | Exemplo |
|---------|-----------|---------|
| `/status` | Exibe versão da política ativa, modo atual, contagem de regras/domínios e total de alertas recebidos. | `/status` |
| `/policy` | Retorna resumo legível da política ativa (versão, modo, domínios monitorados, bypass e regras). | `/policy` |
| `/mode <block\|alert_only>` | Alterna o modo global da política e gera nova versão. | `/mode alert_only` |
| `/add_domain <dominio>` | Adiciona domínio (ou curinga) à lista `monitored_domains` e atualiza versão. | `/add_domain *.transfer.sh` |
| `/remove_domain <dominio>` | Remove domínio da lista `monitored_domains` e atualiza versão. | `/remove_domain pastebin.com` |
| `/add_rule <id> <action> <regex>` | Valida/compila a regex e adiciona nova regra (`block` ou `alert_only`). Rejeita se regex for inválida. | `/add_rule CORP_KEY block CORP-[0-9]{8}` |
| `/remove_rule <id>` | Remove regra pelo `id` e atualiza versão. | `/remove_rule CORP_KEY` |
