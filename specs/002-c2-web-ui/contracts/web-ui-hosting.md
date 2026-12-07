# Hosting & API Consumption Contract: Interface Web do C2 (`c2web`)

**Branch**: `002-c2-web-ui` | **Date**: 2026-12-07 | **Plan**: [plan.md](../plan.md)

Este contrato define a interface operacional de configuração (`cmd/c2`), as garantias de roteamento HTTP e segurança do pacote `internal/infrastructure/c2web` e o mapeamento estrito com a API REST existente documentada em [c2-api.yaml](../../001-endpoint-dlp-swg/contracts/c2-api.yaml).

---

## 1. Flags CLI e Variáveis de Ambiente (`cmd/c2`)

| Flag CLI | Variável de Ambiente | Tipo | Padrão | Descrição |
|----------|----------------------|------|--------|-----------|
| `--web-ui` | `C2_WEB_UI` | `bool` | `true` | Habilita (`true`) ou desabilita (`false`) a interface web do SOC no `anjo-c2`. |
| `--web-listen` | `C2_WEB_LISTEN` | `string` | `""` | Endereço `host:port` dedicado para a interface web do SOC (ex.: `127.0.0.1:9091`). Quando vazio, usa o mesmo listener de `--listen`. |

### Tabela Verdade dos Modos de Exposição

| `--web-ui` | `--web-listen` | Listener Principal (`--listen`, ex.: `:9090`) | Listener Dedicado (`--web-listen`, ex.: `127.0.0.1:9091`) |
|------------|----------------|-----------------------------------------------|-----------------------------------------------------------|
| `true` *(padrão)* | `""` *(padrão)* | Serve API REST (`/healthz`, `/api/v1/*`) **+** Interface Web (`/`, `/assets/*`) | Não iniciado |
| `false` | *(ignorado)* | Serve **apenas** API REST (`/healthz`, `/api/v1/*`); `/` retorna `404` | Não iniciado |
| `true` | `127.0.0.1:9091` *(≠ `--listen`)* | Serve **apenas** API REST (`/healthz`, `/api/v1/*`); `/` retorna `404` | Serve Interface Web (`/`, `/assets/*`) **+** API REST (`/healthz`, `/api/v1/*`) compartilhando o mesmo estado em memória |
| `true` | Igual a `--listen` | Normaliza para o modo integrado (um único servidor HTTP) | Não iniciado |

**Invariante de compatibilidade (`SC-007`)**: Em todos os modos, o listener principal mantém 100% do comportamento de `GET /healthz`, `GET/PUT /api/v1/policy` e `GET/POST /api/v1/alerts` para os agentes Windows e o Bot do Telegram.

---

## 2. Contrato de Roteamento HTTP (`c2web`)

O `NewCompositeHandler(apiHandler, webHandler)` aplica precedência estrita antes de servir arquivos estáticos:

| Caminho da Requisição | Método(s) | Destino | Resposta Esperada |
|-----------------------|-----------|---------|-------------------|
| `/healthz` | `GET` *(ou conforme `c2api`)* | `c2api` | `200 OK` JSON (`status`, `policy_version`) |
| `/api/*` (incluindo `/api/v1/*` e sub-rotas desconhecidas) | Qualquer | `c2api` | Delegado integralmente ao `c2api` (nunca retorna HTML de SPA para `/api/*`) |
| `/` e `/index.html` | `GET`, `HEAD` | `c2web` | `200 OK`, `text/html; charset=utf-8`, `Cache-Control: no-store` |
| `/assets/*` | `GET`, `HEAD` | `c2web` | `200 OK` com `Content-Type` adequado (`text/css`, `application/javascript`) ou `404 Not Found` se inexistente |
| Qualquer rota da UI (`/`, `/assets/*`) | `POST`, `PUT`, `DELETE`, `PATCH`, etc. | `c2web` | `405 Method Not Allowed` com `Allow: GET, HEAD` |
| Qualquer outra rota não-API inexistente | `GET`, `HEAD` | `c2web` | `404 Not Found` (sem listagem de diretórios) |

---

## 3. Cabeçalhos de Segurança Obrigatórios (`c2web`)

Toda resposta servida pelo handler da interface web (`/` e `/assets/*`) MUST incluir os seguintes cabeçalhos:

| Cabeçalho | Valor Obrigatório | Finalidade |
|-----------|-------------------|------------|
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` | Bloqueia execução de scripts/estilos inline ou carregamento de origens externas. |
| `X-Content-Type-Options` | `nosniff` | Impede MIME-type sniffing. |
| `X-Frame-Options` | `DENY` | Previne clickjacking. |
| `Referrer-Policy` | `no-referrer` | Impede vazamento de origem/parâmetros em cabeçalhos `Referer`. |
| `Cache-Control` | `no-store` (em `/`, `/index.html`) / `no-cache` (em `/assets/*`) | Evita retenção em cache de disco de página administrativa e garante atualização imediata após upgrade de binário. |

---

## 4. Matriz de Consumo da API Existente pelo Cliente Web

A interface web consome **exclusivamente** os endpoints já definidos em [c2-api.yaml](../../001-endpoint-dlp-swg/contracts/c2-api.yaml):

| Funcionalidade na UI | Endpoint & Método | Cabeçalhos / Query | Tratamento de Respostas |
|----------------------|-------------------|--------------------|-------------------------|
| **Indicador de Saúde do C2** (`FR-003`) | `GET /healthz` | Nenhum | `200` → exibe `status` e `policy_version`; falha de rede/5xx → status `offline`. |
| **Login e Validação Admin** (`FR-004`, `FR-005`) | `GET /api/v1/alerts?limit=1` | `Authorization: Bearer <token>` | `200` → grava token no `sessionStorage` e entra; `401` → credencial inválida; `403` → token de agente recusado. |
| **Carga Inicial / Visão Geral** (`FR-007`) | `GET /api/v1/policy` + `GET /api/v1/alerts?limit=50` | `Authorization: Bearer <token>` | `200` → popula cards de status/contadores e resumo; `401`/`403` → encerra sessão local. |
| **Consulta e Atualização de Alertas** (`FR-008`–`FR-011`) | `GET /api/v1/alerts` | `limit` (`1..500`), `hostname`, `username`, `action` (`block` \| `alert_only`) + `Bearer` | `200` → renderiza via `textContent`; `400` → exibe erro de validação de filtro; `401`/`403` → encerra sessão local. |
| **Detecção de Conflito de Versão** (`FR-014`) | `GET /api/v1/policy` | `Authorization: Bearer <token>`, `If-None-Match: "<loadedVersion>"` | `304` → versão inalterada, segue para resumo de diff; `200` → alerta divergência com versão remota. |
| **Publicação Atômica de Política** (`FR-014`, `FR-015`) | `PUT /api/v1/policy` | `Authorization: Bearer <token>`, `Content-Type: application/json` | `200` → atualiza `activePolicy` e `loadedVersion`; `400` → exibe `{"error": "..."}` preservando rascunho; `401`/`403` → encerra sessão local. |
