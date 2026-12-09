# Implementation Plan: Parsing de Prompt e Visualização Bruta no Painel

**Branch**: `005-panel-prompt-parsing` | **Date**: 2026-12-08 | **Spec**: [spec.md](spec.md)  
**Input**: Feature specification from `/specs/005-panel-prompt-parsing/spec.md`

## Summary

Implementar um sistema padronizado de parsing de prompts no **Painel de Controle (`cmd/c2`) — e exclusivamente nele** — para exibir somente o prompt/mensagem do usuário por padrão quando o parsing tiver sucesso (iniciando especificamente pelo **ChatGPT (`chatgpt.com` / `chat.openai.com`)** + um extrator **genérico** extensível), fazendo fallback automático para o **payload bruto sanitizado** quando o parsing não funcionar (incluindo eventos de telemetria interna ou JSON quebrado/truncado) e oferecendo o botão **Ver bruto** nos detalhes do alerta para alternância sob demanda:

1. **Interface Padrão de Sites no Domínio (`internal/domain/prompt_parser.go`)**: definir os Value Objects `PromptParseInput` (com **`URL` obrigatória** validada por `Validate() error` / `ErrEmptyParseURL`) e `PromptParseResult`, além das interfaces `SitePromptParser` (`Name()`, `Matches(rawURL)`, `Parse(input)`) e `PromptExtractor`. Qualquer novo site futuro segue esse contrato único sem alterar domínio, aplicação ou API.
2. **Cadeia Extensível na Infraestrutura (`internal/infrastructure/promptparser`)**: implementar `Registry` (`specific -> generic -> raw`), o extrator específico `ChatGPTParser` (`chatgpt.com` / `*.chatgpt.com` / `chat.openai.com`, extraindo `messages[].content.parts[]` / `content` / `input` / `prompt` e rejeitando explicitamente telemetria `turn_analytics` / `logger` / NDJSON) e o extrator `GenericParser` (estruturas comuns JSON com guarda anti-telemetria e URL-encoded), retornando `ParseModeRaw` em texto livre ou JSON truncado/inválido.
3. **API sob Demanda e Botão "Ver bruto" (`c2api` + `c2web` + `cmd/c2`)**: integrar `PromptExtractor` em `IngestAlertUseCase.GetDetail`, estender `GET /api/v1/alerts/{id}` de forma retrocompatível com `parsed_prompt`, `parse_mode` e `parser_name` (mantendo `sanitized_context` completo para alternância instantânea e mantendo `raw_secret` exclusivo de `POST /reveal`), e atualizar `#alert-modal` no `c2web` com o botão **Ver bruto**, badge discreto da origem e renderização estritamente via `.textContent` — com **zero** alteração em `cmd/agent`, `proxy`, `storage` ou `telegram`.

## Technical Context

**Language/Version**: Go `1.25+` (`CGO_ENABLED=0`) + Vanilla ES Modules / HTML5 / CSS3 embutidos via `//go:embed`  
**Primary Dependencies**: Stdlib Go (`errors`, `encoding/json`, `net/url`, `strings`, `net/http`) no parsing, aplicação e API; zero dependências JS externas ou CDNs  
**Storage**: Reaproveita integralmente `alerts.sanitized_context`, `alerts.url` e `alerts.context_truncated` existentes no PostgreSQL (`003_alert_prompt_context.sql`) — **nenhuma migration SQL necessária**  
**Testing**: `go test -race -v ./...` (table-driven tests para interface/URL obrigatória, `ChatGPTParser`, `GenericParser`, `Registry`, `IngestAlertUseCase.GetDetail`, `c2api` e `TestEmbeddedAssetsStaticSecurityAudit` / `TestEmbeddedFeature005UIContracts`), `gofmt`, `go vet ./...`, auditoria DDD e cross-compile `GOOS=windows GOARCH=amd64` via `./scripts/ci-local.sh`  
**Target Platform**: Control Plane `cmd/c2` (Linux/Docker `distroless`) e Console Web SPA em navegadores modernos  
**Project Type**: Monolito Modular DDD (`github.com/Fet0b/oni`) — mudança restrita ao módulo Control Plane (`cmd/c2` + `domain`/`application` compartilhados)  
**Performance Goals**: Extração em memória na casa de microssegundos apenas sob demanda ao abrir `GET /api/v1/alerts/{id}`; **0%** de impacto no Data Plane (`cmd/agent`) e na listagem principal `GET /api/v1/alerts`  
**Constraints**: `URL` obrigatória em `PromptParseInput`; apenas ChatGPT (`chatgpt.com` / `chat.openai.com`) como parser específico nesta entrega; zero `panic` em JSON malformado/NDJSON/truncado; rejeição de eventos de telemetria (`turn_analytics` / `logger`); mascaramento/substituição integralmente preservados; `.textContent` estrito sob CSP (`script-src 'self'`); estado do botão **Ver bruto** reiniciado a cada alerta aberto  
**Scale/Scope**: Opera sobre payloads sanitizados de até `32 KB` (`MaxAllowedContextBytes`); retrocompatível com 100% dos alertas legados e existentes no PostgreSQL

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Princípio (Constituição v2.0.0) | Pré-Design | Pós-Design | Evidência / Conformidade |
|---|---|---|---|
| **I. Arquitetura DDD e Regra de Dependência** | PASS | PASS | `SitePromptParser`, `PromptExtractor`, `PromptParseInput`, `PromptParseResult` e `ErrEmptyParseURL` residem em `internal/domain` (apenas stdlib `errors`, `net/url`, `strings`). `IngestAlertUseCase.GetDetail` em `internal/application` depende apenas de `internal/domain`. `ChatGPTParser`, `GenericParser` e `Registry` ficam em `internal/infrastructure/promptparser` implementando implicitamente as interfaces do domínio, injetados via `cmd/c2/main.go`. |
| **II. Separação Estrita Data Plane / Control Plane** | PASS | PASS | Data Plane (`cmd/agent`, `internal/infrastructure/proxy`) não sofre nenhuma alteração (`FR-001`): decisão 100% local em RAM preservada com custo zero de parsing na estação. |
| **III. Integridade de Stream, Inspeção TLS e Fail-Open** | PASS | PASS | Nenhuma alteração em `proxy`, TLS/MITM, restauração de `r.Body`, `replace` ou `windivert`. |
| **IV. Privacidade, Segurança por Padrão e Auditoria** | PASS | PASS | Parsers operam somente sobre `sanitized_context`; `raw_secret` continua ausente em `GET /api/v1/alerts/{id}` e restrito a `POST /reveal` (auditado em `audit_logs`); Telegram não é alterado; `c2web` renderiza texto extraído e bruto exclusivamente via `.textContent` sob CSP estrita. |
| **V. Modo Didático Obrigatório em Go** | PASS | PASS | Documentação da arquitetura DDD da nova pasta `internal/infrastructure/promptparser` e comentários didáticos planejados para interfaces implícitas em Go, `PromptParseInput` com validação de URL, `encoding/json` seguro, guarda anti-telemetria e fallback na cadeia `Registry`. |
| **VI. Entrega Incremental e Validação Verificável** | PASS | PASS | Escopo delimitado exclusivamente ao Painel de Controle (`chatgpt.com` específico + genérico + botão **Ver bruto**), com cenários reproduzíveis documentados em [quickstart.md](quickstart.md). |
| **VII. Testes Automatizados Obrigatórios e CI Local-First** | PASS | PASS | Planejados table-driven tests abrangentes em `domain`, `application`, `promptparser`, `c2api` e `c2web` (incluindo rejeição de telemetria NDJSON `turn-analytics`) validados com `go test -race ./...` e `./scripts/ci-local.sh`. |
| **VIII. Documentação, Conventional Commits e Branches** | PASS | PASS | Desenvolvimento em branch dedicada conforme convenção, commits Conventional Commits v1.0.0 e atualização de documentação sem expor segredos. |

**Resultado do Gate**: **APROVADO** (8/8 princípios constitucionais atendidos pré e pós-design).

## Project Structure

### Documentation (this feature)

```text
specs/005-panel-prompt-parsing/
├── plan.md                                  # Este plano (/speckit-plan)
├── research.md                              # Decisões técnicas da Fase 0
├── data-model.md                            # Entidades, contratos Go, DTOs e máquina de estados UI
├── quickstart.md                            # Guia executável de validação ponta a ponta
├── contracts/
│   ├── prompt-parser-interface.md           # Contrato padrão SitePromptParser (URL obrigatória)
│   ├── control-plane-api.yaml               # OpenAPI 3.0.3 da extensão GET /api/v1/alerts/{id}
│   └── panel-ui-contract.md                 # Contrato DOM, matriz de estados e CSP/XSS da UI
└── checklists/
    └── requirements.md                      # Checklist de qualidade da especificação (16/16)
```

### Source Code (repository root)

```text
internal/domain/
├── prompt_parser.go                         # NOVO: PromptParseMode, ErrEmptyParseURL, PromptParseInput (URL obrigatória), PromptParseResult, SitePromptParser, PromptExtractor
└── prompt_parser_test.go                    # NOVO: Table-driven tests de Validate() e NormalizedHost()

internal/application/
├── ingest_alert.go                          # EXTENSÃO: AlertDetail, WithPromptExtractor, GetDetail()
└── control_plane_test.go                    # EXTENSÃO: Testes de GetDetail() com e sem PromptExtractor e preservação de GetByID()

internal/infrastructure/promptparser/        # NOVO PACOTE (Adaptador de parsing no Control Plane)
├── registry.go                              # Registry (specific -> generic -> raw) e NewDefaultRegistry()
├── chatgpt.go                               # ChatGPTParser (somente chatgpt.com / *.chatgpt.com / chat.openai.com)
├── generic.go                               # GenericParser (JSON comum com guarda anti-telemetria + form urlencoded)
└── parser_test.go                           # Table-driven tests (chatgpt.com, telemetria NDJSON, genérico, truncamento, URL inválida, fallback bruto)

internal/infrastructure/c2api/
├── router.go                                # EXTENSÃO: alertDetailResponse com parsed_prompt, parse_mode, parser_name usando GetDetail()
└── router_test.go                           # EXTENSÃO: Testes de GET /api/v1/alerts/{id} (specific, generic, raw, telemetria, legado, sem raw_secret)

internal/infrastructure/c2web/
├── handler_test.go                          # EXTENSÃO: TestEmbeddedFeature005UIContracts + preservação da auditoria estática CSP/XSS
└── static/
    ├── index.html                           # EXTENSÃO: #alert-context-parse-badge e #alert-context-toggle-raw-btn ("Ver bruto")
    └── assets/
        ├── styles.css                       # EXTENSÃO: Estilos de badge e botão "Ver bruto" nos dois temas
        └── app.js                           # EXTENSÃO: alertModalContextView, alternância instantânea (.textContent) e reset por alerta

cmd/c2/
└── main.go                                  # EXTENSÃO: Injetar promptparser.NewDefaultRegistry() via ingestUC.WithPromptExtractor(...)

# Explicitamente INALTERADOS (FR-001):
# - cmd/agent/
# - internal/infrastructure/proxy/
# - internal/infrastructure/storage/
# - internal/infrastructure/telegram/
# - internal/infrastructure/windivert/
```

**Structure Decision**: Manter o Monolito Modular DDD adicionando um único pacote focado em infraestrutura (`internal/infrastructure/promptparser`) que implementa implicitamente a nova interface de domínio (`domain.SitePromptParser` / `domain.PromptExtractor`), conectado exclusivamente ao bootstrap do Control Plane (`cmd/c2/main.go`), garantindo isolamento total da estação (`cmd/agent`) e do Bot Telegram.

## Complexity Tracking

> Nenhuma violação à Constituição **v2.0.0** foi introduzida; nenhuma justificativa excepcional é necessária.
