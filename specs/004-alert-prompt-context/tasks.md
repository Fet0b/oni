---
description: "Task list for feature 004-alert-prompt-context (Sanitized prompt context in DLP alerts)"
---

# Tasks: Contexto de Prompt Sanitizado nos Alertas DLP

**Input**: Design documents from `/specs/004-alert-prompt-context/`  
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: Required by Constitution v2.0.0 (Principle VII — table-driven unit tests in `domain`/`application`, `-race` proxy/API/storage tests, JSON Schema contract tests, Telegram regression test, and Data Plane latency benchmark).

**Organization**: Tasks are grouped by phase and user story (`US1`, `US2`, `US3`) so each story can be implemented, tested, and verified independently while keeping `internal/domain` dependency-free per DDD.

## Format: `[ID] [P?] [Story?] Description with file path`

- **[P]**: Can run in parallel (different files, no unresolved dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`, `[US2]`, `[US3]`) — omitted in Setup, Foundational, and Polish phases
- All constrained model fields reference [data-model.md](data-model.md) (`Entity.field`) directly rather than duplicating validation prose

## Path Conventions

- Domain core (pure stdlib): `internal/domain/`
- Application use cases: `internal/application/`
- Infrastructure adapters: `internal/infrastructure/` (`proxy/`, `c2api/`, `c2web/static/`, `storage/postgres/`, `storage/`, `telegram/`)
- Shared JSON Schemas: `contracts/schemas/`

---

## Phase 1: Setup (Shared Contracts)

**Purpose**: Publish JSON Schema extensions and contract test coverage shared between backend validation, agent telemetry, and Control Plane UI.

- [X] T001 Update `contracts/schemas/policy.schema.json` and `contracts/schemas/security-alert.schema.json` per [data-model.md](data-model.md) (`Policy.CaptureContext`, `Policy.MaxContextBytes`, `SecurityAlert.SanitizedContext`, `SecurityAlert.ContextTruncated`) and [contracts/schemas-and-ui.md](contracts/schemas-and-ui.md)
- [X] T002 [P] Extend JSON Schema contract tests verifying `capture_context`, `max_context_bytes`, `sanitized_context`, and `context_truncated` serialization and bounds (`256..32768`) in `internal/infrastructure/storage/contracts_test.go`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Domain model extensions, sentinel validation errors, domain ports, and PostgreSQL incremental migration required before User Stories 1, 2, and 3 can proceed.

**⚠️ CRITICAL**: Complete this phase before implementing `US1`, `US2`, or `US3`.

- [X] T003 [P] Extend `Policy` validation and helpers (`CaptureContext`, `MaxContextBytes`, `DefaultMaxContextBytes`, `MinAllowedContextBytes`, `MaxAllowedContextBytes`, `ErrInvalidMaxContextBytes`, `ContextCaptureEnabled`, `EffectiveMaxContextBytes`, and `ConfigureContext(capture *bool, maxBytes int) error` keeping the 5-arg `NewPolicy(...)` signature backwards-compatible) in `internal/domain/policy.go` and `internal/domain/rule.go` per [data-model.md](data-model.md) (`Policy.CaptureContext`, `Policy.MaxContextBytes`)
- [X] T004 [P] Extend `SecurityAlert` (`SanitizedContext`, `ContextTruncated`, `HasRawSecret`, `HasContext`) and `AlertFilter` (`IncludeContext`) in `internal/domain/alert.go` and `internal/domain/ports.go` per [data-model.md](data-model.md) (`SecurityAlert.SanitizedContext`, `SecurityAlert.ContextTruncated`, `SecurityAlert.HasRawSecret`, `SecurityAlert.HasContext`, `AlertFilter.IncludeContext`)
- [X] T005 [P] Add SQL migration `internal/infrastructure/storage/postgres/migrations/003_alert_prompt_context.sql` adding `sanitized_context` and `context_truncated` columns to `alerts` per [data-model.md](data-model.md) (`alerts.sanitized_context`, `alerts.context_truncated`)
- [X] T006 Update PostgreSQL `AlertStore` (`SaveIdempotent`, lightweight `Query` projection scanning `SecurityAlert.HasRawSecret` and `SecurityAlert.HasContext` when `AlertFilter.IncludeContext == false`, full `Query` projection when `IncludeContext == true`, and `GetByID`) in `internal/infrastructure/storage/postgres/alert_store.go` (depends on T004, T005)

**Checkpoint**: Domain policy/alert contracts, PostgreSQL migration `003`, and lightweight vs full `AlertStore` projections are ready; User Stories 1, 2, and 3 can proceed.

---

## Phase 3: User Story 1 - Visualização do Contexto Sanitizado do Prompt no Painel (Priority: P1) 🎯 MVP

**Goal**: Capture sanitized prompt context on rule match (applying `Replacement` for `replace` rules and `MaskSecret` for `block`/`alert_only` rules, with zero extra allocation on allowed traffic), keep `GET /api/v1/alerts` lightweight (`has_context`), expose `GET /api/v1/alerts/{id}` for on-demand detail retrieval, and display sanitized context safely via `.textContent` in `#alert-modal` while keeping `raw_secret` behind audited `/reveal`.

**Independent Test**: Send a textual HTTP/HTTPS request containing prompt text and a credential matching a `replace` or `block` rule, confirm `GET /api/v1/alerts` returns `has_context: true` without embedding the text payload, open the alert details (`GET /api/v1/alerts/{id}` / `#alert-modal`) and confirm the surrounding prompt text renders with the credential masked/replaced while `raw_secret` remains hidden until audited **Revelar Credencial**.

### Tests for User Story 1

> **NOTE: Write these tests first and ensure they fail before implementing `T010`–`T014`.**

- [X] T007 [P] [US1] Write unit tests for match-only sanitized context extraction (`block`/`alert_only` masked with 4-char prefix, `replace` using `Replacement`, multiple different rules in the same prompt, zero allocation on `allow`/`passthrough`) in `internal/domain/policy_test.go`
- [X] T008 [P] [US1] Write unit tests verifying `InspectRequestUseCase` propagates `SanitizedContext` and `ContextTruncated` into `SecurityAlert` while `IngestAlertUseCase` enforces `MaxAllowedContextBytes` in `internal/application/inspect_request_test.go` and `internal/application/audit_and_reveal_test.go`
- [X] T009 [P] [US1] Write C2 API tests verifying `GET /api/v1/alerts` omits `sanitized_context` (`has_context`, `context_truncated`), `GET /api/v1/alerts/{id}` returns `AlertDetail` with `Cache-Control: no-store` and no `raw_secret`, `404` for unknown ID, and Bearer auth segregation in `internal/infrastructure/c2api/router_test.go`

### Implementation for User Story 1

- [X] T010 [US1] Implement match-only `SanitizedContext` extraction and multi-rule sanitization (`Replacement` vs `MaskSecret`) in `internal/domain/inspection.go` per [data-model.md](data-model.md) (`InspectionRequest.BodyTextual`, `InspectionDecision.SanitizedContext`, `InspectionDecision.ContextTruncated`)
- [X] T011 [US1] Propagate `SanitizedContext` / `ContextTruncated` in `internal/application/inspect_request.go` and enforce `MaxAllowedContextBytes` validation during ingestion in `internal/application/ingest_alert.go` per [data-model.md](data-model.md) (`SecurityAlert.SanitizedContext`, `SecurityAlert.ContextTruncated`)
- [X] T012 [US1] Track `ib.textual` independently of `ib.rewritable` (trimming trailing partial UTF-8 rune on truncated streams) in `internal/infrastructure/proxy/rewrite.go` and pass `BodyTextual` to `domain.InspectionRequest` in `internal/infrastructure/proxy/server.go` per [data-model.md](data-model.md) (`InspectionRequest.BodyTextual`)
- [X] T013 [US1] Extend `alertListItem` (`has_raw_secret` via `a.HasRawSecret || a.RawSecret != ""`, `has_context` via `a.HasContext || a.SanitizedContext != ""`, `context_truncated`) and implement `GET /api/v1/alerts/{id}` (`alertDetailResponse` with `Cache-Control: no-store`, no `raw_secret`, and `POST /api/v1/alerts` size enforcement) in `internal/infrastructure/c2api/router.go` per [contracts/control-plane-api.yaml](contracts/control-plane-api.yaml) and [data-model.md](data-model.md) (`alertListItem.has_context`, `alertListItem.context_truncated`, `alertDetailResponse.sanitized_context`, `alertDetailResponse.context_truncated`, `alertDetailResponse.has_context`, `alertDetailResponse.has_raw_secret`)
- [X] T014 [US1] Add `getAlertDetail(id)` in `internal/infrastructure/c2web/static/assets/api.js`, context availability badge + `#alert-context-section` / `<pre id="alert-context-pre">` in `internal/infrastructure/c2web/static/index.html`, dual-theme styles in `internal/infrastructure/c2web/static/assets/styles.css`, and on-demand `.textContent` rendering in `internal/infrastructure/c2web/static/assets/app.js` per [contracts/schemas-and-ui.md](contracts/schemas-and-ui.md)

**Checkpoint**: User Story 1 is functional and testable end-to-end as the MVP (textual prompt match -> lightweight list -> on-demand sanitized context in `#alert-modal` -> audited reveal separate).

---

## Phase 4: User Story 2 - Controle de Captura de Contexto por Política e Privacidade (Priority: P2)

**Goal**: Support centered `8 KB` windowing when matches occur beyond the initial cap (safe UTF-8 boundaries + truncation indicators), skip binary payloads, make `capture_context` and `max_context_bytes` (`256..32768`) configurable in policy/UI, and guarantee Telegram never sends prompt context.

**Independent Test**: Send a `> 8 KB` textual prompt with a secret near byte `15 KB`, a binary payload matching on URL, and a request while `capture_context: false` is published; confirm centered truncation (`context_truncated: true`), binary skip (`has_context: false`), rejection of `max_context_bytes > 32768`, and masked-only Telegram alerts.

### Tests for User Story 2

> **NOTE: Write these tests first and ensure they fail before implementing `T018`–`T020`.**

- [X] T015 [P] [US2] Write domain tests for centered window slicing when match occurs past `EffectiveMaxContextBytes`, UTF-8 multibyte boundary preservation, `ContextTruncated` indicators, `CaptureContext: false`, and invalid `MaxContextBytes` bounds (`< 256` or `> 32768`) in `internal/domain/policy_test.go`
- [X] T016 [P] [US2] Write proxy tests covering `> 8 KB` centered prompt capture, `gzip` textual decompression capture, `> 2 MB` truncated text capture, binary `application/octet-stream` skip (`BodyTextual == false`), and `bypass_tls_domains` zero-capture in `internal/infrastructure/proxy/replace_test.go`
- [X] T017 [P] [US2] Add regression tests asserting Telegram notifications never include `SanitizedContext` alongside `RawSecret` in `internal/infrastructure/telegram/bot_poller_test.go`

### Implementation for User Story 2

- [X] T018 [US2] Implement centered `maxBytes` window selection and UTF-8 rune-boundary snapping before/after sanitization with truncation markers in `internal/domain/inspection.go` per [data-model.md](data-model.md) (`InspectionDecision.SanitizedContext`, `InspectionDecision.ContextTruncated`)
- [X] T019 [US2] Support `capture_context` and `max_context_bytes` JSON parsing, preserve/validate `Policy.CaptureContext` and `Policy.MaxContextBytes` via `ConfigureContext` in `ReplacePolicy` and policy mutations (`SetMode`, `AddMonitoredDomain`, `RemoveMonitoredDomain`, `AddRule`, `RemoveRule`) with regression tests, and enforce `ErrInvalidMaxContextBytes` on `PUT /api/v1/policy` in `internal/application/manage_policy.go`, `internal/application/control_plane_test.go`, `internal/infrastructure/storage/json_policy_loader.go`, and `internal/infrastructure/c2api/router.go` per [data-model.md](data-model.md) (`Policy.CaptureContext`, `Policy.MaxContextBytes`)
- [X] T020 [US2] Add `#policy-capture-context` and `#policy-max-context-bytes` controls, validation, draft state/diff integration, and `#alert-context-truncated-badge` display in `internal/infrastructure/c2web/static/index.html`, `internal/infrastructure/c2web/static/assets/policy-logic.js`, and `internal/infrastructure/c2web/static/assets/app.js` per [contracts/schemas-and-ui.md](contracts/schemas-and-ui.md)

**Checkpoint**: User Story 2 is complete: long prompts center around late matches, binary payloads stay excluded, policy controls govern capture/size safely, and Telegram remains masked-only.

---

## Phase 5: User Story 3 - Exportação e Compatibilidade com Alertas Legados (Priority: P3)

**Goal**: Preserve `sanitized_context` and `context_truncated` through `bbolt` offline store-and-forward, support legacy alerts gracefully without extra network fetches, and include sanitized context safely in audited CSV/JSON exports.

**Independent Test**: Query/open a legacy alert (`has_context: false`) and confirm friendly notice without errors or `GET /api/v1/alerts/{id}` calls; export CSV/JSON containing `=HYPERLINK(...)` inside a prompt and verify `sanitizeCSVCell` escaping and `export_alerts` audit log; verify `bbolt` round-trip preserves `sanitized_context` across reopen.

### Tests for User Story 3

> **NOTE: Write these tests first and ensure they fail before implementing `T023`–`T024`.**

- [X] T021 [P] [US3] Write storage integration tests verifying `bbolt` round-trip of `SanitizedContext`/`ContextTruncated` and PostgreSQL persistence, lightweight `Query` (`IncludeContext: false`), full `Query` (`IncludeContext: true`), and legacy empty-context rows in `internal/infrastructure/storage/bbolt_store_test.go` and `internal/infrastructure/storage/postgres/postgres_integration_test.go`
- [X] T022 [P] [US3] Add export API tests asserting `GET /api/v1/alerts/export` returns `sanitized_context` and `context_truncated` alongside `raw_secret` while recording `export_alerts` in `internal/infrastructure/c2api/router_test.go`

### Implementation for User Story 3

- [X] T023 [US3] Ensure `ExportAlerts` sets `AlertFilter.IncludeContext = true` in `internal/application/ingest_alert.go` and extend CSV/JSON export formatting (`sanitized_context`, `context_truncated` with `sanitizeCSVCell`) in `internal/infrastructure/c2web/static/assets/alerts-export.js`
- [X] T024 [US3] Skip `getAlertDetail(id)` calls when `alert.has_context === false` and render the legacy/unavailable notice cleanly inside `#alert-context-status` in `internal/infrastructure/c2web/static/assets/app.js` per [contracts/schemas-and-ui.md](contracts/schemas-and-ui.md)

**Checkpoint**: User Story 3 is complete: legacy alerts degrade gracefully, offline `bbolt` preserves context, and CSV/JSON exports include sanitized context safely under audit.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Final security/XSS audit, Data Plane latency verification (`< 50 ms` p95 & zero allocation on `allow`), documentation updates, and end-to-end validation.

- [X] T025 [P] Audit all `slog`/logger calls and Control Plane DOM/CSP paths (`TestEmbeddedAssetsStaticSecurityAudit`) confirming zero `SanitizedContext` or `RawSecret` log leakage and zero `.innerHTML` usage across `cmd/`, `internal/`, `internal/infrastructure/c2web/handler_test.go`, and `internal/infrastructure/c2web/static/`
- [X] T026 [P] Verify zero context allocation on allowed requests (`BenchmarkInspectRequestAllow` = `0` extra allocs) and `< 50 ms` p95 latency (`TestInspectRequestLatencyP95Under50ms`) in `internal/application/inspect_context_bench_test.go`
- [X] T027 [P] Update `README.md` documenting `capture_context`, `max_context_bytes` (`8 KB` default, `32 KB` cap), `GET /api/v1/alerts/{id}`, and sanitized prompt context triage (without real secrets)
- [X] T028 Run full local CI (`./scripts/ci-local.sh`), `GOOS=windows GOARCH=amd64 go vet ./...`, and validate end-to-end scenarios in [quickstart.md](quickstart.md)

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup — `T001`–`T002`)**: Starts immediately; `T002` runs after `T001` schema edits.
- **Phase 2 (Foundational — `T003`–`T006`)**: Depends on `T001`; **BLOCKS** `US1`, `US2`, and `US3` implementation.
- **Phase 3 (US1 — `T007`–`T014`)**: Starts after Phase 2 (`T006`); delivers the complete MVP.
- **Phase 4 (US2 — `T015`–`T020`)**: Builds on Phase 2 and `US1`'s `SanitizedContext` extraction (`T010`, `T012`, `T013`, `T014`).
- **Phase 5 (US3 — `T021`–`T024`)**: Depends on Phase 2 (`T006`) and `US1` UI/API (`T013`, `T014`).
- **Phase 6 (Polish — `T025`–`T028`)**: Depends on completion of `US1`, `US2`, and `US3`.

### Parallel Opportunities

- **Foundational**: `T003` (`policy.go`/`rule.go`), `T004` (`alert.go`/`ports.go`), and `T005` (`003_alert_prompt_context.sql`) run in parallel before `T006` (`alert_store.go`).
- **US1**: Tests `T007`, `T008`, `T009` run in parallel; after `T010`, application (`T011`), proxy (`T012`), API (`T013`), and UI (`T014`) touch disjoint files and can progress in parallel.
- **US2**: Tests `T015`, `T016`, `T017` run in parallel; `T019` (loader/API) and `T020` (UI policy controls) run in parallel after `T018`.
- **US3**: `T021` (`bbolt`/`postgres` tests) and `T022` (`router_test.go`) run in parallel; `T023` (`ingest_alert.go` + `alerts-export.js`) runs alongside `T024` (`app.js`).
- **Polish**: `T025`, `T026`, and `T027` run in parallel before `T028`.

---

## Parallel Example: User Story 1

```text
# Launch US1 TDD tests together:
- T007: internal/domain/policy_test.go
- T008: internal/application/inspect_request_test.go + audit_and_reveal_test.go
- T009: internal/infrastructure/c2api/router_test.go

# Once domain extraction (T010) is ready, run adapters in parallel:
- T011: internal/application/inspect_request.go + ingest_alert.go
- T012: internal/infrastructure/proxy/rewrite.go + server.go
- T013: internal/infrastructure/c2api/router.go
- T014: internal/infrastructure/c2web/static/{index.html,styles.css,api.js,app.js}
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1 (`T001`–`T002`) and Phase 2 (`T003`–`T006`).
2. Complete Phase 3 (`T007`–`T014`) for **User Story 1 (Sanitized Context in Panel + On-Demand Detail)**.
3. **STOP & VALIDATE**: Run `./scripts/ci-local.sh` and Scenario 1 in [quickstart.md](quickstart.md) before starting `US2`.

### Incremental Delivery

1. **MVP (Setup + Foundational + US1)**: Safe match-only sanitized context capture, lightweight alert list, on-demand detail view, and audited reveal separation.
2. **Release 2 (US2)**: Centered `8 KB` windowing for late matches, binary skip, policy toggle/size cap (`256..32768`), and masked Telegram protection.
3. **Release 3 (US3)**: Offline `bbolt` preservation, CSV/JSON export with formula protection, and zero-error legacy alert handling.
4. **Hardening (Phase 6)**: Log/XSS audit, zero-alloc `allow` benchmark verification, `README.md` update, and full `quickstart.md` validation.

---

## Notes

- Tasks marked `[P]` touch independent files and have no incomplete dependencies.
- Keep `internal/domain/` strictly stdlib-only per Constitution Principle I.
- Never log `SanitizedContext` or `RawSecret` to stdout/stderr or files (Constitution Principle IV).
- Mark tasks `[X]` only after tests pass and code is verified.
