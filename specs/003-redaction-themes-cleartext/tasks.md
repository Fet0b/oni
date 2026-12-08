---
description: "Task list for feature 003-redaction-themes-cleartext (In-transit replacement, audited cleartext reveal, and settings/theme toggle)"
---

# Tasks: Mascaramento em Trânsito, Revelação Auditada e Configurações de Tema

**Input**: Design documents from `/specs/003-redaction-themes-cleartext/`
**Prerequisites**: [plan.md](file:///home/fet0b/projetos/anjo/specs/003-redaction-themes-cleartext/plan.md), [spec.md](file:///home/fet0b/projetos/anjo/specs/003-redaction-themes-cleartext/spec.md), [research.md](file:///home/fet0b/projetos/anjo/specs/003-redaction-themes-cleartext/research.md), [data-model.md](file:///home/fet0b/projetos/anjo/specs/003-redaction-themes-cleartext/data-model.md), [contracts/](file:///home/fet0b/projetos/anjo/specs/003-redaction-themes-cleartext/contracts/), [quickstart.md](file:///home/fet0b/projetos/anjo/specs/003-redaction-themes-cleartext/quickstart.md)

**Tests**: Required by Constitution v2.0.0 (Principle VII — unit tests for `domain`/`application`/`infrastructure` with `-race`, PostgreSQL + BBolt integration tests, JSON schema contract tests, and regression check for Telegram masking).

**Organization**: Tasks are grouped by phase and user story (`US1`, `US2`, `US3`) so each story can be implemented, tested, and verified independently while keeping `internal/domain` dependency-free per DDD.

## Format: `- [ ] [TaskID] [P?] [Story?] Description with file path`

- **[P]**: Can run in parallel (different files, no unresolved dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`, `[US2]`, `[US3]`) — omitted in Setup, Foundational, and Polish phases
- All constrained model fields reference [data-model.md](file:///home/fet0b/projetos/anjo/specs/003-redaction-themes-cleartext/data-model.md) (`Entity.field`) directly rather than duplicating validation prose

## Path Conventions

- Go binaries: `cmd/agent/`, `cmd/c2/`
- Domain core (pure stdlib): `internal/domain/`
- Application use cases: `internal/application/`
- Infrastructure adapters: `internal/infrastructure/` (`proxy/`, `c2api/`, `c2web/static/`, `storage/postgres/`, `storage/`, `telegram/`)
- Shared JSON Schemas: `contracts/schemas/`

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Prepare the feature branch, clean up constitution amendment banner, and publish JSON Schema contracts shared by backend tests and C2 API validation.

- [x] T001 Create and check out feature branch `003-redaction-themes-cleartext` from `main`, and remove the temporary `Sync Impact Report` HTML comment at the top of `.specify/memory/constitution.md`
- [ ] T002 Update existing JSON Schema files `contracts/schemas/rule.schema.json` and `contracts/schemas/security-alert.schema.json` plus extend baseline contract test harness in `internal/infrastructure/storage/contracts_test.go` aligned with `specs/003-redaction-themes-cleartext/data-model.md` (`RegexRule.Action`, `RegexRule.Replacement`, `SecurityAlert.Action`, `SecurityAlert.RawSecret`)

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core domain contracts (`AuditEvent`, storage/audit ports) and PostgreSQL migration required before User Stories 1 and 2 can store audit logs or `raw_secret`.

**⚠️ CRITICAL**: Complete this phase before starting `US1` application/API wiring (`T013`) or any `US2` implementation tasks.

- [ ] T003 [P] Create `AuditEvent` and `AuditFilter` types, action/target constants, and constructor/filter validation in `internal/domain/audit.go` per `specs/003-redaction-themes-cleartext/data-model.md` (`AuditEvent.ID`, `AuditEvent.OccurredAt`, `AuditEvent.Actor`, `AuditEvent.Action`, `AuditEvent.TargetType`, `AuditEvent.TargetID`, `AuditEvent.Details`, `AuditFilter.Action`, `AuditFilter.TargetType`, `AuditFilter.TargetID`, `AuditFilter.Limit`)
- [ ] T004 [P] Extend storage and audit interfaces (`AlertStore.GetByID`, `AuditStore`) in `internal/domain/ports.go`
- [ ] T005 [P] Add SQL migration `internal/infrastructure/storage/postgres/migrations/002_replace_cleartext_audit.sql` defining `alerts` and `audit_logs` changes per `specs/003-redaction-themes-cleartext/data-model.md` (`alerts.action`, `alerts.raw_secret`, `audit_logs.id`, `audit_logs.occurred_at`, `audit_logs.actor`, `audit_logs.action`, `audit_logs.target_type`, `audit_logs.target_id`, `audit_logs.details`)
- [ ] T006 Implement `AuditStore` PostgreSQL adapter in `internal/infrastructure/storage/postgres/audit_store.go` and audit use-case service in `internal/application/audit.go` (depends on T003, T004, T005)

**Checkpoint**: `audit_logs` schema, `AuditEvent` domain entity, `AuditStore` port/adapter, and `AlertStore.GetByID` contract are ready; User Stories 1, 2, and 3 can proceed.

---

## Phase 3: User Story 1 - Substituição de Credenciais em Trânsito (`replace`) (Priority: P1) 🎯 MVP

**Goal**: Allow administrators to configure `replace` rules with custom substitution text so the agent replaces matched credentials in transit (URL and text/JSON/form HTTP bodies) before reaching destination servers, even when global mode is `alert_only`, while restoring streams cleanly and displaying clear rule/mode warnings in the Control Plane.

**Independent Test**: Publish a policy containing a `replace` rule (e.g., `replacement = "[SECRET_REMOVED]"`), send an HTTP/HTTPS request through the proxy containing a matching credential, confirm the upstream echo server receives `[SECRET_REMOVED]` instead of the real credential while valid JSON structure and `Content-Length` remain intact, and verify `block` precedence and global `alert_only` warning behavior.

### Tests for User Story 1

> **NOTE: Write these tests first and ensure they fail before implementing `T010`–`T016`.**

- [ ] T007 [P] [US1] Write unit tests for `replace` rule validation, non-empty `Replacement`, precedence (`block > replace > alert_only`), global `alert_only` keeping `replace` active, `bypass_tls_domains` precedence over `replace`, strict in-place order preservation of user text across multiple replacements, and ordered unique `RawSecret` capture in `internal/domain/policy_test.go`
- [ ] T008 [P] [US1] Write proxy rewrite tests covering `replace` in URL query/path, JSON escaping, `gzip` decompression + body cap, binary content-type skip, `bypass_tls_domains` zero-inspection/zero-modification with active `replace` rules, and `io.NopCloser` stream restoration in `internal/infrastructure/proxy/replace_test.go`
- [ ] T009 [P] [US1] Add JSON Schema contract tests verifying `replace` rules and `replace` alerts against `contracts/schemas/rule.schema.json` and `contracts/schemas/security-alert.schema.json` in `internal/infrastructure/storage/contracts_test.go`

### Implementation for User Story 1

- [ ] T010 [US1] Extend rule and alert action models and validation for `replace` in `internal/domain/rule.go` and `internal/domain/alert.go` per `specs/003-redaction-themes-cleartext/data-model.md` (`RegexRule.ID`, `RegexRule.Pattern`, `RegexRule.Action`, `RegexRule.Replacement`, `SecurityAlert.Action`)
- [ ] T011 [US1] Implement `RuleMatch`, `InspectionDecision`, multi-rule precedence (`block > replace > alert_only`), global `alert_only` evaluation, strict in-place user-order preservation during replacements, and ordered unique secret capture (`\n`-joined) in `internal/domain/inspection.go` and `internal/domain/policy.go` per `specs/003-redaction-themes-cleartext/data-model.md` (`RuleMatch.RuleID`, `RuleMatch.EffectiveAction`, `RuleMatch.Location`, `RuleMatch.MaskedSnippet`, `RuleMatch.RawSecret`, `RuleMatch.Replacement`, `InspectionDecision.Action`, `InspectionDecision.MatchedRules`, `InspectionDecision.PrimaryRuleID`, `InspectionDecision.MaskedURL`, `InspectionDecision.ReplacedURL`, `InspectionDecision.ReplacedBody`, `InspectionDecision.BodyModified`)
- [ ] T012 [US1] Create content-aware in-place HTTP URL/body rewriter preserving original prompt ordering (`gzip` support, JSON string escaping, binary skip, `Content-Length` recalculation, and `io.NopCloser` stream restoration) in `internal/infrastructure/proxy/rewrite.go` and wire `InspectionDecision` execution in `internal/infrastructure/proxy/server.go`
- [ ] T013 [US1] Support `replace` policy validation, JSON loader `replacement` validation, `publish_policy` audit logging, and `replace` alert ingestion in `internal/application/manage_policy.go`, `internal/application/ingest_alert.go`, `internal/infrastructure/storage/json_policy_loader.go`, and `internal/infrastructure/c2api/router.go`
- [ ] T014 [P] [US1] Add `#rule-action-select`, `#rule-replacement-input`, `#rules-tbody` replacement column, `#policy-mode-warning` banner, and replaced-text preview container inside `#sim-result-box` in `internal/infrastructure/c2web/static/index.html`
- [ ] T015 [P] [US1] Extend `internal/infrastructure/c2web/static/assets/policy-logic.js` with `replace`/`replacement` validation, JSON import/export & diff support, and `simulatePolicy` (`block > replace > alert_only`, `bypass_tls_domains` skip, and replaced-text preview output)
- [ ] T016 [US1] Wire `replace` rule creation/editing, conditional `#rule-replacement-input` visibility, JSON import/export, `#policy-mode-warning` alerts, and `#sim-result-box` replaced-text preview rendering (`textContent`) into `internal/infrastructure/c2web/static/assets/app.js`

**Checkpoint**: User Story 1 is functional and testable end-to-end as the MVP (policy rule `replace` -> proxy URL/body rewrite -> echo upstream receives replacement text -> alert recorded with `action: "replace"`).

---

## Phase 4: User Story 2 - Chegada em Texto Claro e Revelação Auditada no Painel (Priority: P1)

**Goal**: Transmit matched `raw_secret` safely from the agent to the Control Plane without ever printing cleartext credentials to stdout logs, keep alerts masked by default in list/detail views and Telegram notifications, and provide audited **Revelar / Copiar** (`POST /api/v1/alerts/{id}/reveal`) and CSV/JSON export (`GET /api/v1/alerts/export`) actions recorded in `audit_logs`.

**Independent Test**: Trigger an alert with a real credential, confirm stdout logs contain only masked snippets, inspect `GET /api/v1/alerts` and verify `raw_secret` is omitted while `has_raw_secret: true` is returned, open the alert modal and click Reveal/Copy to verify `POST /api/v1/alerts/{id}/reveal` returns `raw_secret` and appends a `reveal_secret` entry to `audit_logs`, export CSV/JSON and verify `export_alerts` audit entry, and verify Telegram formatting remains masked.

### Tests for User Story 2

> **NOTE: Write these tests first and ensure they fail before implementing `T021`–`T026`.**

- [ ] T017 [P] [US2] Write application unit tests for cleartext reveal, `reveal_secret` / `export_alerts` audit recording, and unauthorized/missing `raw_secret` error handling in `internal/application/audit_and_reveal_test.go`
- [ ] T018 [P] [US2] Write C2 API router tests for `GET /api/v1/alerts` (omitting `raw_secret`, exposing `has_raw_secret`), `POST /api/v1/alerts/{id}/reveal`, `GET /api/v1/alerts/export` (always returning JSON `AlertExportItem[]` with `Cache-Control: no-store` and query filter params while logging `format=csv|json`), fail-closed `500` when `AuditStore.Record` fails, and Bearer auth `401` checks in `internal/infrastructure/c2api/router_test.go`
- [ ] T019 [P] [US2] Write storage integration tests for `bbolt` buffered `raw_secret` round-trip and PostgreSQL `alerts.raw_secret` + `audit_logs` persistence in `internal/infrastructure/storage/bbolt_store_test.go` and `internal/infrastructure/storage/postgres/postgres_integration_test.go`
- [ ] T020 [P] [US2] Add regression tests asserting Telegram notifications only emit `MaskedSnippet` and never include `RawSecret` in `internal/infrastructure/telegram/bot_poller_test.go`

### Implementation for User Story 2

- [ ] T021 [US2] Populate `SecurityAlert.RawSecret` (consolidating all unique matched secrets in exact appearance order, `\n`-joined) during inspection/alert creation while scrubbing stdout logs in `internal/domain/alert.go`, `internal/domain/inspection.go`, `internal/application/inspect_request.go`, and `cmd/agent/main.go` per `specs/003-redaction-themes-cleartext/data-model.md` (`SecurityAlert.ID`, `SecurityAlert.Timestamp`, `SecurityAlert.Username`, `SecurityAlert.Hostname`, `SecurityAlert.URL`, `SecurityAlert.PolicyVersion`, `SecurityAlert.RuleIDs`, `SecurityAlert.Action`, `SecurityAlert.MaskedSnippet`, `SecurityAlert.RawSecret`)
- [ ] T022 [US2] Update PostgreSQL alert persistence (`SaveIdempotent`, `Query` with `has_raw_secret` projection and export mode, `GetByID`) in `internal/infrastructure/storage/postgres/alert_store.go` per `specs/003-redaction-themes-cleartext/data-model.md` (`alerts.action`, `alerts.raw_secret`)
- [ ] T023 [US2] Implement fail-closed audited reveal/export use cases (`500` without returning `raw_secret` if `AuditStore.Record` fails) and register `POST /api/v1/alerts/{id}/reveal` and `GET /api/v1/alerts/export` (JSON `AlertExportItem[]` + `Cache-Control: no-store`, auditing `format=csv|json`) with `AuditStore` wiring in `internal/application/ingest_alert.go`, `internal/infrastructure/c2api/router.go`, and `cmd/c2/main.go`
- [ ] T024 [P] [US2] Add `revealAlertSecret` and `exportAlerts` fetch client methods in `internal/infrastructure/c2web/static/assets/api.js`
- [ ] T025 [P] [US2] Extend `internal/infrastructure/c2web/static/assets/alerts-export.js` to include `raw_secret` (handling legacy `raw_secret: ""` cleanly) in CSV/JSON exports while preserving existing `sanitizeCSVCell` formula-escaping protections
- [ ] T026 [US2] Add masked-by-default `#alert-modal` cleartext **Revelar / Copiar** controls (1 `/reveal` request cached in modal memory while open and cleared on close), legacy alert notice (`has_raw_secret === false`: `"Credencial em texto claro indisponível (evento legado)."` without reveal/copy buttons), and `#export-csv-btn` / `#export-json-btn` actions in `internal/infrastructure/c2web/static/index.html` and `internal/infrastructure/c2web/static/assets/app.js`

**Checkpoint**: User Story 2 is complete: `raw_secret` reaches the Control Plane securely, list views stay masked by default, reveal/export work on demand with PostgreSQL `audit_logs` records, and Telegram stays masked.

---

## Phase 5: User Story 3 - Botão de Configurações e Alternância de Tema (Priority: P2)

**Goal**: Provide a dedicated **Configurações** button (`#settings-btn`) in the Control Plane header opening a `#settings-modal` that lets operators toggle between `"oni-purple-ops"` (default) and `"classic-corporate"` themes with instant switching and persistent `localStorage` (`oni_cp_theme`) preference across reloads.

**Independent Test**: Open the Control Plane, verify `"oni-purple-ops"` loads by default, click `#settings-btn`, select `"classic-corporate"`, confirm CSS variables update immediately with readable WCAG AA contrast and no page reload, refresh the browser, and confirm `"classic-corporate"` remains active.

### Tests for User Story 3

> **NOTE: Write this test first before implementing `T028`–`T030`.**

- [ ] T027 [P] [US3] Write HTTP handler tests verifying embedded static assets (`index.html`, `styles.css`, `policy-logic.js`, `alerts-export.js`) and `Content-Security-Policy` headers in `internal/infrastructure/c2web/handler_test.go`

### Implementation for User Story 3

- [ ] T028 [P] [US3] Add header `#settings-btn` control and `#settings-modal` theme selector markup (`oni-purple-ops`, `classic-corporate`) in `internal/infrastructure/c2web/static/index.html` per `specs/003-redaction-themes-cleartext/data-model.md` (`ThemePreference`)
- [ ] T029 [P] [US3] Implement `[data-theme="oni-purple-ops"]` and `[data-theme="classic-corporate"]` CSS variable palettes (tables, badges, warnings, modals, WCAG AA contrast) in `internal/infrastructure/c2web/static/assets/styles.css`
- [ ] T030 [US3] Implement early theme initialization (`oni_cp_theme` fallback to `oni-purple-ops`), `try/catch` `localStorage` wrapper with in-memory fallback when storage is blocked, and `#settings-modal` open/close/Esc/persistence handlers in `internal/infrastructure/c2web/static/assets/app.js` per `specs/003-redaction-themes-cleartext/data-model.md` (`ThemePreference`)
- [ ] T031 [US3] Perform visual and functional inspection in a real browser across both `oni-purple-ops` and `classic-corporate` themes (header, policy table, `#policy-mode-warning`, `#alert-modal`, `#settings-modal`, confirming `state.draftPolicy` and active filters remain intact) for `internal/infrastructure/c2web/static/`

**Checkpoint**: User Story 3 is complete and visually verified in both themes without layout regressions.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Final security hardening, documentation, CI verification, and end-to-end validation across all three stories.

- [ ] T032 [P] Audit all stdout/stderr logger calls and Control Plane DOM rendering (`textContent` vs `innerHTML`, CSP compliance) to guarantee zero `raw_secret` log leakage and zero XSS vectors across `cmd/`, `internal/`, and `internal/infrastructure/c2web/`
- [ ] T033 [P] Update `README.md` documenting `replace` rules, audited cleartext reveal/export, PostgreSQL `audit_logs`, and Control Plane theme settings (without real secrets so TruffleHog passes cleanly)
- [ ] T034 Run full Go test suite with `-race`, verify cross-compilation (`GOOS=windows GOARCH=amd64`), and run `./scripts/ci-local.sh`
- [ ] T035 Execute and verify all three end-to-end scenarios defined in `specs/003-redaction-themes-cleartext/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup — `T001`–`T002`)**: No prerequisites; `T002` runs sequentially immediately after branch setup (`T001`).
- **Phase 2 (Foundational — `T003`–`T006`)**: Depends on `T001`; **BLOCKS** `T013` (US1 policy publish audit) and all US2 implementation (`T021`–`T026`).
- **Phase 3 (US1 — `T007`–`T016`)**: Domain/proxy work (`T007`–`T012`, `T014`–`T016`) can start as soon as `T002` completes; `T013` depends on Phase 2 (`T006`).
- **Phase 4 (US2 — `T017`–`T026`)**: Depends on Phase 2 (`T006`) and US1 alert action enum updates (`T010`, `T011`) to avoid merge conflicts in `internal/domain/alert.go` and `internal/domain/inspection.go`.
- **Phase 5 (US3 — `T027`–`T031`)**: Independent of US1/US2 backend code; only coordinates UI edits in `index.html` and `app.js` cleanly after `T014`/`T016`/`T026` (or merges trivially in separate DOM sections).
- **Phase 6 (Polish — `T032`–`T035`)**: Depends on completion of US1, US2, and US3.

### User Story Dependencies

- **US1 (P1 — In-Transit Replacement)**: MVP delivery; zero dependency on US2 or US3 (only needs `AuditEvent`/`AuditStore` from Phase 2 for `T013`).
- **US2 (P1 — Audited Cleartext Reveal & Export)**: Builds cleanly on Phase 2 (`audit_logs`) and US1's extended `SecurityAlert.Action` (`T010`–`T011`); completely independent of US3.
- **US3 (P2 — Settings & Themes)**: Pure Control Plane UI/static handler work (`internal/infrastructure/c2web/`); independent of US1 and US2 backend logic.

### Within Each User Story

1. Write failing tests first (`T007`–`T009`, `T017`–`T020`, `T027`).
2. Implement `domain` changes before `application` and `infrastructure` adapters (`internal/domain` maintains zero external dependencies).
3. Wire pure JS helpers (`policy-logic.js`, `alerts-export.js`) and `api.js` before `app.js` DOM event wiring.

### Parallel Opportunities

- **Setup**: `T002` runs sequentially after `T001`.
- **Foundational**: `T003`, `T004`, and `T005` all touch distinct files and run in parallel before `T006`.
- **US1**: Tests `T007`, `T008`, `T009` run in parallel; UI files `T014` (`index.html`) and `T015` (`policy-logic.js`) run in parallel with Go domain/proxy tasks `T010`–`T012`.
- **US2**: Tests `T017`, `T018`, `T019`, `T020` run in parallel; frontend modules `T024` (`api.js`) and `T025` (`alerts-export.js`) run in parallel with backend tasks `T021`–`T023`.
- **US3**: `T027`, `T028`, and `T029` run in parallel before `T030` wiring and `T031` visual verification.
- **Polish**: `T032` and `T033` run in parallel before `T034` and `T035`.

---

## Parallel Example: User Story 1

```text
# Launch US1 failing tests together:
- T007: internal/domain/policy_test.go
- T008: internal/infrastructure/proxy/replace_test.go
- T009: internal/infrastructure/storage/contracts_test.go

# Once domain rules & inspection (T010 -> T011) are ready, run backend & UI helpers in parallel:
- T012: internal/infrastructure/proxy/rewrite.go + server.go
- T014: internal/infrastructure/c2web/static/index.html
- T015: internal/infrastructure/c2web/static/assets/policy-logic.js
```

## Parallel Example: User Story 2

```text
# Launch US2 failing tests together:
- T017: internal/application/audit_and_reveal_test.go
- T018: internal/infrastructure/c2api/router_test.go
- T019: internal/infrastructure/storage/bbolt_store_test.go + postgres_integration_test.go
- T020: internal/infrastructure/telegram/bot_poller_test.go

# Run JS export/API helpers alongside PostgreSQL store work:
- T022: internal/infrastructure/storage/postgres/alert_store.go
- T024: internal/infrastructure/c2web/static/assets/api.js
- T025: internal/infrastructure/c2web/static/assets/alerts-export.js
```

## Parallel Example: User Story 3

```text
# Prepare test, HTML modal, and CSS themes in parallel:
- T027: internal/infrastructure/c2web/handler_test.go
- T028: internal/infrastructure/c2web/static/index.html
- T029: internal/infrastructure/c2web/static/assets/styles.css
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1 (`T001`–`T002`) and Phase 2 (`T003`–`T006`).
2. Complete Phase 3 (`T007`–`T016`) for **User Story 1 (`replace` in transit)**.
3. **STOP & VALIDATE**: Run `go test -race ./internal/domain/... ./internal/infrastructure/proxy/...` and test Scenario 1 in `quickstart.md` before building US2.

### Incremental Delivery

1. **MVP (Phase 1 + Phase 2 + US1)**: Safe in-transit secret replacement without breaking JSON payloads or upstream requests.
2. **Release 2 (US2)**: Audited cleartext reveal/copy, CSV/JSON export, zero cleartext in stdout logs, and masked Telegram preserved.
3. **Release 3 (US3)**: Control Plane Settings modal with `"oni-purple-ops"` and `"classic-corporate"` themes + browser visual check.
4. **Hardening (Phase 6)**: Log/XSS audit, docs, `./scripts/ci-local.sh`, and full `quickstart.md` verification.

---

## Notes

- Tasks marked `[P]` touch independent files and have no incomplete dependencies.
- Keep `internal/domain/` strictly free of external dependencies (stdlib only) per Constitution Principle I.
- Never print `SecurityAlert.RawSecret` or `RuleMatch.RawSecret` to stdout/stderr application logs (Constitution Principle IV).
- Telegram integration (`internal/infrastructure/telegram/`) stays masked-only and frozen during this feature (`T020` enforces regression protection).
- Mark tasks `[x]` only after tests pass and code is verified.
