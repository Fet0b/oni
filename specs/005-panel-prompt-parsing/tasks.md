---

description: "Task list for feature 005-panel-prompt-parsing (Panel prompt parsing and Ver bruto toggle)"
---

# Tasks: Parsing de Prompt e Visualização Bruta no Painel

**Input**: Design documents from `/specs/005-panel-prompt-parsing/`  
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: Required by Constitution v2.0.0 (Principle VII — table-driven unit tests in `domain`/`application`/`promptparser`, `-race` API tests in `c2api`, static CSP/XSS audit + UI contract tests in `c2web`, and `./scripts/ci-local.sh`).

**Organization**: Tasks are grouped by phase and user story (`US1`, `US2`, `US3`) so each story can be implemented, tested, and verified independently while keeping `internal/domain` dependency-free per DDD.

## Format: `[ID] [P?] [Story?] Description with file path`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`, `[US2]`, `[US3]`) — omitted in Setup, Foundational, and Polish phases
- Constrained fields cite [data-model.md](data-model.md) (`Entity.field`) directly instead of duplicating validation prose

## Path Conventions

- Domain core (pure stdlib): `internal/domain/`
- Application use cases: `internal/application/`
- Control Plane adapters: `internal/infrastructure/promptparser/`, `internal/infrastructure/c2api/`, `internal/infrastructure/c2web/`
- Control Plane entrypoint: `cmd/c2/main.go`
- Explicitly **unchanged** (`FR-001`): `cmd/agent/`, `internal/infrastructure/proxy/`, `internal/infrastructure/storage/`, `internal/infrastructure/telegram/`, `internal/infrastructure/windivert/`

---

## Phase 1: Setup (Shared Structure)

**Purpose**: Prepare the new `promptparser` package layout and verify baseline DDD boundaries before adding domain and adapter code.

- [X] T001 Create package directory `internal/infrastructure/promptparser/` per [plan.md](plan.md) and verify clean baseline DDD boundaries with `go test ./internal/domain/... ./internal/application/...`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core domain interface (`SitePromptParser` with mandatory URL), `PromptExtractor` port, application detail wrapper (`AlertDetail`), and deterministic `Registry` skeleton that all user stories depend on.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T002 [P] Define `PromptParseMode`, `ErrEmptyParseURL`, `PromptParseInput` (`Validate()`, `NormalizedHost()`), `PromptParseResult` (`HasParsedPrompt()`), `SitePromptParser`, and `PromptExtractor` in `internal/domain/prompt_parser.go` per [data-model.md](data-model.md) (`PromptParseInput.URL`, `PromptParseInput.Payload`, `PromptParseResult.Text`, `PromptParseResult.Mode`, `PromptParseResult.ParserName`) and [contracts/prompt-parser-interface.md](contracts/prompt-parser-interface.md)
- [X] T003 [P] Write table-driven tests for mandatory `PromptParseInput.URL` validation (`ErrEmptyParseURL`), `NormalizedHost()`, and `PromptParseResult.HasParsedPrompt()` in `internal/domain/prompt_parser_test.go`
- [X] T004 Implement `AlertDetail`, `WithPromptExtractor(domain.PromptExtractor)`, and `GetDetail(ctx, id)` (preserving backwards-compatible `GetByID`) in `internal/application/ingest_alert.go` per [data-model.md](data-model.md) (`AlertDetail.Alert`, `AlertDetail.Parsed`) (depends on T002)
- [X] T005 [P] Add unit tests for `IngestAlertUseCase.GetDetail` (`specific`/`generic`/`raw` extractor results, `nil` extractor, and legacy alert without `SanitizedContext`) in `internal/application/control_plane_test.go` (depends on T004)
- [X] T006 Implement `Registry` skeleton (`NewRegistry`, `Extract` enforcing mandatory `PromptParseInput.URL` validation and `specific -> generic -> raw` precedence) in `internal/infrastructure/promptparser/registry.go` per [contracts/prompt-parser-interface.md](contracts/prompt-parser-interface.md) and [data-model.md](data-model.md) (`PromptParseInput.URL`, `PromptParseInput.Payload`, `PromptParseResult.Text`, `PromptParseResult.Mode`, `PromptParseResult.ParserName`) (depends on T002)

**Checkpoint**: Foundation ready — `SitePromptParser` contract, `IngestAlertUseCase.GetDetail`, and `Registry` skeleton are in place; User Story implementation can begin.

---

## Phase 3: User Story 1 - Leitura Limpa do Prompt do `chatgpt.com` no Painel de Controle (Priority: P1) 🎯 MVP

**Goal**: Extract and display only the sanitized user prompt/message by default in `#alert-modal` for alerts originating from ChatGPT (`chatgpt.com` / `chat.openai.com`), while rejecting internal telemetry payloads and keeping the separate audited secret reveal flow intact.

**Independent Test**: Ingest a `chatgpt.com` alert with conversation JSON metadata (`messages[].content.parts[]`) + masked secret in `sanitized_context`, request `GET /api/v1/alerts/{id}` and open `#alert-modal`, and verify only the extracted sanitized prompt renders by default while `raw_secret` remains excluded until **Revelar Credencial** (`POST /reveal`).

### Tests for User Story 1

> **NOTE: Write these tests FIRST and verify they FAIL before implementing `T009`–`T012`.**

- [X] T007 [P] [US1] Write table-driven tests for `ChatGPTParser` covering `Matches(rawURL)` (`chatgpt.com`, `*.chatgpt.com`, `chat.openai.com`, non-ChatGPT hosts, empty URL), extraction of `messages` (`author.role == "user"` / `role == "user"`, `content.parts[]` strings and multimodal mixed parts, string `content`, `[{"type":"text","text":"..."}]` blocks), `input`, `prompt`, preservation of masked/replaced credentials, explicit rejection of ChatGPT `turn_analytics`/`logger` telemetry and NDJSON with `45453.{CPF}`, and safe rejection of truncated/malformed JSON in `internal/infrastructure/promptparser/chatgpt_test.go`
- [X] T008 [P] [US1] Add C2 API tests for `GET /api/v1/alerts/{id}` with a `chatgpt.com` alert asserting `parse_mode: "specific"`, `parser_name: "chatgpt.com"`, `parsed_prompt`, preserved `sanitized_context`, `Cache-Control: no-store`, and absence of `raw_secret` in `internal/infrastructure/c2api/router_test.go`

### Implementation for User Story 1

- [X] T009 [US1] Implement `ChatGPTParser` satisfying `domain.SitePromptParser` (`Name() == "chatgpt.com"`, `Matches`, strict `encoding/json` `Parse` with `turn_analytics`/`logger` rejection) in `internal/infrastructure/promptparser/chatgpt.go` per [data-model.md](data-model.md) (`PromptParseInput.URL`, `PromptParseInput.Payload`) and [contracts/prompt-parser-interface.md](contracts/prompt-parser-interface.md)
- [X] T010 [US1] Register `NewChatGPTParser()` as the sole specific site parser in `NewDefaultRegistry()` in `internal/infrastructure/promptparser/registry.go` and inject `ingestUC.WithPromptExtractor(promptparser.NewDefaultRegistry())` in `cmd/c2/main.go` (depends on T006, T009)
- [X] T011 [US1] Extend `alertDetailResponse` (`parsed_prompt`, `parse_mode`, `parser_name`) and update `handleGetAlertDetail` to call `h.ingestAlert.GetDetail` in `internal/infrastructure/c2api/router.go` per [contracts/control-plane-api.yaml](contracts/control-plane-api.yaml) and [data-model.md](data-model.md) (`alertDetailResponse.parsed_prompt`, `alertDetailResponse.parse_mode`, `alertDetailResponse.parser_name`, `alertDetailResponse.sanitized_context`) (depends on T004, T010)
- [X] T012 [US1] Update `renderAlertContextSection` in `internal/infrastructure/c2web/static/assets/app.js` to display `detail.parsed_prompt` by default via `.textContent` when `parse_mode !== "raw"` while preserving the separate audited secret reveal flow (`POST /reveal`) (depends on T011)

**Checkpoint**: User Story 1 is functional and testable independently as the MVP (`chatgpt.com` clean prompt extraction -> `GET /api/v1/alerts/{id}` -> `#alert-modal` safe rendering).

---

## Phase 4: User Story 2 - Botão "Ver Bruto" Exclusivo no Painel de Controle (Priority: P1)

**Goal**: Provide a **Ver bruto** toggle button exclusively in the Control Panel `#alert-modal` when a prompt was extracted so analysts can switch on demand between the extracted prompt and the full sanitized raw payload (with state reset per alert), without modifying the endpoint agent or Telegram notifications.

**Independent Test**: Open a parsed `chatgpt.com` alert in `#alert-modal`, click **Ver bruto** to inspect the full `sanitized_context`, click **Ver prompt extraído** to switch back without page reload, open a second alert to confirm state resets, and verify Telegram and agent files remain untouched.

### Tests for User Story 2

- [X] T013 [P] [US2] Add `TestEmbeddedFeature005UIContracts` asserting `#alert-context-parse-badge`, `#alert-context-toggle-raw-btn`, `"Ver bruto"` label, `parsed_prompt`/`parse_mode`/`parser_name` handling, strict `.textContent` usage, and preserving `TestEmbeddedAssetsStaticSecurityAudit` (CSP/anti-XSS) in `internal/infrastructure/c2web/handler_test.go`
- [X] T014 [P] [US2] Verify via regression assertions in `internal/infrastructure/telegram/bot_poller_test.go` and `internal/infrastructure/c2api/router_test.go` that Telegram never receives `sanitized_context`/`parsed_prompt` and `GET /api/v1/alerts/{id}` never leaks `raw_secret` alongside raw payload

### Implementation for User Story 2

- [X] T015 [P] [US2] Add `#alert-context-parse-badge` and `#alert-context-toggle-raw-btn` (`"Ver bruto"`) inside `#alert-context-section` header in `internal/infrastructure/c2web/static/index.html` per [contracts/panel-ui-contract.md](contracts/panel-ui-contract.md)
- [X] T016 [P] [US2] Style `#alert-context-section` controls (`#alert-context-parse-badge` and `#alert-context-toggle-raw-btn`) using theme CSS custom properties compatible with `[data-theme="oni-purple-ops"]` and `[data-theme="classic-corporate"]` in `internal/infrastructure/c2web/static/assets/styles.css` per [contracts/panel-ui-contract.md](contracts/panel-ui-contract.md)
- [X] T017 [US2] Implement `alertModalContextView` state, instant `"Ver bruto"` ↔ `"Ver prompt extraído"` switching via `.textContent`, `#alert-context-parse-badge` updates, and mandatory reset in `renderAlertContextSection` and `closeAlertModal` in `internal/infrastructure/c2web/static/assets/app.js` per [data-model.md](data-model.md) (`alertModalContextView.rawText`, `alertModalContextView.parsedText`, `alertModalContextView.parseMode`, `alertModalContextView.parserName`, `alertModalContextView.showingRaw`) and [contracts/panel-ui-contract.md](contracts/panel-ui-contract.md) (depends on T012, T015)

**Checkpoint**: User Stories 1 AND 2 both work cleanly — extracted view by default + instant **Ver bruto** toggle exclusive to the Control Panel.

---

## Phase 5: User Story 3 - Extrator Genérico e Fallback Automático para Payload Bruto (Priority: P2)

**Goal**: Support common prompt/message structures from any other origin via `GenericParser` (with **Ver bruto** enabled) and automatically fall back to displaying the full sanitized raw payload without errors whenever neither `ChatGPTParser` nor `GenericParser` can extract a valid user message (including telemetry/NDJSON events).

**Independent Test**: Open (a) an alert from a non-ChatGPT domain with common JSON/form payload and verify `parse_mode: "generic"` + **Ver bruto** button, and (b) an alert with ChatGPT NDJSON telemetry (`turn-analytics` / `45453.{CPF}`), plain text, or truncated JSON and verify `parse_mode: "raw"` renders `sanitized_context` automatically with **Ver bruto** hidden and zero UI errors.

### Tests for User Story 3

- [X] T018 [P] [US3] Write table-driven tests for `GenericParser` covering JSON top-level keys (`prompt`, `message`, `input`, `query`, `text`, `content`), `messages` array (`user`/`human`, `content.parts`, `type=="text"` blocks), `application/x-www-form-urlencoded` payloads, anti-telemetry guard rejecting `turn_analytics`/`logger` JSON even with `"message"`, rejection of NDJSON/free-form text/truncated JSON, and mandatory `PromptParseInput.URL` in `internal/infrastructure/promptparser/generic_test.go`
- [X] T019 [P] [US3] Write table-driven tests for `Registry` verifying `specific -> generic -> raw` precedence, fallback to `raw` on ChatGPT `turn-analytics` NDJSON (`45453.{CPF}`) and malformed/truncated `chatgpt.com` JSON, mandatory URL rejection, and extensibility with a mock second site parser in `internal/infrastructure/promptparser/registry_test.go`
- [X] T020 [P] [US3] Extend `internal/infrastructure/c2api/router_test.go` with `GET /api/v1/alerts/{id}` cases for `parse_mode: "generic"`, `parse_mode: "raw"` (ChatGPT `turn-analytics` NDJSON, plain text, and truncated JSON with `context_truncated: true`), and legacy alerts (`has_context: false`)

### Implementation for User Story 3

- [X] T021 [US3] Implement `GenericParser` satisfying `domain.SitePromptParser` (`Name() == "generic"`, `Matches`, `Parse` for common JSON keys/`messages` with `turn_analytics`/`logger` guard and `url.ParseQuery`) in `internal/infrastructure/promptparser/generic.go` per [data-model.md](data-model.md) (`PromptParseInput.URL`, `PromptParseInput.Payload`) and [contracts/prompt-parser-interface.md](contracts/prompt-parser-interface.md)
- [X] T022 [US3] Wire `NewGenericParser()` as the generic fallback parser inside `NewDefaultRegistry()` in `internal/infrastructure/promptparser/registry.go` (depends on T010, T021)
- [X] T023 [US3] Handle `parse_mode === "generic"` (`"Extraído: genérico"` + **Ver bruto** visible), `parse_mode === "raw"` (`"Payload bruto"` + **Ver bruto** hidden), and legacy (`has_context === false`, badge and button hidden) states in `internal/infrastructure/c2web/static/assets/app.js` per [contracts/panel-ui-contract.md](contracts/panel-ui-contract.md) (depends on T017, T022)

**Checkpoint**: All user stories (`US1`, `US2`, `US3`) are independently functional (`chatgpt.com` specific -> generic -> automatic raw fallback + **Ver bruto**).

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Documentation updates, scope verification, didactic Go comments review, and full CI Local-First validation.

- [X] T024 [P] Update `README.md` documenting Control Panel prompt parsing (`chatgpt.com` + generic + **Ver bruto**) and the extensible `domain.SitePromptParser` contract referencing `specs/005-panel-prompt-parsing/contracts/prompt-parser-interface.md`
- [X] T025 Verify zero out-of-scope edits (`cmd/agent/`, `internal/infrastructure/proxy/`, `internal/infrastructure/storage/`, `internal/infrastructure/telegram/`, `internal/infrastructure/windivert/`) via `git diff --stat` and review didactic Go comments in `internal/domain/prompt_parser.go` and `internal/infrastructure/promptparser/*.go`
- [X] T026 Run full local CI pipeline (`./scripts/ci-local.sh` covering `gofmt`, `go vet`, DDD boundary audit, `go test -race -v ./...`, and `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...`) and validate scenarios in `specs/005-panel-prompt-parsing/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: No dependencies — starts immediately.
- **Foundational (Phase 2)**: Depends on Phase 1 (`T001`) — BLOCKS all user stories (`T002`–`T006`).
- **User Story 1 (Phase 3 — P1 MVP)**: Depends on Phase 2 (`T004`, `T006`).
- **User Story 2 (Phase 4 — P1)**: Depends on Phase 3 UI/API foundation (`T011`, `T012`) for the `#alert-context-section` modal integration; HTML/CSS/test tasks (`T013`–`T016`) can run in parallel.
- **User Story 3 (Phase 5 — P2)**: Depends on `T006`/`T010` (`Registry`) and `T017` (modal toggle state) for final UI wiring (`T023`); `GenericParser` (`T021`) and tests (`T018`–`T020`) can proceed in parallel once Phase 2 is complete.
- **Polish (Phase 6)**: Depends on Phases 3, 4, and 5 completion.

### User Story Dependencies

- **User Story 1 (P1)**: Independent after Foundational (Phase 2); delivers clean `chatgpt.com` prompt extraction end-to-end.
- **User Story 2 (P1)**: Builds the **Ver bruto** toggle on top of US1's extracted detail view in `#alert-modal`.
- **User Story 3 (P2)**: Extends the same `Registry` and modal view to support `GenericParser` and automatic raw fallback without altering US1/US2 behavior.

### Within Each User Story

- Tests (`T007`–`T008`, `T013`–`T014`, `T018`–`T020`) MUST be written first and verified to fail before implementation tasks.
- Domain contracts (`T002`) before Application (`T004`) and Infrastructure (`T006`, `T009`, `T021`).
- Backend `c2api` (`T011`) before frontend `c2web` wiring (`T012`, `T017`, `T023`).

### Parallel Opportunities

- **Foundational**: `T002` and `T003` can run in parallel; `T005` and `T006` can run in parallel once `T002`/`T004` land.
- **US1**: `T007` and `T008` in parallel before `T009`–`T012`.
- **US2**: `T013`, `T014`, `T015`, and `T016` touch separate files and can run in parallel before `T017`.
- **US3**: `T018`, `T019`, `T020`, and `T021` can run in parallel before `T022` and `T023`.

---

## Parallel Example: User Story 1

```bash
# Run US1 test tasks in parallel first:
Task: "T007 [P] [US1] ChatGPTParser table-driven tests in internal/infrastructure/promptparser/chatgpt_test.go"
Task: "T008 [P] [US1] GET /api/v1/alerts/{id} chatgpt.com tests in internal/infrastructure/c2api/router_test.go"
```

## Parallel Example: User Story 2

```bash
# Run US2 tests and HTML/CSS edits in parallel:
Task: "T013 [P] [US2] TestEmbeddedFeature005UIContracts in internal/infrastructure/c2web/handler_test.go"
Task: "T014 [P] [US2] Telegram/C2 secret isolation regression in internal/infrastructure/telegram/bot_poller_test.go"
Task: "T015 [P] [US2] #alert-context-parse-badge and #alert-context-toggle-raw-btn in internal/infrastructure/c2web/static/index.html"
Task: "T016 [P] [US2] Dual-theme styles in internal/infrastructure/c2web/static/assets/styles.css"
```

## Parallel Example: User Story 3

```bash
# Run US3 parser and API tests in parallel with GenericParser implementation:
Task: "T018 [P] [US3] GenericParser tests in internal/infrastructure/promptparser/generic_test.go"
Task: "T019 [P] [US3] Registry precedence & telemetry fallback tests in internal/infrastructure/promptparser/registry_test.go"
Task: "T020 [P] [US3] API generic/raw/telemetry/legacy tests in internal/infrastructure/c2api/router_test.go"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1: Setup (`T001`).
2. Complete Phase 2: Foundational (`T002`–`T006`).
3. Complete Phase 3: User Story 1 (`T007`–`T012`).
4. **STOP and VALIDATE**: Verify `chatgpt.com` prompt extraction in `GET /api/v1/alerts/{id}` and `#alert-modal` with `go test -race ./internal/domain/... ./internal/application/... ./internal/infrastructure/promptparser/... ./internal/infrastructure/c2api/... ./internal/infrastructure/c2web/...`.

### Incremental Delivery

1. Setup + Foundational → Standard `SitePromptParser` interface (with mandatory URL) ready.
2. Add User Story 1 (`chatgpt.com` clean prompt) → Validate independently (MVP!).
3. Add User Story 2 (**Ver bruto** toggle exclusive in Control Panel) → Validate independently.
4. Add User Story 3 (`GenericParser` + automatic raw fallback) → Validate independently.
5. Finish with Phase 6 Polish (`README.md`, scope check, `./scripts/ci-local.sh`, `quickstart.md`).

---

## Notes

- `[P]` tasks operate on independent files without blocking dependencies.
- `[US1]`, `[US2]`, `[US3]` map directly to `specs/005-panel-prompt-parsing/spec.md`.
- Remember: keep `TestInspectRequestAllowZeroExtraContextAllocs` / `./scripts/ci-local.sh` status in mind on `T026` — any baseline CI failure unrelated to `005` must be flagged cleanly.
- Do not modify `cmd/agent/`, `internal/infrastructure/proxy/`, `internal/infrastructure/storage/`, `internal/infrastructure/telegram/`, or `internal/infrastructure/windivert/`.
