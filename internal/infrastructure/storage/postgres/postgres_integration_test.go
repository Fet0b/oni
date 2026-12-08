package postgres

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

func TestPostgresIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL / DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool error: %v", err)
	}
	defer pool.Close()

	if err := RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations error: %v", err)
	}

	policyStore := NewPolicyStore(pool)
	ver := fmt.Sprintf("pg-test-%d", time.Now().UnixNano())
	p, err := domain.NewPolicy(
		ver,
		domain.PolicyModeBlock,
		[]string{"pastebin.com"},
		[]string{"*.banco.com.br"},
		[]domain.RegexRule{{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock}},
	)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}
	if err := policyStore.SaveContext(ctx, p); err != nil {
		t.Fatalf("SaveContext error: %v", err)
	}
	loaded, err := policyStore.LoadActive(ctx)
	if err != nil || loaded == nil || loaded.Version != ver {
		t.Fatalf("LoadActive = (%+v, %v), want version %s", loaded, err, ver)
	}

	alertStore := NewAlertStore(pool)
	alertID := fmt.Sprintf("evt-pg-%d", time.Now().UnixNano())
	alert := domain.SecurityAlert{
		ID:            alertID,
		Timestamp:     time.Now().UTC(),
		Username:      `CORP\pgtester`,
		Hostname:      "WKS-PG-01",
		URL:           "https://pastebin.com/api",
		PolicyVersion: ver,
		RuleIDs:       []string{"AWS_KEY"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
	}

	inserted, err := alertStore.SaveIdempotent(ctx, alert)
	if err != nil || !inserted {
		t.Fatalf("first SaveIdempotent = (%v, %v), want (true, nil)", inserted, err)
	}
	dupInserted, err := alertStore.SaveIdempotent(ctx, alert)
	if err != nil || dupInserted {
		t.Fatalf("duplicate SaveIdempotent = (%v, %v), want (false, nil)", dupInserted, err)
	}

	found, err := alertStore.Query(ctx, domain.AlertFilter{Hostname: "WKS-PG-01", Action: domain.DecisionBlock, Limit: 10})
	if err != nil {
		t.Fatalf("Query error: %v", err)
	}
	var matched bool
	for _, item := range found {
		if item.ID == alertID {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("expected alert %s in query results", alertID)
	}
}

// TestPostgresReplaceRawSecretAndAudit valida a migration 002: ação `replace`, coluna
// raw_secret (ida e volta, com legado vazio) e a tabela audit_logs imutável.
func TestPostgresReplaceRawSecretAndAudit(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL / DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool error: %v", err)
	}
	defer pool.Close()
	if err := RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations error: %v", err)
	}

	alerts := NewAlertStore(pool)
	suffix := time.Now().UnixNano()
	withSecret := domain.SecurityAlert{
		ID: fmt.Sprintf("evt-pg-replace-%d", suffix), Timestamp: time.Now().UTC(),
		Username: `CORP\pg`, Hostname: "WKS-PG-REPLACE", URL: "https://example.test/x",
		PolicyVersion: "v1", RuleIDs: []string{"OPENAI_KEY"}, Action: domain.DecisionReplace,
		MaskedSnippet: "sk-p****", RawSecret: "sk-projAlpha\nsk-projBeta",
	}
	legacy := withSecret
	legacy.ID = fmt.Sprintf("evt-pg-legacy-%d", suffix)
	legacy.Action = domain.DecisionAlertOnly
	legacy.RawSecret = ""

	for _, a := range []domain.SecurityAlert{withSecret, legacy} {
		if inserted, err := alerts.SaveIdempotent(ctx, a); err != nil || !inserted {
			t.Fatalf("SaveIdempotent(%s) = (%v, %v)", a.ID, inserted, err)
		}
	}

	got, err := alerts.GetByID(ctx, withSecret.ID)
	if err != nil || got.RawSecret != withSecret.RawSecret || got.Action != domain.DecisionReplace {
		t.Fatalf("GetByID = (%+v, %v), want raw_secret and replace action", got, err)
	}
	gotLegacy, err := alerts.GetByID(ctx, legacy.ID)
	if err != nil || gotLegacy.RawSecret != "" {
		t.Fatalf("legacy GetByID = (%+v, %v), want empty raw_secret", gotLegacy, err)
	}
	if _, err := alerts.GetByID(ctx, "evt-does-not-exist"); err != domain.ErrAlertNotFound {
		t.Fatalf("GetByID missing = %v, want ErrAlertNotFound", err)
	}

	audit := NewAuditStore(pool)
	event, err := domain.NewAuditEvent(fmt.Sprintf("aud-pg-%d", suffix), "c2-admin", domain.AuditRevealSecret,
		domain.AuditTargetAlert, withSecret.ID, map[string]any{"rule_ids": []string{"OPENAI_KEY"}}, time.Now())
	if err != nil {
		t.Fatalf("NewAuditEvent: %v", err)
	}
	if err := audit.Record(ctx, event); err != nil {
		t.Fatalf("Record: %v", err)
	}
	events, err := audit.Query(ctx, domain.AuditFilter{Action: domain.AuditRevealSecret, TargetID: withSecret.ID})
	if err != nil || len(events) != 1 || events[0].Actor != "c2-admin" {
		t.Fatalf("audit Query = (%+v, %v), want 1 event by c2-admin", events, err)
	}
}

// TestPostgresPromptContextAndLightweightProjection valida a migration 003 e a projeção
// leve (IncludeContext=false) vs completa (IncludeContext=true e GetByID) no PostgreSQL.
func TestPostgresPromptContextAndLightweightProjection(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL / DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool error: %v", err)
	}
	defer pool.Close()
	if err := RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations error: %v", err)
	}

	alerts := NewAlertStore(pool)
	suffix := time.Now().UnixNano()
	host := fmt.Sprintf("WKS-PG-CTX-%d", suffix)

	withCtx := domain.SecurityAlert{
		ID:               fmt.Sprintf("evt-pg-ctx-%d", suffix),
		Timestamp:        time.Now().UTC(),
		Username:         `CORP\pgctx`,
		Hostname:         host,
		URL:              "https://api.openai.com/v1/chat",
		PolicyVersion:    "v3",
		RuleIDs:          []string{"OPENAI_KEY"},
		Action:           domain.DecisionReplace,
		MaskedSnippet:    "sk-p****",
		RawSecret:        "sk-pgSecret123456",
		SanitizedContext: "Refatore usando [CREDENCIAL_REMOVIDA]",
		ContextTruncated: true,
	}
	legacy := withCtx
	legacy.ID = fmt.Sprintf("evt-pg-ctx-legacy-%d", suffix)
	legacy.RawSecret = ""
	legacy.SanitizedContext = ""
	legacy.ContextTruncated = false

	for _, a := range []domain.SecurityAlert{withCtx, legacy} {
		if inserted, err := alerts.SaveIdempotent(ctx, a); err != nil || !inserted {
			t.Fatalf("SaveIdempotent(%s) = (%v, %v)", a.ID, inserted, err)
		}
	}

	// Projeção leve: trafega apenas has_raw_secret e has_context.
	light, err := alerts.Query(ctx, domain.AlertFilter{Hostname: host, IncludeContext: false, Limit: 10})
	if err != nil || len(light) != 2 {
		t.Fatalf("lightweight Query = (%d items, %v)", len(light), err)
	}
	for _, it := range light {
		if it.RawSecret != "" || it.SanitizedContext != "" {
			t.Fatalf("lightweight Query returned full payload unexpectedly: %+v", it)
		}
		if it.ID == withCtx.ID && (!it.HasRawSecret || !it.HasContext || !it.ContextTruncated) {
			t.Fatalf("lightweight flags mismatch for withCtx: %+v", it)
		}
		if it.ID == legacy.ID && (it.HasRawSecret || it.HasContext || it.ContextTruncated) {
			t.Fatalf("lightweight flags mismatch for legacy: %+v", it)
		}
	}

	// Projeção completa para exportação: inclui SanitizedContext e RawSecret.
	full, err := alerts.Query(ctx, domain.AlertFilter{Hostname: host, IncludeContext: true, Limit: 10})
	if err != nil || len(full) != 2 {
		t.Fatalf("full Query = (%d items, %v)", len(full), err)
	}
	if full[0].ID == withCtx.ID && (full[0].SanitizedContext != withCtx.SanitizedContext || full[0].RawSecret != withCtx.RawSecret) {
		t.Fatalf("full Query mismatch: %+v", full[0])
	}

	gotDetail, err := alerts.GetByID(ctx, withCtx.ID)
	if err != nil || gotDetail.SanitizedContext != withCtx.SanitizedContext || !gotDetail.ContextTruncated {
		t.Fatalf("GetByID context mismatch: (%+v, %v)", gotDetail, err)
	}
}
