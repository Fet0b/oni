package postgres

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Fet0b/anjo/internal/domain"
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
