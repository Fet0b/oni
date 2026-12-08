package application

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

type noopAlertDispatcher struct{}

func (noopAlertDispatcher) Enqueue(domain.SecurityAlert) bool { return true }

func buildBenchmarkUseCase(tb testing.TB) (*InspectRequestUseCase, []byte, []byte) {
	tb.Helper()

	rules := []domain.RegexRule{
		{ID: "AWS_ACCESS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock},
		{ID: "OPENAI_KEY", Pattern: `sk-[A-Za-z0-9]{20,}`, Action: domain.RuleActionBlock},
		{ID: "GITHUB_PAT", Pattern: `ghp_[A-Za-z0-9]{36}`, Action: domain.RuleActionBlock},
		{ID: "PRIVATE_KEY_PEM", Pattern: `-----BEGIN [A-Z ]*PRIVATE KEY-----`, Action: domain.RuleActionBlock},
		{ID: "CORP_PASS", Pattern: `MinhaEmpresa@[0-9]{4}`, Action: domain.RuleActionAlertOnly},
	}
	policy, err := domain.NewPolicy(
		"2026-12-08-bench",
		domain.PolicyModeBlock,
		[]string{"pastebin.com", "*.openai.com", "httpbin.org"},
		[]string{"update.microsoft.com"},
		rules,
	)
	if err != nil {
		tb.Fatalf("NewPolicy failed: %v", err)
	}

	uc := NewInspectRequestUseCase(
		&stubPolicyRepo{policy: policy},
		noopAlertDispatcher{},
		stubIdentity{user: `CORP\joao.silva`, host: "WKS-BENCH-01"},
	)

	// Payload de 64 KB simulando requisição realista com texto comum.
	cleanPayload := bytes.Repeat([]byte(`{"message":"normal enterprise prompt payload without credentials"}`+"\n"), 1024)
	if len(cleanPayload) > 64*1024 {
		cleanPayload = cleanPayload[:64*1024]
	}

	blockedPayload := append([]byte("secret=AKIAIOSFODNN7EXAMPLE&"), cleanPayload[:64*1024-32]...)
	return uc, cleanPayload, blockedPayload
}

func BenchmarkInspectRequestAllow(b *testing.B) {
	uc, cleanPayload, _ := buildBenchmarkUseCase(b)
	headers := map[string][]string{
		"Content-Type": {"application/json"},
		"User-Agent":   {"OniBench/1.0"},
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			dec := uc.Execute(domain.InspectionRequest{
				Host:       "api.openai.com",
				Method:     "POST",
				URL:        "https://api.openai.com/v1/responses",
				Headers:    headers,
				BodySample: cleanPayload,
			})
			if dec.Action != domain.DecisionAllow {
				b.Fatalf("unexpected decision: %s", dec.Action)
			}
		}
	})
}

func BenchmarkInspectRequestBlock(b *testing.B) {
	uc, _, blockedPayload := buildBenchmarkUseCase(b)
	headers := map[string][]string{
		"Content-Type": {"application/json"},
		"User-Agent":   {"OniBench/1.0"},
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			dec := uc.Execute(domain.InspectionRequest{
				Host:       "pastebin.com",
				Method:     "POST",
				URL:        "https://pastebin.com/api/api_post.php",
				Headers:    headers,
				BodySample: blockedPayload,
			})
			if dec.Action != domain.DecisionBlock {
				b.Fatalf("unexpected decision: %s", dec.Action)
			}
		}
	})
}

// TestInspectRequestLatencyP95Under50ms valida o critério SC-004 (< 50 ms p95 no Data Plane).
func TestInspectRequestLatencyP95Under50ms(t *testing.T) {
	uc, cleanPayload, _ := buildBenchmarkUseCase(t)
	headers := map[string][]string{
		"Content-Type": {"application/json"},
		"User-Agent":   {"OniLatencyCheck/1.0"},
	}

	const samples = 1000
	durations := make([]time.Duration, 0, samples)
	for i := 0; i < samples; i++ {
		start := time.Now()
		dec := uc.Execute(domain.InspectionRequest{
			Host:       "api.openai.com",
			Method:     "POST",
			URL:        "https://api.openai.com/v1/responses",
			Headers:    headers,
			BodySample: cleanPayload,
		})
		elapsed := time.Since(start)
		if dec.Action != domain.DecisionAllow {
			t.Fatalf("unexpected decision at sample %d: %s", i, dec.Action)
		}
		durations = append(durations, elapsed)
	}

	slices.Sort(durations)
	p95Index := int(float64(samples)*0.95) - 1
	p95 := durations[p95Index]
	t.Logf("Data Plane InspectRequest p95 (%d samples, 64KB payload, 5 RE2 rules): %s", samples, p95)

	if p95 >= 50*time.Millisecond {
		t.Fatalf("SC-004 violated: InspectRequest p95 = %s (must be < 50ms)", p95)
	}
}
