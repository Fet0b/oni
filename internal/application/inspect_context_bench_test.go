package application

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

func newBenchmarkInspectUseCase(t testing.TB, captureContext bool) *InspectRequestUseCase {
	t.Helper()
	rules := []domain.RegexRule{
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock},
		{ID: "OPENAI_KEY", Pattern: `sk-[A-Za-z0-9]{12,}`, Action: domain.RuleActionReplace, Replacement: "[REMOVIDO]"},
	}
	pol, err := domain.NewPolicy("bench-v1", domain.PolicyModeBlock, []string{"api.openai.com"}, nil, rules)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if err := pol.ConfigureContext(&captureContext, domain.DefaultMaxContextBytes); err != nil {
		t.Fatalf("ConfigureContext: %v", err)
	}
	return NewInspectRequestUseCase(&stubPolicyRepo{policy: pol}, &stubDispatcher{accept: false}, stubIdentity{user: `CORP\bench`, host: "WKS-BENCH"})
}

func BenchmarkInspectRequestAllowWithContext(b *testing.B) {
	uc := newBenchmarkInspectUseCase(b, true)
	req := domain.InspectionRequest{
		Host:        "api.openai.com",
		Method:      "POST",
		URL:         "https://api.openai.com/v1/chat/completions",
		Headers:     map[string][]string{"Content-Type": {"application/json"}},
		BodySample:  []byte(`{"prompt":"` + strings.Repeat("Explique Go e DDD em detalhes ", 120) + `"}`),
		BodyTextual: true,
		BodyIsJSON:  true,
		Username:    `CORP\bench`,
		Hostname:    "WKS-BENCH",
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec := uc.Execute(req)
		if dec.Action != domain.DecisionAllow {
			b.Fatalf("expected allow, got %s", dec.Action)
		}
	}
}

func TestInspectRequestAllowZeroExtraContextAllocs(t *testing.T) {
	ucDisabled := newBenchmarkInspectUseCase(t, false)
	ucEnabled := newBenchmarkInspectUseCase(t, true)

	req := domain.InspectionRequest{
		Host:        "api.openai.com",
		Method:      "POST",
		URL:         "https://api.openai.com/v1/chat/completions",
		Headers:     map[string][]string{"Content-Type": {"application/json"}},
		BodySample:  []byte(`{"prompt":"` + strings.Repeat("Nenhum segredo presente aqui ", 150) + `"}`),
		BodyTextual: true,
		BodyIsJSON:  true,
		Username:    `CORP\bench`,
		Hostname:    "WKS-BENCH",
	}

	allocsDisabled := testing.AllocsPerRun(50, func() {
		if dec := ucDisabled.Execute(req); dec.Action != domain.DecisionAllow {
			t.Fatalf("unexpected action: %s", dec.Action)
		}
	})
	allocsEnabled := testing.AllocsPerRun(50, func() {
		if dec := ucEnabled.Execute(req); dec.Action != domain.DecisionAllow {
			t.Fatalf("unexpected action: %s", dec.Action)
		}
	})

	if allocsEnabled > allocsDisabled {
		t.Fatalf("context capture added heap allocations on allowed traffic: enabled=%.2f disabled=%.2f", allocsEnabled, allocsDisabled)
	}
}

func TestInspectRequestContextLatencyP95Under50ms(t *testing.T) {
	uc := newBenchmarkInspectUseCase(t, true)
	allowReq := domain.InspectionRequest{
		Host:        "api.openai.com",
		Method:      "POST",
		URL:         "https://api.openai.com/v1/chat/completions",
		Headers:     map[string][]string{"Content-Type": {"application/json"}},
		BodySample:  []byte(strings.Repeat("prompt textual extenso sem vazamento ", 400)), // ~14.8 KB
		BodyTextual: true,
		Username:    `CORP\bench`,
		Hostname:    "WKS-BENCH",
	}
	matchReq := allowReq
	matchReq.BodySample = []byte(strings.Repeat("prompt textual extenso antes ", 520) + " usar AKIAIOSFODNN7EXAMPLE aqui")

	const total = 200
	samples := make([]time.Duration, 0, total)
	for i := 0; i < total; i++ {
		req := allowReq
		if i%4 == 0 {
			req = matchReq
		}
		start := time.Now()
		_ = uc.Execute(req)
		samples = append(samples, time.Since(start))
	}

	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	p95 := samples[(total*95)/100]
	if p95 >= 50*time.Millisecond {
		t.Fatalf("p95 latency = %v, want < 50ms", p95)
	}
}
