package storage

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

func makeTestAlert(id string) domain.SecurityAlert {
	return domain.SecurityAlert{
		ID:            id,
		Timestamp:     time.Now().UTC(),
		Username:      `CORP\alice`,
		Hostname:      "WKS-01",
		URL:           "https://pastebin.com/api",
		PolicyVersion: "v1",
		RuleIDs:       []string{"AWS_KEY"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
	}
}

func TestBBoltStoreFIFOOverflowAckAndReopen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent-state.db")

	// Testa ordem FIFO além de 256 itens para provar ordenação Big-Endian de uint64.
	store, err := OpenBBoltStore(dbPath, 300)
	if err != nil {
		t.Fatalf("OpenBBoltStore error: %v", err)
	}

	for i := 1; i <= 270; i++ {
		if err := store.Append(makeTestAlert(fmt.Sprintf("evt-%03d", i))); err != nil {
			t.Fatalf("Append(%d) error: %v", i, err)
		}
	}

	batch, err := store.PeekBatch(300)
	if err != nil {
		t.Fatalf("PeekBatch error: %v", err)
	}
	if len(batch) != 270 {
		t.Fatalf("len(batch) = %d, want 270", len(batch))
	}
	if batch[0].Alert.ID != "evt-001" || batch[269].Alert.ID != "evt-270" {
		t.Fatalf("FIFO mismatch: first=%s last=%s", batch[0].Alert.ID, batch[269].Alert.ID)
	}

	// Testa DELETE pós-202 Accepted nos primeiros 10 itens.
	for i := 0; i < 10; i++ {
		if err := store.Acknowledge(batch[i].Seq); err != nil {
			t.Fatalf("Acknowledge error: %v", err)
		}
	}
	cnt, err := store.PendingCount()
	if err != nil || cnt != 260 {
		t.Fatalf("PendingCount = (%d, %v), want (260, nil)", cnt, err)
	}

	// Salva política válida e simula reinício do agente fechando e reabrindo o arquivo bbolt.
	pol, err := domain.NewPolicy(
		"2026-12-06-v99",
		domain.PolicyModeBlock,
		[]string{"pastebin.com"},
		[]string{"*.banco.com.br"},
		[]domain.RegexRule{{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock}},
	)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}
	if err := store.SaveLastValid(pol); err != nil {
		t.Fatalf("SaveLastValid error: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	reopened, err := OpenBBoltStore(dbPath, 260)
	if err != nil {
		t.Fatalf("reopen error: %v", err)
	}
	defer reopened.Close()

	loadedPol, err := reopened.LoadLastValid()
	if err != nil || loadedPol == nil || loadedPol.Version != "2026-12-06-v99" {
		t.Fatalf("LoadLastValid after reopen = (%+v, %v)", loadedPol, err)
	}

	// Testa teto máximo (maxPending=260): inserir mais 5 deve evictar evt-011..evt-015.
	for i := 271; i <= 275; i++ {
		if err := reopened.Append(makeTestAlert(fmt.Sprintf("evt-%03d", i))); err != nil {
			t.Fatalf("Append overflow error: %v", err)
		}
	}
	cntAfter, err := reopened.PendingCount()
	if err != nil || cntAfter != 260 {
		t.Fatalf("PendingCount after overflow = (%d, %v), want 260", cntAfter, err)
	}
	afterBatch, err := reopened.PeekBatch(5)
	if err != nil {
		t.Fatalf("PeekBatch after overflow error: %v", err)
	}
	if afterBatch[0].Alert.ID != "evt-016" {
		t.Fatalf("oldest surviving item = %s, want evt-016", afterBatch[0].Alert.ID)
	}
}

func TestBBoltStoreConcurrencyRace(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "race-state.db")
	store, err := OpenBBoltStore(dbPath, 500)
	if err != nil {
		t.Fatalf("OpenBBoltStore error: %v", err)
	}
	defer store.Close()

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				_ = store.Append(makeTestAlert(fmt.Sprintf("w%d-%d", id, i)))
			}
		}(w)
	}
	for r := 0; r < 2; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				items, err := store.PeekBatch(10)
				if err != nil {
					t.Errorf("PeekBatch error: %v", err)
					return
				}
				for _, it := range items {
					_ = store.Acknowledge(it.Seq)
				}
			}
		}()
	}
	wg.Wait()
}

// TestBBoltStorePreservesRawSecretAndReplaceAction garante que o texto claro e a ação
// `replace` sobrevivem à fila offline (store-and-forward) e a uma reabertura do banco.
func TestBBoltStorePreservesRawSecretAndReplaceAction(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent-state.db")
	store, err := OpenBBoltStore(dbPath, 10)
	if err != nil {
		t.Fatalf("OpenBBoltStore error: %v", err)
	}

	alert := makeTestAlert("evt-raw-1")
	alert.Action = domain.DecisionReplace
	alert.RawSecret = "sk-projAlpha1234567890abcd\nsk-projBeta1234567890abcde"
	if err := store.Append(alert); err != nil {
		t.Fatalf("Append error: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	reopened, err := OpenBBoltStore(dbPath, 10)
	if err != nil {
		t.Fatalf("reopen error: %v", err)
	}
	defer reopened.Close()

	items, err := reopened.PeekBatch(10)
	if err != nil || len(items) != 1 {
		t.Fatalf("PeekBatch = (%d items, %v), want 1", len(items), err)
	}
	if items[0].Alert.RawSecret != alert.RawSecret || items[0].Alert.Action != domain.DecisionReplace {
		t.Fatalf("round trip lost data: %+v", items[0].Alert)
	}
}

func TestBBoltStorePreservesSanitizedContextAndPolicyContextConfig(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent-ctx-state.db")
	store, err := OpenBBoltStore(dbPath, 10)
	if err != nil {
		t.Fatalf("OpenBBoltStore error: %v", err)
	}

	alert := makeTestAlert("evt-ctx-bbolt-1")
	alert.Action = domain.DecisionReplace
	alert.RawSecret = "sk-projOffline123456"
	alert.SanitizedContext = `{"prompt":"... use [CREDENCIAL_REMOVIDA] no deploy"}`
	alert.ContextTruncated = true
	if err := store.Append(alert); err != nil {
		t.Fatalf("Append error: %v", err)
	}

	disabled := false
	pol, err := domain.NewPolicy("v-ctx-off", domain.PolicyModeBlock, []string{"api.openai.com"}, nil, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if err := pol.ConfigureContext(&disabled, 4096); err != nil {
		t.Fatalf("ConfigureContext: %v", err)
	}
	if err := store.SaveLastValid(pol); err != nil {
		t.Fatalf("SaveLastValid: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := OpenBBoltStore(dbPath, 10)
	if err != nil {
		t.Fatalf("reopen error: %v", err)
	}
	defer reopened.Close()

	items, err := reopened.PeekBatch(10)
	if err != nil || len(items) != 1 {
		t.Fatalf("PeekBatch = (%d, %v), want 1", len(items), err)
	}
	got := items[0].Alert
	if got.SanitizedContext != alert.SanitizedContext || !got.ContextTruncated {
		t.Fatalf("round trip lost prompt context: %+v", got)
	}

	loadedPol, err := reopened.LoadLastValid()
	if err != nil || loadedPol == nil {
		t.Fatalf("LoadLastValid: (%+v, %v)", loadedPol, err)
	}
	if loadedPol.ContextCaptureEnabled() || loadedPol.EffectiveMaxContextBytes() != 4096 {
		t.Fatalf("round trip lost policy context config: enabled=%v max=%d", loadedPol.ContextCaptureEnabled(), loadedPol.EffectiveMaxContextBytes())
	}
}
