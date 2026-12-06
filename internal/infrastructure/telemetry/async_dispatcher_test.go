package telemetry

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/storage"
)

type toggleableSink struct {
	online atomic.Bool
	mu     sync.Mutex
	sent   []domain.SecurityAlert
}

func (s *toggleableSink) Send(_ context.Context, alert domain.SecurityAlert) error {
	if !s.online.Load() {
		return errors.New("c2 offline")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, alert)
	return nil
}

func (s *toggleableSink) List() []domain.SecurityAlert {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.SecurityAlert, len(s.sent))
	copy(out, s.sent)
	return out
}

func TestAsyncDispatcherStoreAndForwardRace(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "dispatcher-state.db")
	outbox, err := storage.OpenBBoltStore(dbPath, 1000)
	if err != nil {
		t.Fatalf("OpenBBoltStore error: %v", err)
	}
	defer outbox.Close()

	sink := &toggleableSink{}
	sink.online.Store(false) // Começa offline para forçar persistência em disco.

	disp := NewAsyncDispatcher(DispatcherConfig{
		Outbox:         outbox,
		Sink:           sink,
		BufferSize:     32,
		BatchSize:      10,
		InitialBackoff: 15 * time.Millisecond,
		MaxBackoff:     40 * time.Millisecond,
		PollInterval:   20 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		disp.Run(ctx)
		close(done)
	}()

	// Enfileira 5 alertas enquanto C2 está offline.
	for i := 1; i <= 5; i++ {
		ok := disp.Enqueue(domain.SecurityAlert{
			ID:            fmt.Sprintf("evt-%d", i),
			Timestamp:     time.Now().UTC(),
			Username:      `CORP\bob`,
			Hostname:      "WKS-02",
			URL:           "https://pastebin.com/api",
			PolicyVersion: "v1",
			RuleIDs:       []string{"AWS_KEY"},
			Action:        domain.DecisionBlock,
			MaskedSnippet: "AKIA****************",
		})
		if !ok {
			t.Fatalf("Enqueue(%d) returned false", i)
		}
	}

	// Aguarda gravação em bbolt enquanto C2 permanece offline.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cnt, err := outbox.PendingCount()
		if err == nil && cnt == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cnt, _ := outbox.PendingCount(); cnt != 5 {
		t.Fatalf("expected 5 alerts persisted offline in bbolt, got %d", cnt)
	}
	if len(sink.List()) != 0 {
		t.Fatalf("expected 0 sent alerts while offline")
	}

	// C2 volta online: o sender deve drenar FIFO e executar DELETE no bbolt.
	sink.online.Store(true)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cnt, err := outbox.PendingCount()
		if err == nil && cnt == 0 && len(sink.List()) == 5 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if cnt, err := outbox.PendingCount(); err != nil || cnt != 0 {
		t.Fatalf("expected bbolt queue drained (0), got (%d, %v)", cnt, err)
	}
	sent := sink.List()
	if len(sent) != 5 || sent[0].ID != "evt-1" || sent[4].ID != "evt-5" {
		t.Fatalf("unexpected FIFO delivery order: %+v", sent)
	}

	cancel()
	<-done
}
