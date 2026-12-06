package cache

import (
	"fmt"
	"sync"
	"testing"

	"github.com/Fet0b/anjo/internal/domain"
)

func TestMemoryPolicyRepositoryConcurrency(t *testing.T) {
	initial, err := domain.NewPolicy("v0", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, nil)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}
	repo := NewMemoryPolicyRepository(initial)

	var wg sync.WaitGroup
	// 24 leitores concorrentes simulando o Data Plane sob carga.
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				p := repo.GetActive()
				if p == nil || p.Version == "" {
					t.Errorf("unexpected nil/empty policy during concurrent read")
					return
				}
			}
		}()
	}

	// 4 escritores concorrentes simulando atualizações de política do Control Plane.
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 1; j <= 50; j++ {
				p, err := domain.NewPolicy(
					fmt.Sprintf("v-%d-%d", id, j),
					domain.PolicyModeBlock,
					[]string{"pastebin.com"},
					nil,
					nil,
				)
				if err != nil {
					t.Errorf("NewPolicy error: %v", err)
					return
				}
				if err := repo.Save(p); err != nil {
					t.Errorf("Save error: %v", err)
					return
				}
			}
		}(w)
	}

	wg.Wait()

	if err := repo.Save(nil); err == nil {
		t.Fatal("expected error when saving nil policy")
	}
}
