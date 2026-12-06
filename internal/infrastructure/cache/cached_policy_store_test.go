package cache

import (
	"fmt"
	"sync"
	"testing"

	"github.com/Fet0b/anjo/internal/domain"
)

func TestCachedPolicyStoreWriteThroughAndRace(t *testing.T) {
	initial, _ := domain.NewPolicy("v0", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, nil)
	backing := NewMemoryPolicyRepository(initial)

	cached, err := NewCachedPolicyStore(backing, initial)
	if err != nil {
		t.Fatalf("NewCachedPolicyStore error: %v", err)
	}

	var wg sync.WaitGroup
	for r := 0; r < 16; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				p, raw, etag := cached.GetSnapshot()
				if p == nil || len(raw) == 0 || etag == "" || etag != p.Version {
					t.Errorf("inconsistent snapshot: p=%v len=%d etag=%q", p, len(raw), etag)
					return
				}
			}
		}()
	}

	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 1; i <= 20; i++ {
				p, _ := domain.NewPolicy(fmt.Sprintf("v-%d-%d", id, i), domain.PolicyModeBlock, nil, nil, nil)
				if err := cached.Save(p); err != nil {
					t.Errorf("Save error: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	if backing.GetActive().Version != cached.GetActive().Version {
		t.Fatalf("backing mismatch: backing=%s cached=%s", backing.GetActive().Version, cached.GetActive().Version)
	}
}
