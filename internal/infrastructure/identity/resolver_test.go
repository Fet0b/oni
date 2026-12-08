package identity

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFormatWindowsIdentity(t *testing.T) {
	tests := []struct {
		name       string
		domainName string
		userName   string
		want       string
	}{
		{
			name:       "corporate AD domain and username",
			domainName: "CORP",
			userName:   "joao.silva",
			want:       `CORP\joao.silva`,
		},
		{
			name:       "local user without domain",
			domainName: "",
			userName:   "operador",
			want:       "operador",
		},
		{
			name:       "username already qualified ignores duplicate domain",
			domainName: "CORP",
			userName:   `CORP\joao.silva`,
			want:       `CORP\joao.silva`,
		},
		{
			name:       "empty username falls back to SYSTEM",
			domainName: "CORP",
			userName:   "",
			want:       FallbackSystemUser,
		},
		{
			name:       "trims whitespace and NUL bytes from WTS buffers",
			domainName: "  ACME\x00 ",
			userName:   " maria.souza\x00\x00 ",
			want:       `ACME\maria.souza`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatWindowsIdentity(tc.domainName, tc.userName)
			if got != tc.want {
				t.Fatalf("FormatWindowsIdentity(%q, %q) = %q, want %q", tc.domainName, tc.userName, got, tc.want)
			}
		})
	}
}

func TestResolveWindowsUser(t *testing.T) {
	tests := []struct {
		name          string
		lookupSession func() (string, string, bool)
		lookupProcess func() (string, error)
		want          string
	}{
		{
			name: "active WTS AD session takes precedence over SYSTEM service process",
			lookupSession: func() (string, string, bool) {
				return "CORP", "ana.lima", true
			},
			lookupProcess: func() (string, error) {
				return `NT AUTHORITY\SYSTEM`, nil
			},
			want: `CORP\ana.lima`,
		},
		{
			name: "active WTS local session without domain returns username",
			lookupSession: func() (string, string, bool) {
				return "", "localadmin", true
			},
			lookupProcess: func() (string, error) {
				return "SYSTEM", nil
			},
			want: "localadmin",
		},
		{
			name: "no active session with SYSTEM process falls back to SYSTEM",
			lookupSession: func() (string, string, bool) {
				return "", "", false
			},
			lookupProcess: func() (string, error) {
				return `NT AUTHORITY\SYSTEM`, nil
			},
			want: FallbackSystemUser,
		},
		{
			name: "no active session with interactive process user returns process user",
			lookupSession: func() (string, string, bool) {
				return "", "", false
			},
			lookupProcess: func() (string, error) {
				return `WKS01\dev`, nil
			},
			want: `WKS01\dev`,
		},
		{
			name: "both session and process lookup fail falls back to SYSTEM",
			lookupSession: func() (string, string, bool) {
				return "", "", false
			},
			lookupProcess: func() (string, error) {
				return "", errors.New("lookup unavailable")
			},
			want: FallbackSystemUser,
		},
		{
			name: "session returning SYSTEM account falls back safely",
			lookupSession: func() (string, string, bool) {
				return "NT AUTHORITY", "SYSTEM", true
			},
			lookupProcess: func() (string, error) {
				return "SYSTEM", nil
			},
			want: FallbackSystemUser,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveWindowsUser(tc.lookupSession, tc.lookupProcess)
			if got != tc.want {
				t.Fatalf("resolveWindowsUser() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSystemResolverConcurrentRace(t *testing.T) {
	resolver := NewSystemResolver()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if u := resolver.CurrentUser(); u == "" {
				t.Errorf("CurrentUser() returned empty string")
			}
			if h := resolver.Hostname(); h == "" {
				t.Errorf("Hostname() returned empty string")
			}
		}()
	}
	wg.Wait()
}

func TestIdentityCacheTTLExpirationAndRace(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	var calls atomic.Int32
	users := []string{`CORP\alice`, `CORP\bob`}
	cache := newIdentityCache(5*time.Second, clock, func() string {
		n := int(calls.Add(1))
		if n == 1 {
			return users[0]
		}
		return users[1]
	})

	if got := cache.Get(); got != `CORP\alice` {
		t.Fatalf("first Get() = %q, want %q", got, `CORP\alice`)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls after first Get() = %d, want 1", calls.Load())
	}

	// Dentro do TTL (4s < 5s), não deve chamar o resolvedor novamente.
	advance(4 * time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := cache.Get(); got != `CORP\alice` {
				t.Errorf("cached Get() = %q, want %q", got, `CORP\alice`)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("calls within TTL = %d, want 1", calls.Load())
	}

	// Após expirar o TTL (+2s = 6s), deve reconsultar e atualizar o usuário.
	advance(2 * time.Second)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := cache.Get(); got != `CORP\bob` {
				t.Errorf("refreshed Get() = %q, want %q", got, `CORP\bob`)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 2 {
		t.Fatalf("calls after TTL expiration = %d, want 2", calls.Load())
	}
}
