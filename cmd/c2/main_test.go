package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEnvOrDefault(t *testing.T) {
	t.Run("returns trimmed env value when set", func(t *testing.T) {
		t.Setenv("ANJO_TEST_ENV_VAR", "  /app/custom.json  ")
		got := envOrDefault("ANJO_TEST_ENV_VAR", "default.json")
		if got != "/app/custom.json" {
			t.Fatalf("expected /app/custom.json, got %q", got)
		}
	})

	t.Run("returns fallback when empty or whitespace", func(t *testing.T) {
		t.Setenv("ANJO_TEST_ENV_VAR", "   ")
		got := envOrDefault("ANJO_TEST_ENV_VAR", ":9090")
		if got != ":9090" {
			t.Fatalf("expected :9090, got %q", got)
		}
	})
}

func TestHealthcheckURL(t *testing.T) {
	tests := []struct {
		name       string
		listenAddr string
		want       string
	}{
		{
			name:       "port only binds loopback",
			listenAddr: ":9090",
			want:       "http://127.0.0.1:9090/healthz",
		},
		{
			name:       "wildcard ipv4 binds loopback",
			listenAddr: "0.0.0.0:8443",
			want:       "http://127.0.0.1:8443/healthz",
		},
		{
			name:       "wildcard ipv6 binds loopback",
			listenAddr: "[::]:9091",
			want:       "http://127.0.0.1:9091/healthz",
		},
		{
			name:       "explicit host preserved",
			listenAddr: "127.0.0.1:19090",
			want:       "http://127.0.0.1:19090/healthz",
		},
		{
			name:       "malformed address falls back to default",
			listenAddr: "invalid-addr",
			want:       "http://127.0.0.1:9090/healthz",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := healthcheckURL(tc.listenAddr)
			if got != tc.want {
				t.Fatalf("healthcheckURL(%q) = %q, want %q", tc.listenAddr, got, tc.want)
			}
		})
	}
}

func TestRunHealthcheck(t *testing.T) {
	t.Run("succeeds on 200 OK", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				t.Fatalf("unexpected path %q", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := runHealthcheck(ctx, srv.URL+"/healthz"); err != nil {
			t.Fatalf("expected nil error on 200 OK, got %v", err)
		}
	})

	t.Run("fails on non-200 status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := runHealthcheck(ctx, srv.URL+"/healthz"); err == nil {
			t.Fatal("expected error on 503 status, got nil")
		}
	})

	t.Run("fails on unreachable server", func(t *testing.T) {
		srv := httptest.NewServer(http.NewServeMux())
		target := srv.URL + "/healthz"
		srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := runHealthcheck(ctx, target); err == nil {
			t.Fatal("expected error for closed server, got nil")
		}
	})
}
