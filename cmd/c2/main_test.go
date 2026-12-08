package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/c2api"
	"github.com/Fet0b/oni/internal/infrastructure/c2web"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
)

func TestEnvOrDefault(t *testing.T) {
	t.Run("returns trimmed env value when set", func(t *testing.T) {
		t.Setenv("ONI_TEST_ENV_VAR", "  /app/custom.json  ")
		got := envOrDefault("ONI_TEST_ENV_VAR", "default.json")
		if got != "/app/custom.json" {
			t.Fatalf("expected /app/custom.json, got %q", got)
		}
	})

	t.Run("returns fallback when empty or whitespace", func(t *testing.T) {
		t.Setenv("ONI_TEST_ENV_VAR", "   ")
		got := envOrDefault("ONI_TEST_ENV_VAR", ":9090")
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

func TestEnvBoolOrDefault(t *testing.T) {
	tests := []struct {
		name     string
		envVal   string
		fallback bool
		want     bool
	}{
		{name: "empty uses true fallback", envVal: "", fallback: true, want: true},
		{name: "empty uses false fallback", envVal: "  ", fallback: false, want: false},
		{name: "false overrides true fallback", envVal: "false", fallback: true, want: false},
		{name: "0 overrides true fallback", envVal: "0", fallback: true, want: false},
		{name: "true overrides false fallback", envVal: "true", fallback: false, want: true},
		{name: "invalid falls back", envVal: "maybe", fallback: true, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ONI_TEST_BOOL_ENV", tc.envVal)
			got := envBoolOrDefault("ONI_TEST_BOOL_ENV", tc.fallback)
			if got != tc.want {
				t.Fatalf("envBoolOrDefault(%q, %v) = %v, want %v", tc.envVal, tc.fallback, got, tc.want)
			}
		})
	}
}

func TestResolveWebExposureMode(t *testing.T) {
	tests := []struct {
		name      string
		enabled   bool
		apiListen string
		webListen string
		want      webExposureMode
	}{
		{name: "disabled ignores webListen", enabled: false, apiListen: ":9090", webListen: "127.0.0.1:9091", want: webModeDisabled},
		{name: "default integrated", enabled: true, apiListen: ":9090", webListen: "", want: webModeIntegrated},
		{name: "same listen collapses to integrated", enabled: true, apiListen: "127.0.0.1:9090", webListen: " 127.0.0.1:9090 ", want: webModeIntegrated},
		{name: "different listen uses dedicated", enabled: true, apiListen: ":9090", webListen: "127.0.0.1:9091", want: webModeDedicated},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveWebExposureMode(tc.enabled, tc.apiListen, tc.webListen)
			if got != tc.want {
				t.Fatalf("resolveWebExposureMode(%v, %q, %q) = %q, want %q", tc.enabled, tc.apiListen, tc.webListen, got, tc.want)
			}
		})
	}
}

func TestBuildC2HandlersModes(t *testing.T) {
	pol, err := domain.NewPolicy("v1-web-test", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, nil)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}
	policyCache, err := cache.NewCachedPolicyStore(cache.NewMemoryPolicyRepository(pol), pol)
	if err != nil {
		t.Fatalf("NewCachedPolicyStore error: %v", err)
	}
	apiRouter := c2api.NewRouter(c2api.RouterConfig{
		Auth:         c2api.AuthConfig{AgentToken: "agent-tok", AdminToken: "admin-tok"},
		PolicyCache:  policyCache,
		ManagePolicy: application.NewManagePolicyUseCase(policyCache),
	})
	webHandler, err := c2web.NewHandler()
	if err != nil {
		t.Fatalf("c2web.NewHandler error: %v", err)
	}

	t.Run("integrated mode serves UI and API on main handler", func(t *testing.T) {
		mainH, dedH, mode := buildC2Handlers(apiRouter, webHandler, true, ":9090", "")
		if mode != webModeIntegrated || dedH != nil {
			t.Fatalf("unexpected mode=%q dedicated=%v", mode, dedH != nil)
		}
		srv := httptest.NewServer(mainH)
		defer srv.Close()

		respUI, err := http.Get(srv.URL + "/")
		if err != nil {
			t.Fatalf("GET / error: %v", err)
		}
		respUI.Body.Close()
		if respUI.StatusCode != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", respUI.StatusCode)
		}

		respAPI, err := http.Get(srv.URL + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz error: %v", err)
		}
		respAPI.Body.Close()
		if respAPI.StatusCode != http.StatusOK || !strings.Contains(respAPI.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("GET /healthz unexpected status=%d ct=%q", respAPI.StatusCode, respAPI.Header.Get("Content-Type"))
		}
	})

	t.Run("disabled mode serves only API (root returns 404)", func(t *testing.T) {
		mainH, dedH, mode := buildC2Handlers(apiRouter, nil, false, ":9090", "")
		if mode != webModeDisabled || dedH != nil {
			t.Fatalf("unexpected mode=%q dedicated=%v", mode, dedH != nil)
		}
		srv := httptest.NewServer(mainH)
		defer srv.Close()

		respUI, err := http.Get(srv.URL + "/")
		if err != nil {
			t.Fatalf("GET / error: %v", err)
		}
		respUI.Body.Close()
		if respUI.StatusCode != http.StatusNotFound {
			t.Fatalf("GET / status = %d, want 404 when disabled", respUI.StatusCode)
		}
	})

	t.Run("dedicated mode isolates UI from main port while sharing API state", func(t *testing.T) {
		mainH, dedH, mode := buildC2Handlers(apiRouter, webHandler, true, "0.0.0.0:9090", "127.0.0.1:9091")
		if mode != webModeDedicated || dedH == nil {
			t.Fatalf("unexpected mode=%q dedicated=%v", mode, dedH != nil)
		}
		mainSrv := httptest.NewServer(mainH)
		defer mainSrv.Close()
		dedSrv := httptest.NewServer(dedH)
		defer dedSrv.Close()

		respMainRoot, err := http.Get(mainSrv.URL + "/")
		if err != nil {
			t.Fatalf("main GET / error: %v", err)
		}
		respMainRoot.Body.Close()
		if respMainRoot.StatusCode != http.StatusNotFound {
			t.Fatalf("main GET / status = %d, want 404", respMainRoot.StatusCode)
		}

		respDedRoot, err := http.Get(dedSrv.URL + "/")
		if err != nil {
			t.Fatalf("dedicated GET / error: %v", err)
		}
		respDedRoot.Body.Close()
		if respDedRoot.StatusCode != http.StatusOK {
			t.Fatalf("dedicated GET / status = %d, want 200", respDedRoot.StatusCode)
		}

		req, _ := http.NewRequest(http.MethodGet, dedSrv.URL+"/api/v1/policy", nil)
		req.Header.Set("Authorization", "Bearer admin-tok")
		respDedAPI, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("dedicated GET /api/v1/policy error: %v", err)
		}
		respDedAPI.Body.Close()
		if respDedAPI.StatusCode != http.StatusOK {
			t.Fatalf("dedicated GET /api/v1/policy status = %d, want 200", respDedAPI.StatusCode)
		}
	})
}

func TestValidateAuthTokens(t *testing.T) {
	tests := []struct {
		name       string
		agentToken string
		adminToken string
		wantErr    bool
	}{
		{name: "distinct tokens pass", agentToken: "agent-tok", adminToken: "admin-tok", wantErr: false},
		{name: "empty agent token rejected", agentToken: "", adminToken: "admin-tok", wantErr: true},
		{name: "empty admin token rejected", agentToken: "agent-tok", adminToken: "   ", wantErr: true},
		{name: "identical tokens rejected", agentToken: "same-token", adminToken: "same-token", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAuthTokens(tc.agentToken, tc.adminToken)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateAuthTokens() err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}
