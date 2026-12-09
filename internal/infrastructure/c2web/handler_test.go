package c2web

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebHandlerSecurityHeadersAndRoutes(t *testing.T) {
	h, err := NewHandler()
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}

	tests := []struct {
		name            string
		method          string
		target          string
		wantStatus      int
		wantContentType string
		wantCacheCtrl   string
		wantAllow       string
		wantBodyContain string
	}{
		{
			name:            "GET root serves index.html with no-store",
			method:          http.MethodGet,
			target:          "/",
			wantStatus:      http.StatusOK,
			wantContentType: "text/html; charset=utf-8",
			wantCacheCtrl:   "no-store",
			wantBodyContain: "<!DOCTYPE html>",
		},
		{
			name:            "HEAD root returns 200 without body",
			method:          http.MethodHead,
			target:          "/",
			wantStatus:      http.StatusOK,
			wantContentType: "text/html; charset=utf-8",
			wantCacheCtrl:   "no-store",
		},
		{
			name:            "GET index.html serves SPA shell",
			method:          http.MethodGet,
			target:          "/index.html",
			wantStatus:      http.StatusOK,
			wantContentType: "text/html; charset=utf-8",
			wantCacheCtrl:   "no-store",
			wantBodyContain: "ONI // CONTROL PLANE",
		},
		{
			name:            "GET styles.css",
			method:          http.MethodGet,
			target:          "/assets/styles.css",
			wantStatus:      http.StatusOK,
			wantContentType: "text/css; charset=utf-8",
			wantCacheCtrl:   "no-cache",
		},
		{
			name:            "GET oni-mark.svg",
			method:          http.MethodGet,
			target:          "/assets/oni-mark.svg",
			wantStatus:      http.StatusOK,
			wantContentType: "image/svg+xml",
			wantCacheCtrl:   "no-cache",
		},
		{
			name:            "GET api.js",
			method:          http.MethodGet,
			target:          "/assets/api.js",
			wantStatus:      http.StatusOK,
			wantContentType: "text/javascript; charset=utf-8",
			wantCacheCtrl:   "no-cache",
		},
		{
			name:            "GET policy-logic.js",
			method:          http.MethodGet,
			target:          "/assets/policy-logic.js",
			wantStatus:      http.StatusOK,
			wantContentType: "text/javascript; charset=utf-8",
			wantCacheCtrl:   "no-cache",
		},
		{
			name:            "GET alerts-export.js",
			method:          http.MethodGet,
			target:          "/assets/alerts-export.js",
			wantStatus:      http.StatusOK,
			wantContentType: "text/javascript; charset=utf-8",
			wantCacheCtrl:   "no-cache",
		},
		{
			name:            "GET app.js",
			method:          http.MethodGet,
			target:          "/assets/app.js",
			wantStatus:      http.StatusOK,
			wantContentType: "text/javascript; charset=utf-8",
			wantCacheCtrl:   "no-cache",
		},
		{
			name:       "POST root returns 405 Method Not Allowed",
			method:     http.MethodPost,
			target:     "/",
			wantStatus: http.StatusMethodNotAllowed,
			wantAllow:  "GET, HEAD",
		},
		{
			name:       "PUT asset returns 405 Method Not Allowed",
			method:     http.MethodPut,
			target:     "/assets/app.js",
			wantStatus: http.StatusMethodNotAllowed,
			wantAllow:  "GET, HEAD",
		},
		{
			name:       "GET assets directory returns 404 (no listing)",
			method:     http.MethodGet,
			target:     "/assets/",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "GET missing asset returns 404",
			method:     http.MethodGet,
			target:     "/assets/does-not-exist.js",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "GET unknown path returns 404",
			method:     http.MethodGet,
			target:     "/unknown/route",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "path traversal attempt returns 404",
			method:     http.MethodGet,
			target:     "/../go.mod",
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			res := rec.Result()
			defer res.Body.Close()

			if res.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", res.StatusCode, tc.wantStatus)
			}

			// Cabeçalhos obrigatórios em todas as respostas do handler web.
			if got := res.Header.Get("Content-Security-Policy"); got != ContentSecurityPolicy {
				t.Fatalf("CSP = %q, want %q", got, ContentSecurityPolicy)
			}
			if got := res.Header.Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
			if got := res.Header.Get("X-Frame-Options"); got != "DENY" {
				t.Fatalf("X-Frame-Options = %q, want DENY", got)
			}
			if got := res.Header.Get("Referrer-Policy"); got != "no-referrer" {
				t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
			}

			if tc.wantContentType != "" {
				if got := res.Header.Get("Content-Type"); got != tc.wantContentType {
					t.Fatalf("Content-Type = %q, want %q", got, tc.wantContentType)
				}
			}
			if tc.wantCacheCtrl != "" {
				if got := res.Header.Get("Cache-Control"); got != tc.wantCacheCtrl {
					t.Fatalf("Cache-Control = %q, want %q", got, tc.wantCacheCtrl)
				}
			}
			if tc.wantAllow != "" {
				if got := res.Header.Get("Allow"); got != tc.wantAllow {
					t.Fatalf("Allow = %q, want %q", got, tc.wantAllow)
				}
			}

			body := rec.Body.String()
			if tc.method == http.MethodHead && body != "" {
				t.Fatalf("expected empty body for HEAD, got %d bytes", len(body))
			}
			if tc.wantBodyContain != "" && !strings.Contains(body, tc.wantBodyContain) {
				t.Fatalf("body does not contain %q", tc.wantBodyContain)
			}
		})
	}
}

func TestCompositeHandlerAPIIsolation(t *testing.T) {
	webHandler, err := NewHandler()
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	apiMux.HandleFunc("GET /api/v1/policy", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	})

	composite := NewCompositeHandler(apiMux, webHandler)

	tests := []struct {
		path       string
		wantStatus int
		wantType   string
	}{
		{path: "/healthz", wantStatus: http.StatusOK, wantType: "application/json"},
		{path: "/api/v1/policy", wantStatus: http.StatusUnauthorized, wantType: "application/json"},
		// Sub-rotas de API desconhecidas devem ficar na API (404 texto), nunca cair em HTML da UI.
		{path: "/api/v1/unknown", wantStatus: http.StatusNotFound, wantType: "text/plain"},
		{path: "/", wantStatus: http.StatusOK, wantType: "text/html"},
		{path: "/assets/app.js", wantStatus: http.StatusOK, wantType: "text/javascript"},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rec := httptest.NewRecorder()
			composite.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("%s: status = %d, want %d", tc.path, rec.Code, tc.wantStatus)
			}
			ct := rec.Header().Get("Content-Type")
			if !strings.Contains(ct, tc.wantType) {
				t.Fatalf("%s: Content-Type = %q, want substring %q", tc.path, ct, tc.wantType)
			}
		})
	}
}

func TestEmbeddedAssetsStaticSecurityAudit(t *testing.T) {
	err := fs.WalkDir(staticFiles, "static", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		raw, readErr := fs.ReadFile(staticFiles, p)
		if readErr != nil {
			return readErr
		}
		content := string(raw)

		// Garantia air-gapped / anti-CDN e anti-XSS/CSP.
		if strings.Contains(content, "http://") || strings.Contains(content, "https://") {
			// Permite apenas placeholders visuais inofensivos em index.html (ex.: placeholder="..."),
			// jamais em tags de script/link/import.
			if strings.HasSuffix(p, ".css") && strings.Contains(content, "@import") {
				t.Errorf("%s contains external @import", p)
			}
			if strings.HasSuffix(p, ".html") && (strings.Contains(content, "<script src=\"http") || strings.Contains(content, "href=\"http")) {
				t.Errorf("%s references external CDN resource", p)
			}
		}

		if strings.HasSuffix(p, ".html") {
			if strings.Contains(content, "<style") || strings.Contains(content, " style=") {
				t.Errorf("%s must not contain inline <style> or style= attribute (violates strict CSP)", p)
			}
			// Garante ausência de script inline (permite apenas <script type="module" src="...">).
			if strings.Contains(content, "<script>") {
				t.Errorf("%s must not contain inline <script> block (violates strict CSP)", p)
			}
		}

		if strings.HasSuffix(p, ".js") {
			for _, forbidden := range []string{".innerHTML", ".outerHTML", "document.write", "eval(", "new Function("} {
				if strings.Contains(content, forbidden) {
					t.Errorf("%s contains forbidden unsafe DOM/eval pattern %q", p, forbidden)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(static) failed: %v", err)
	}
}

func TestEmbeddedFeature003UIContracts(t *testing.T) {
	readAsset := func(p string) string {
		t.Helper()
		b, err := fs.ReadFile(staticFiles, p)
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", p, err)
		}
		return string(b)
	}

	indexHTML := readAsset("static/index.html")
	for _, want := range []string{
		`id="settings-btn"`,
		`id="settings-modal"`,
		`id="rule-action-select"`,
		`id="rule-replacement-input"`,
		`id="policy-mode-warning"`,
		`id="alert-secret-section"`,
		`oni-purple-ops`,
		`classic-corporate`,
	} {
		if !strings.Contains(indexHTML, want) {
			t.Fatalf("static/index.html missing %q", want)
		}
	}

	stylesCSS := readAsset("static/assets/styles.css")
	for _, want := range []string{
		`[data-theme="oni-purple-ops"]`,
		`[data-theme="classic-corporate"]`,
		`.badge-replace`,
		`.secret-reveal-box`,
	} {
		if !strings.Contains(stylesCSS, want) {
			t.Fatalf("static/assets/styles.css missing %q", want)
		}
	}

	apiJS := readAsset("static/assets/api.js")
	if !strings.Contains(apiJS, "revealAlertSecret") || !strings.Contains(apiJS, "exportAlerts") {
		t.Fatal("static/assets/api.js missing revealAlertSecret or exportAlerts")
	}

	exportJS := readAsset("static/assets/alerts-export.js")
	if !strings.Contains(exportJS, "raw_secret") || !strings.Contains(exportJS, "sanitizeCSVCell") {
		t.Fatal("static/assets/alerts-export.js missing raw_secret or sanitizeCSVCell")
	}

	policyJS := readAsset("static/assets/policy-logic.js")
	if !strings.Contains(policyJS, "replacedText") || !strings.Contains(policyJS, "replace") {
		t.Fatal("static/assets/policy-logic.js missing replace simulation support")
	}

	appJS := readAsset("static/assets/app.js")
	for _, want := range []string{"oni_cp_theme", "oni-purple-ops", "classic-corporate", "revealAlertSecret", "exportAlerts"} {
		if !strings.Contains(appJS, want) {
			t.Fatalf("static/assets/app.js missing %q", want)
		}
	}
}

func TestEmbeddedFeature004UIContracts(t *testing.T) {
	readAsset := func(p string) string {
		t.Helper()
		b, err := fs.ReadFile(staticFiles, p)
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", p, err)
		}
		return string(b)
	}

	indexHTML := readAsset("static/index.html")
	for _, want := range []string{
		`id="policy-capture-context"`,
		`id="policy-max-context-bytes"`,
		`id="alert-context-section"`,
		`id="alert-context-truncated-badge"`,
		`id="alert-context-status"`,
		`id="alert-context-pre"`,
	} {
		if !strings.Contains(indexHTML, want) {
			t.Fatalf("static/index.html missing %q", want)
		}
	}

	stylesCSS := readAsset("static/assets/styles.css")
	for _, want := range []string{`.context-viewer-box`, `.context-viewer-pre`} {
		if !strings.Contains(stylesCSS, want) {
			t.Fatalf("static/assets/styles.css missing %q", want)
		}
	}

	apiJS := readAsset("static/assets/api.js")
	if count := strings.Count(apiJS, "export async function getAlertDetail"); count != 1 {
		t.Fatalf("static/assets/api.js getAlertDetail export count = %d, want 1", count)
	}

	exportJS := readAsset("static/assets/alerts-export.js")
	for _, want := range []string{"sanitized_context", "context_truncated", "sanitizeCSVCell"} {
		if !strings.Contains(exportJS, want) {
			t.Fatalf("static/assets/alerts-export.js missing %q", want)
		}
	}

	policyJS := readAsset("static/assets/policy-logic.js")
	for _, want := range []string{"capture_context", "max_context_bytes", "256", "32768"} {
		if !strings.Contains(policyJS, want) {
			t.Fatalf("static/assets/policy-logic.js missing %q", want)
		}
	}

	appJS := readAsset("static/assets/app.js")
	for _, want := range []string{
		"getAlertDetail",
		"alert-context-pre",
		"alert-context-status",
		"policy-capture-context",
		"policy-max-context-bytes",
		".textContent",
	} {
		if !strings.Contains(appJS, want) {
			t.Fatalf("static/assets/app.js missing %q", want)
		}
	}
}

func TestEmbeddedFeature005UIContracts(t *testing.T) {
	readAsset := func(p string) string {
		t.Helper()
		b, err := fs.ReadFile(staticFiles, p)
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", p, err)
		}
		return string(b)
	}

	indexHTML := readAsset("static/index.html")
	for _, want := range []string{
		`id="alert-context-parse-badge"`,
		`id="alert-context-toggle-raw-btn"`,
		`Ver bruto`,
	} {
		if !strings.Contains(indexHTML, want) {
			t.Fatalf("static/index.html missing %q", want)
		}
	}

	stylesCSS := readAsset("static/assets/styles.css")
	if !strings.Contains(stylesCSS, `.context-viewer-controls`) {
		t.Fatal("static/assets/styles.css missing .context-viewer-controls")
	}

	appJS := readAsset("static/assets/app.js")
	for _, want := range []string{
		"alertModalContextView",
		"alert-context-parse-badge",
		"alert-context-toggle-raw-btn",
		"parsed_prompt",
		"parse_mode",
		"parser_name",
		"Ver bruto",
		"Ver prompt extraído",
		"Extraído:",
		"Payload bruto",
		".textContent",
	} {
		if !strings.Contains(appJS, want) {
			t.Fatalf("static/assets/app.js missing %q", want)
		}
	}
}
