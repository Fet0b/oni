package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Fet0b/anjo/internal/application"
	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/cache"
)

func TestBlockPageContentNegotiationAndXSS(t *testing.T) {
	plainUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer plainUpstream.Close()

	caCertPEM, caKeyPEM, err := GenerateSelfSignedCA("Oni Test CA")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCA error: %v", err)
	}
	ca, err := NewCertAuthority(caCertPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("NewCertAuthority error: %v", err)
	}

	proxyCAPool := x509.NewCertPool()
	proxyCAPool.AddCert(ca.RootCert())

	rules := []domain.RegexRule{
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock},
	}
	policy, err := domain.NewPolicy("blockpage-v1", domain.PolicyModeBlock, nil, nil, rules)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}

	repo := cache.NewMemoryPolicyRepository(policy)
	disp := &captureDispatcher{}
	uc := application.NewInspectRequestUseCase(repo, disp, staticIdentity{})

	proxySrv, err := NewServer(Config{
		CA:        ca,
		Policies:  repo,
		Inspector: uc,
	})
	if err != nil {
		t.Fatalf("NewServer error: %v", err)
	}

	proxyHTTPServer := httptest.NewServer(proxySrv)
	defer proxyHTTPServer.Close()
	proxyURL, _ := url.Parse(proxyHTTPServer.URL)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: proxyCAPool,
			},
		},
	}

	t.Run("HTTP plain text response when Accept is not HTML", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, plainUpstream.URL+"/upload", strings.NewReader("AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("NewRequest error: %v", err)
		}
		req.Header.Set("Accept", "*/*")

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do error: %v", err)
		}
		defer resp.Body.Close()

		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/plain") {
			t.Fatalf("Content-Type = %q, want text/plain", ct)
		}
		if got := string(body); got != "Blocked by Oni DLP policy (rule: AWS_KEY)\n" {
			t.Fatalf("body = %q, want Oni plain block text", got)
		}
	})

	t.Run("HTTP HTML block page when Accept includes text/html", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, plainUpstream.URL+"/upload", strings.NewReader("AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("NewRequest error: %v", err)
		}
		req.Header.Set("Accept", "text/html,application/xhtml+xml")

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do error: %v", err)
		}
		defer resp.Body.Close()

		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", ct)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
		}
		bodyStr := string(body)
		if !strings.Contains(bodyStr, "ONI // DLP GATEWAY") || !strings.Contains(bodyStr, "AWS_KEY") {
			t.Fatalf("HTML block page missing expected branding/rule: %s", bodyStr)
		}
	})

	t.Run("HTTPS MITM raw 403 supports both plain text and HTML", func(t *testing.T) {
		tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer tlsUpstream.Close()

		reqText, _ := http.NewRequest(http.MethodPost, tlsUpstream.URL+"/leak", strings.NewReader("AKIAIOSFODNN7EXAMPLE"))
		reqText.Header.Set("Accept", "*/*")
		respText, err := client.Do(reqText)
		if err != nil {
			t.Fatalf("HTTPS plain block error: %v", err)
		}
		textBytes, _ := io.ReadAll(respText.Body)
		respText.Body.Close()
		if respText.StatusCode != http.StatusForbidden || string(textBytes) != "Blocked by Oni DLP policy (rule: AWS_KEY)\n" {
			t.Fatalf("unexpected HTTPS plain block: status=%d body=%q", respText.StatusCode, string(textBytes))
		}

		reqHTML, _ := http.NewRequest(http.MethodPost, tlsUpstream.URL+"/leak", strings.NewReader("AKIAIOSFODNN7EXAMPLE"))
		reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml")
		respHTML, err := client.Do(reqHTML)
		if err != nil {
			t.Fatalf("HTTPS HTML block error: %v", err)
		}
		htmlBytes, _ := io.ReadAll(respHTML.Body)
		respHTML.Body.Close()
		if respHTML.StatusCode != http.StatusForbidden {
			t.Fatalf("HTTPS HTML status = %d, want 403", respHTML.StatusCode)
		}
		if ct := respHTML.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Fatalf("HTTPS HTML Content-Type = %q, want text/html; charset=utf-8", ct)
		}
		if got := respHTML.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("HTTPS HTML X-Content-Type-Options = %q, want nosniff", got)
		}
		htmlStr := string(htmlBytes)
		if !strings.Contains(htmlStr, "ONI // DLP GATEWAY") || !strings.Contains(htmlStr, "AWS_KEY") {
			t.Fatalf("HTTPS HTML block page missing branding/rule: %s", htmlStr)
		}
	})

	t.Run("HTML block page escapes XSS payloads in ruleID and host", func(t *testing.T) {
		xssRule := `<script>alert(1)</script>`
		xssHost := `evil.example"><script>alert(2)</script>`
		rendered := renderBlockPageHTML(xssRule, xssHost)

		if strings.Contains(rendered, "<script>") {
			t.Fatalf("rendered HTML contains unescaped <script> tag: %s", rendered)
		}
		if !strings.Contains(rendered, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Fatalf("rendered HTML did not escape ruleID properly")
		}
		if !strings.Contains(rendered, "evil.example&#34;&gt;&lt;script&gt;alert(2)&lt;/script&gt;") {
			t.Fatalf("rendered HTML did not escape host properly")
		}
	})
}
