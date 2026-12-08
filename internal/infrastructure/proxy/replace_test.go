package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
)

type capturedUpstreamReq struct {
	URL           string
	Body          []byte
	ContentLength int64
	HeaderLen     string
	ContentEnc    string
}

func TestProxyReplaceRewriteAndFailOpen(t *testing.T) {
	var mu sync.Mutex
	var lastReq capturedUpstreamReq

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		lastReq = capturedUpstreamReq{
			URL:           r.URL.RequestURI(),
			Body:          append([]byte(nil), rawBody...),
			ContentLength: r.ContentLength,
			HeaderLen:     r.Header.Get("Content-Length"),
			ContentEnc:    r.Header.Get("Content-Encoding"),
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawBody)
	}))
	defer upstream.Close()

	plainUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastReq = capturedUpstreamReq{
			URL:           r.URL.RequestURI(),
			Body:          append([]byte(nil), rawBody...),
			ContentLength: r.ContentLength,
			HeaderLen:     r.Header.Get("Content-Length"),
			ContentEnc:    r.Header.Get("Content-Encoding"),
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawBody)
	}))
	defer plainUpstream.Close()

	caCertPEM, caKeyPEM, err := GenerateSelfSignedCA("Oni Replace Test Root CA")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCA: %v", err)
	}
	ca, err := NewCertAuthority(caCertPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("NewCertAuthority: %v", err)
	}

	proxyCAPool := x509.NewCertPool()
	proxyCAPool.AddCert(ca.RootCert())
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	rules := []domain.RegexRule{
		{
			ID:          "OPENAI_KEY",
			Pattern:     `sk-[A-Za-z0-9]{12,}`,
			Action:      domain.RuleActionReplace,
			Replacement: `[CREDENCIAL "REMOVIDA"]`,
		},
		{
			ID:          "GITHUB_PAT",
			Pattern:     `ghp_[A-Za-z0-9]{12,}`,
			Action:      domain.RuleActionReplace,
			Replacement: `[GH_REMOVIDO]`,
		},
		{
			ID:      "CORP_PASS",
			Pattern: `MinhaEmpresa@[0-9]{4}`,
			Action:  domain.RuleActionAlertOnly,
		},
	}

	policy, err := domain.NewPolicy("replace-v1", domain.PolicyModeBlock, nil, []string{"bypass.local"}, rules)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	repo := cache.NewMemoryPolicyRepository(policy)
	disp := &captureDispatcher{}
	uc := application.NewInspectRequestUseCase(repo, disp, staticIdentity{})

	upstreamTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    upstreamPool,
			ServerName: "127.0.0.1",
		},
		DialContext: (&net.Dialer{}).DialContext,
	}

	proxySrv, err := NewServer(Config{
		CA:              ca,
		Policies:        repo,
		Inspector:       uc,
		MaxInspectBytes: 1024, // Limite compacto para testar truncamento / zip-bomb.
		Transport:       upstreamTransport,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	proxyHTTP := httptest.NewServer(proxySrv)
	defer proxyHTTP.Close()
	proxyURL, _ := url.Parse(proxyHTTP.URL)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: proxyCAPool,
			},
		},
	}

	t.Run("JSON body replaces multiple secrets in-place with escaping and accurate Content-Length", func(t *testing.T) {
		payload := `{"prompt":"Chave 1: sk-projAlpha1234567890 e Chave 2: ghp_BetaSecret123456 e fim"}`
		resp, err := client.Post(upstream.URL+"/v1/chat", "application/json", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("Post JSON error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		mu.Lock()
		got := lastReq
		mu.Unlock()

		var decoded map[string]string
		if err := json.Unmarshal(got.Body, &decoded); err != nil {
			t.Fatalf("upstream received invalid JSON %q: %v", string(got.Body), err)
		}
		wantPrompt := `Chave 1: [CREDENCIAL "REMOVIDA"] e Chave 2: [GH_REMOVIDO] e fim`
		if decoded["prompt"] != wantPrompt {
			t.Fatalf("decoded prompt = %q, want %q", decoded["prompt"], wantPrompt)
		}
		if got.ContentLength != int64(len(got.Body)) {
			t.Fatalf("upstream ContentLength = %d, want %d", got.ContentLength, len(got.Body))
		}

		alerts := disp.List()
		last := alerts[len(alerts)-1]
		if last.Action != domain.DecisionReplace {
			t.Fatalf("alert action = %s, want replace", last.Action)
		}
		if last.RawSecret != "sk-projAlpha1234567890\nghp_BetaSecret123456" {
			t.Fatalf("alert RawSecret = %q", last.RawSecret)
		}
	})

	t.Run("plain HTTP replaces secret in URL query and path", func(t *testing.T) {
		resp, err := client.Get(plainUpstream.URL + "/item/sk-pathSecret1234?token=ghp_querySecret1234")
		if err != nil {
			t.Fatalf("Get URL replace error: %v", err)
		}
		defer resp.Body.Close()

		mu.Lock()
		got := lastReq
		mu.Unlock()
		if strings.Contains(got.URL, "sk-pathSecret1234") || strings.Contains(got.URL, "ghp_querySecret1234") {
			t.Fatalf("upstream URL still contains raw secrets: %q", got.URL)
		}
		alerts := disp.List()
		last := alerts[len(alerts)-1]
		if strings.Contains(last.URL, "sk-pathSecret1234") || strings.Contains(last.URL, "ghp_querySecret1234") {
			t.Fatalf("alert URL leaked raw secret: %q", last.URL)
		}
		if last.RawSecret != "sk-pathSecret1234\nghp_querySecret1234" {
			t.Fatalf("alert RawSecret = %q", last.RawSecret)
		}
	})

	t.Run("gzip JSON body decompresses, replaces, recompresses and updates Content-Length", func(t *testing.T) {
		var gzBuf bytes.Buffer
		zw := gzip.NewWriter(&gzBuf)
		_, _ = zw.Write([]byte(`{"msg":"token sk-gzipSecret12345678 ok"}`))
		_ = zw.Close()

		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/gzip", &gzBuf)
		if err != nil {
			t.Fatalf("NewRequest error: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do gzip error: %v", err)
		}
		defer resp.Body.Close()

		mu.Lock()
		got := lastReq
		mu.Unlock()

		zr, err := gzip.NewReader(bytes.NewReader(got.Body))
		if err != nil {
			t.Fatalf("upstream body is not valid gzip: %v", err)
		}
		plain, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil {
			t.Fatalf("read gunzipped body: %v", err)
		}

		var decoded map[string]string
		if err := json.Unmarshal(plain, &decoded); err != nil {
			t.Fatalf("gunzipped JSON invalid %q: %v", string(plain), err)
		}
		if decoded["msg"] != `token [CREDENCIAL "REMOVIDA"] ok` {
			t.Fatalf("decoded gzip msg = %q", decoded["msg"])
		}
		if got.HeaderLen != strconv.Itoa(len(got.Body)) {
			t.Fatalf("upstream Content-Length header = %q, want %d", got.HeaderLen, len(got.Body))
		}
	})

	t.Run("oversized gzip exceeding MaxInspectBytes fails open safely without panic", func(t *testing.T) {
		// 4 KB repetidos comprimem bem abaixo de 1024 bytes, mas expandem acima de MaxInspectBytes.
		huge := bytes.Repeat([]byte("A"), 4096)
		copy(huge[0:22], []byte("sk-zipBombSecret123456"))
		var gzBuf bytes.Buffer
		zw := gzip.NewWriter(&gzBuf)
		_, _ = zw.Write(huge)
		_ = zw.Close()
		origCompressed := gzBuf.Bytes()

		req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/zipbomb", bytes.NewReader(origCompressed))
		req.Header.Set("Content-Type", "text/plain")
		req.Header.Set("Content-Encoding", "gzip")

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("oversized gzip request failed: %v", err)
		}
		defer resp.Body.Close()

		mu.Lock()
		got := lastReq
		mu.Unlock()
		if !bytes.Equal(got.Body, origCompressed) {
			t.Fatalf("oversized gzip body was altered or corrupted (len=%d, want=%d)", len(got.Body), len(origCompressed))
		}
	})

	t.Run("binary Content-Type skips rewrite and preserves exact bytes", func(t *testing.T) {
		binPayload := []byte{0x00, 0x01, 's', 'k', '-', 'b', 'i', 'n', 'S', 'e', 'c', 'r', 'e', 't', '1', '2', '3', '4', '5', '6', 0xff, 0xfe}
		resp, err := client.Post(upstream.URL+"/bin", "application/octet-stream", bytes.NewReader(binPayload))
		if err != nil {
			t.Fatalf("binary Post error: %v", err)
		}
		defer resp.Body.Close()

		mu.Lock()
		got := lastReq
		mu.Unlock()
		if !bytes.Equal(got.Body, binPayload) {
			t.Fatalf("binary payload corrupted: got %x, want %x", got.Body, binPayload)
		}
	})

	t.Run("truncated body > MaxInspectBytes fails open without partial rewrite", func(t *testing.T) {
		large := bytes.Repeat([]byte("X"), 2048)
		copy(large[10:30], []byte("sk-largeSecret123456"))
		resp, err := client.Post(upstream.URL+"/large-text", "text/plain", bytes.NewReader(large))
		if err != nil {
			t.Fatalf("truncated text Post error: %v", err)
		}
		defer resp.Body.Close()

		mu.Lock()
		got := lastReq
		mu.Unlock()
		if !bytes.Equal(got.Body, large) {
			t.Fatalf("truncated body was mutated: len=%d, want=%d", len(got.Body), len(large))
		}
	})

	t.Run("bypass_tls_domains tunnels without modifying secret even with replace rules active", func(t *testing.T) {
		upstreamAddr := strings.TrimPrefix(upstream.URL, "https://")
		bypassHost := strings.Split(upstreamAddr, ":")[0]
		bypassPol, err := domain.NewPolicy("replace-bypass", domain.PolicyModeBlock, nil, []string{bypassHost}, rules)
		if err != nil {
			t.Fatalf("NewPolicy error: %v", err)
		}
		_ = repo.Save(bypassPol)
		defer func() { _ = repo.Save(policy) }()

		alertsBefore := len(disp.List())
		bypassClient := &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{
					RootCAs: upstreamPool,
				},
			},
		}
		secretBody := "keep=sk-bypassSecret123456"
		resp, err := bypassClient.Post(upstream.URL+"/bypass", "text/plain", strings.NewReader(secretBody))
		if err != nil {
			t.Fatalf("bypass request failed: %v", err)
		}
		defer resp.Body.Close()

		mu.Lock()
		got := lastReq
		mu.Unlock()
		if string(got.Body) != secretBody {
			t.Fatalf("bypass body modified: %q, want %q", string(got.Body), secretBody)
		}
		if len(disp.List()) != alertsBefore {
			t.Fatalf("bypass generated unexpected alert")
		}
	})

	t.Run("alert_only restores stream via io.NopCloser / restoredReadCloser byte-for-byte", func(t *testing.T) {
		body := "pass=MinhaEmpresa@2026&note=intact"
		resp, err := client.Post(upstream.URL+"/alert-only", "application/x-www-form-urlencoded", strings.NewReader(body))
		if err != nil {
			t.Fatalf("alert_only Post error: %v", err)
		}
		defer resp.Body.Close()
		echoed, _ := io.ReadAll(resp.Body)
		if string(echoed) != body {
			t.Fatalf("echoed = %q, want %q", string(echoed), body)
		}
	})
}

func TestProxySanitizedContextCaptureAndSkip(t *testing.T) {
	var mu sync.Mutex
	var lastReq capturedUpstreamReq

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastReq = capturedUpstreamReq{
			URL:  r.URL.RequestURI(),
			Body: append([]byte(nil), rawBody...),
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawBody)
	}))
	defer upstream.Close()

	caCertPEM, caKeyPEM, err := GenerateSelfSignedCA("Oni Proxy Context Test CA")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCA: %v", err)
	}
	ca, err := NewCertAuthority(caCertPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("NewCertAuthority: %v", err)
	}
	upstreamAddr := strings.TrimPrefix(upstream.URL, "https://")
	upstreamHost := strings.Split(upstreamAddr, ":")[0]

	rules := []domain.RegexRule{
		{ID: "OPENAI_KEY", Pattern: `sk-[A-Za-z0-9]{12,}`, Action: domain.RuleActionReplace, Replacement: "[CREDENCIAL_REMOVIDA]"},
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock},
	}
	policy, err := domain.NewPolicy("ctx-proxy-v1", domain.PolicyModeBlock, []string{upstreamHost}, nil, rules)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	repo := cache.NewMemoryPolicyRepository(policy)
	disp := &captureDispatcher{}
	inspector := application.NewInspectRequestUseCase(repo, disp, staticIdentity{})

	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	srv, err := NewServer(Config{
		CA:              ca,
		Policies:        repo,
		Inspector:       inspector,
		MaxInspectBytes: 18 * 1024, // 18 KB para testar prompts > 8 KB e truncamento UTF-8 acima de 18 KB
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: upstreamPool},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	proxyHTTP := httptest.NewServer(srv)
	defer proxyHTTP.Close()

	proxyURL, _ := url.Parse(proxyHTTP.URL)
	proxyPool := x509.NewCertPool()
	proxyPool.AddCert(ca.RootCert())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: proxyPool},
		},
	}

	latestAlert := func() domain.SecurityAlert {
		list := disp.List()
		if len(list) == 0 {
			t.Fatal("expected at least one alert")
		}
		return list[len(list)-1]
	}

	t.Run("> 8 KB prompt captures centered sanitized context with truncated flag", func(t *testing.T) {
		before := len(disp.List())
		longText := strings.Repeat("contexto extenso sem credenciais ", 450) + " PERTO AKIAIOSFODNN7EXAMPLE DEPOIS"
		resp, err := client.Post(upstream.URL+"/chat", "application/json", strings.NewReader(longText))
		if err != nil {
			t.Fatalf("Post: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if len(disp.List()) != before+1 {
			t.Fatalf("expected 1 alert")
		}
		a := latestAlert()
		if !a.ContextTruncated || len(a.SanitizedContext) > domain.DefaultMaxContextBytes {
			t.Fatalf("unexpected truncation/size: trunc=%v len=%d", a.ContextTruncated, len(a.SanitizedContext))
		}
		if !strings.Contains(a.SanitizedContext, "PERTO AKIA**************** DEPOIS") || strings.Contains(a.SanitizedContext, "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("unexpected SanitizedContext: %q", a.SanitizedContext)
		}
	})

	t.Run("gzip textual prompt decompresses and captures replaced context", func(t *testing.T) {
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = zw.Write([]byte(`{"prompt":"Analise sk-gzipPrompt12345 por favor"}`))
		_ = zw.Close()

		req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/gzip-ctx", &gz)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do gzip: %v", err)
		}
		_ = resp.Body.Close()

		a := latestAlert()
		if a.ContextTruncated || a.SanitizedContext != `{"prompt":"Analise [CREDENCIAL_REMOVIDA] por favor"}` {
			t.Fatalf("unexpected gzip SanitizedContext = (%q, trunc=%v)", a.SanitizedContext, a.ContextTruncated)
		}
	})

	t.Run("truncated UTF-8 body > MaxInspectBytes captures context and preserves stream", func(t *testing.T) {
		// Mais de 18 KB terminando com caracteres multibyte no limite de corte para validar trimIncompleteTrailingUTF8.
		payload := strings.Repeat("á", 10000) // ~20 KB (> 18 KB MaxInspectBytes)
		payload = "inicio sk-truncAlert123456 " + payload
		resp, err := client.Post(upstream.URL+"/big-text", "text/plain; charset=utf-8", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("Post big text: %v", err)
		}
		_ = resp.Body.Close()

		mu.Lock()
		got := lastReq
		mu.Unlock()
		if string(got.Body) != payload {
			t.Fatalf("truncated body stream corrupted: got len=%d want=%d", len(got.Body), len(payload))
		}
		a := latestAlert()
		if !a.ContextTruncated || !strings.Contains(a.SanitizedContext, "inicio ") {
			t.Fatalf("expected truncated textual context, got (%q, trunc=%v)", a.SanitizedContext, a.ContextTruncated)
		}
	})

	t.Run("binary application/octet-stream with URL match produces empty context", func(t *testing.T) {
		before := len(disp.List())
		bin := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff}
		resp, err := client.Post(upstream.URL+"/upload?k=AKIAIOSFODNN7EXAMPLE", "application/octet-stream", bytes.NewReader(bin))
		if err != nil {
			t.Fatalf("binary Post: %v", err)
		}
		_ = resp.Body.Close()
		if len(disp.List()) != before+1 {
			t.Fatal("expected alert from URL match")
		}
		a := latestAlert()
		if a.SanitizedContext != "" || a.ContextTruncated {
			t.Fatalf("binary request leaked context: (%q, trunc=%v)", a.SanitizedContext, a.ContextTruncated)
		}
	})

	t.Run("bypass_tls_domains captures zero context and no alerts", func(t *testing.T) {
		bypassPol, _ := domain.NewPolicy("bypass-v1", domain.PolicyModeBlock, nil, []string{upstreamHost}, rules)
		_ = repo.Save(bypassPol)
		defer func() { _ = repo.Save(policy) }()

		before := len(disp.List())
		bypassClient := &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{RootCAs: upstreamPool},
			},
		}
		resp, err := bypassClient.Post(upstream.URL+"/bypass", "text/plain", strings.NewReader("AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("bypass Post: %v", err)
		}
		_ = resp.Body.Close()
		if len(disp.List()) != before {
			t.Fatalf("bypass generated %d unexpected alerts", len(disp.List())-before)
		}
	})
}
