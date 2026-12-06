package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Fet0b/anjo/internal/application"
	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/cache"
)

type captureDispatcher struct {
	mu     sync.Mutex
	alerts []domain.SecurityAlert
}

func (c *captureDispatcher) Enqueue(alert domain.SecurityAlert) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.alerts = append(c.alerts, alert)
	return true
}

func (c *captureDispatcher) List() []domain.SecurityAlert {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]domain.SecurityAlert, len(c.alerts))
	copy(out, c.alerts)
	return out
}

type staticIdentity struct{}

func (staticIdentity) CurrentUser() string { return `CORP\tester` }
func (staticIdentity) Hostname() string    { return "WKS-TEST-01" }

func TestProxyMITMIntegration(t *testing.T) {
	// 1. Subimos um servidor HTTPS de destino real em localhost com certificado efêmero próprio.
	var upstreamHits atomic.Int32
	var lastReceivedBody []byte
	var bodyMu sync.Mutex

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		bodyMu.Lock()
		lastReceivedBody = b
		bodyMu.Unlock()

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	// Também subimos um servidor HTTP plano para validar fluxo porta 80.
	plainUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer plainUpstream.Close()

	// 2. Geramos a Root CA efêmera do proxy MITM.
	caCertPEM, caKeyPEM, err := GenerateSelfSignedCA("Anjo Test Root CA")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCA error: %v", err)
	}
	ca, err := NewCertAuthority(caCertPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("NewCertAuthority error: %v", err)
	}

	// O cliente confia na Root CA do proxy (para testes MITM) e o proxy confia no upstream httptest.
	proxyCAPool := x509.NewCertPool()
	proxyCAPool.AddCert(ca.RootCert())

	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	// Política: monitora tudo (lista vazia) exceto bypass.
	// Usaremos um host mapeado para testar bypass vs inspecionado via dialer customizado no proxy/cliente.
	rules := []domain.RegexRule{
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock},
		{ID: "CORP_PASS", Pattern: `MinhaEmpresa@[0-9]{4}`, Action: domain.RuleActionAlertOnly},
	}
	policy, err := domain.NewPolicy("test-v1", domain.PolicyModeBlock, nil, []string{"bypass.local"}, rules)
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}

	repo := cache.NewMemoryPolicyRepository(policy)
	disp := &captureDispatcher{}
	uc := application.NewInspectRequestUseCase(repo, disp, staticIdentity{})

	upstreamAddr := strings.TrimPrefix(upstream.URL, "https://")
	upstreamTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:            upstreamPool,
			InsecureSkipVerify: false,
			ServerName:         "127.0.0.1",
		},
		DialContext: (&net.Dialer{}).DialContext,
	}

	proxySrv, err := NewServer(Config{
		CA:              ca,
		Policies:        repo,
		Inspector:       uc,
		MaxInspectBytes: 1024, // Limite baixo para testar fail-open parcial > 1024 bytes.
		Transport:       upstreamTransport,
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

	t.Run("HTTPS block returns 403 and never reaches upstream", func(t *testing.T) {
		beforeHits := upstreamHits.Load()
		resp, err := client.Post(upstream.URL+"/upload", "text/plain", strings.NewReader("secret=AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("Post error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if upstreamHits.Load() != beforeHits {
			t.Fatalf("upstream was reached despite block")
		}
		alerts := disp.List()
		if len(alerts) == 0 || alerts[len(alerts)-1].MaskedSnippet != "AKIA****************" {
			t.Fatalf("expected masked alert, got %+v", alerts)
		}
	})

	t.Run("HTTPS alert_only preserves exact body byte-for-byte", func(t *testing.T) {
		payload := "pass=MinhaEmpresa@2026&user=alice"
		resp, err := client.Post(upstream.URL+"/echo", "application/x-www-form-urlencoded", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("Post error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		echoed, _ := io.ReadAll(resp.Body)
		if string(echoed) != payload {
			t.Fatalf("echoed body = %q, want %q", string(echoed), payload)
		}
		alerts := disp.List()
		last := alerts[len(alerts)-1]
		if last.Action != domain.DecisionAlertOnly || last.MaskedSnippet != "Minh*************" {
			t.Fatalf("unexpected alert: %+v", last)
		}
	})

	t.Run("partial fail-open stream restoration preserves full body > MaxInspectBytes", func(t *testing.T) {
		largePayload := bytes.Repeat([]byte("A"), 4096)
		// Colocamos um marcador único no meio e no fim (além dos 1024 bytes) para garantir
		// que nenhum byte (nem o byte 1025 de sonda) foi perdido na restauração.
		copy(largePayload[1020:1030], []byte("BOUNDARY!!"))
		copy(largePayload[4086:4096], []byte("END_MARKER"))

		resp, err := client.Post(upstream.URL+"/large", "application/octet-stream", bytes.NewReader(largePayload))
		if err != nil {
			t.Fatalf("Post large error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		bodyMu.Lock()
		got := append([]byte(nil), lastReceivedBody...)
		bodyMu.Unlock()

		if !bytes.Equal(got, largePayload) {
			t.Fatalf("restored body mismatch: got len=%d, want len=%d", len(got), len(largePayload))
		}
	})

	t.Run("HTTPS bypass_tls_domains tunnels without replacing server certificate", func(t *testing.T) {
		// Configuramos bypass diretamente para o IP/host do servidor upstream.
		bypassHost := strings.Split(upstreamAddr, ":")[0]
		bypassPolicy, err := domain.NewPolicy("test-bypass", domain.PolicyModeBlock, nil, []string{bypassHost}, rules)
		if err != nil {
			t.Fatalf("NewPolicy error: %v", err)
		}
		if err := repo.Save(bypassPolicy); err != nil {
			t.Fatalf("Save policy error: %v", err)
		}

		// Cliente agora confia APENAS no certificado original do upstream (NÃO na CA do proxy).
		// Se o proxy tentar MITM em vez de tunelar, o handshake TLS do cliente falhará!
		bypassClient := &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{
					RootCAs: upstreamPool,
				},
			},
		}

		// Mesmo enviando credencial block, como é bypass TLS, o proxy não deve decriptar.
		resp, err := bypassClient.Post(upstream.URL+"/bypass", "text/plain", strings.NewReader("AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("bypass request failed (proxy may have broken TLS): %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatal("expected peer certificate on bypass TLS connection")
		}
		if !resp.TLS.PeerCertificates[0].Equal(upstream.Certificate()) {
			t.Fatalf("expected original upstream certificate on bypass, got %s", resp.TLS.PeerCertificates[0].Subject.CommonName)
		}

		// Restaura política sem bypass do host para testes seguintes.
		_ = repo.Save(policy)
	})

	t.Run("plain HTTP block and allow restoration", func(t *testing.T) {
		respBlock, err := client.Post(plainUpstream.URL+"/plain", "text/plain", strings.NewReader("AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("plain HTTP block request failed: %v", err)
		}
		respBlock.Body.Close()
		if respBlock.StatusCode != http.StatusForbidden {
			t.Fatalf("plain HTTP status = %d, want 403", respBlock.StatusCode)
		}

		respOK, err := client.Post(plainUpstream.URL+"/plain", "text/plain", strings.NewReader("hello world"))
		if err != nil {
			t.Fatalf("plain HTTP allow request failed: %v", err)
		}
		defer respOK.Body.Close()
		got, _ := io.ReadAll(respOK.Body)
		if respOK.StatusCode != http.StatusOK || string(got) != "hello world" {
			t.Fatalf("plain HTTP allow = (%d, %q), want (200, %q)", respOK.StatusCode, string(got), "hello world")
		}
	})
}
