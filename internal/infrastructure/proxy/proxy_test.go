package proxy

import (
	"bytes"
	"context"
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

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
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
	caCertPEM, caKeyPEM, err := GenerateSelfSignedCA("Oni Test Root CA")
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

	t.Run("MITM rejects mismatched Host header with 421 Misdirected Request", func(t *testing.T) {
		beforeHits := upstreamHits.Load()
		bypassPolicy, err := domain.NewPolicy("test-host-mismatch", domain.PolicyModeBlock, nil, []string{"bypass.example"}, rules)
		if err != nil {
			t.Fatalf("NewPolicy error: %v", err)
		}
		if err := repo.Save(bypassPolicy); err != nil {
			t.Fatalf("Save policy error: %v", err)
		}
		defer func() { _ = repo.Save(policy) }()

		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/steal", strings.NewReader("k=AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("NewRequest error: %v", err)
		}
		// Tenta driblar inspeção enviando Host de bypass dentro do túnel CONNECT para o host monitorado.
		req.Host = "bypass.example"

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("client.Do error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("status = %d, want 421 Misdirected Request", resp.StatusCode)
		}
		if upstreamHits.Load() != beforeHits {
			t.Fatal("upstream was reached despite Host header mismatch")
		}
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

type mapOrigDstLookup struct {
	mu      sync.RWMutex
	targets map[string]string
}

func (m *mapOrigDstLookup) Set(clientAddr, origDst string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targets[clientAddr] = origDst
}

func (m *mapOrigDstLookup) LookupOriginalDst(clientAddr string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.targets[clientAddr]
	return v, ok
}

func TestProxyTransparentSNIAndNonTLSIntegration(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer upstream.Close()
	upstreamAddr := strings.TrimPrefix(upstream.URL, "https://")

	// Servidor TCP não-TLS (ex.: banner SSH) na porta simulada 443.
	nonTLSLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen nonTLS: %v", err)
	}
	defer nonTLSLn.Close()
	go func() {
		for {
			c, err := nonTLSLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	caCertPEM, caKeyPEM, err := GenerateSelfSignedCA("Oni Transparent Test CA")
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
		{ID: "AWS_KEY", Pattern: `AKIA[0-9A-Z]{16}`, Action: domain.RuleActionBlock},
		{ID: "CORP_PASS", Pattern: `MinhaEmpresa@[0-9]{4}`, Action: domain.RuleActionAlertOnly},
	}
	policy, err := domain.NewPolicy("transp-v1", domain.PolicyModeBlock, []string{"monitored.example", "alert.example"}, []string{"bypass.example"}, rules)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	repo := cache.NewMemoryPolicyRepository(policy)
	disp := &captureDispatcher{}
	uc := application.NewInspectRequestUseCase(repo, disp, staticIdentity{})

	origLookup := &mapOrigDstLookup{targets: make(map[string]string)}
	upstreamTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    upstreamPool,
			ServerName: "127.0.0.1",
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstreamAddr)
		},
	}

	proxySrv, err := NewServer(Config{
		CA:          ca,
		Policies:    repo,
		Inspector:   uc,
		OriginalDst: origLookup,
		Transport:   upstreamTransport,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen transparent https: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = proxySrv.ServeTransparentHTTPS(ctx, tlsLn)
	}()

	t.Run("transparent HTTPS SNI block returns 403 without CONNECT", func(t *testing.T) {
		beforeHits := upstreamHits.Load()
		cli := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    proxyCAPool,
					ServerName: "monitored.example",
				},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					conn, dialErr := (&net.Dialer{}).DialContext(ctx, network, tlsLn.Addr().String())
					if dialErr != nil {
						return nil, dialErr
					}
					origLookup.Set(conn.LocalAddr().String(), upstreamAddr)
					return conn, nil
				},
			},
		}

		resp, err := cli.Post("https://monitored.example/leak", "text/plain", strings.NewReader("k=AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("transparent block post failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if upstreamHits.Load() != beforeHits {
			t.Fatal("upstream was reached despite transparent block")
		}
	})

	t.Run("transparent HTTPS SNI alert_only restores body", func(t *testing.T) {
		cli := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    proxyCAPool,
					ServerName: "alert.example",
				},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					conn, dialErr := (&net.Dialer{}).DialContext(ctx, network, tlsLn.Addr().String())
					if dialErr != nil {
						return nil, dialErr
					}
					origLookup.Set(conn.LocalAddr().String(), upstreamAddr)
					return conn, nil
				},
			},
		}

		payload := "pass=MinhaEmpresa@2026"
		resp, err := cli.Post("https://alert.example/echo", "text/plain", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("transparent alert_only post failed: %v", err)
		}
		defer resp.Body.Close()

		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != payload {
			t.Fatalf("got (%d, %q), want (200, %q)", resp.StatusCode, string(body), payload)
		}
	})

	t.Run("transparent HTTPS rejects connection without NAT entry", func(t *testing.T) {
		beforeHits := upstreamHits.Load()
		cli := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    proxyCAPool,
					ServerName: "bypass.example",
				},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, tlsLn.Addr().String())
				},
			},
		}

		resp, err := cli.Post("https://bypass.example/open-relay", "text/plain", strings.NewReader("probe"))
		if err == nil {
			resp.Body.Close()
			t.Fatalf("expected connection without NAT entry to be rejected, got status %d", resp.StatusCode)
		}
		if upstreamHits.Load() != beforeHits {
			t.Fatal("upstream was reached without NAT entry")
		}
	})

	t.Run("transparent HTTP rejects request without NAT entry", func(t *testing.T) {
		httpSrv := httptest.NewServer(proxySrv.TransparentHTTPHandler())
		defer httpSrv.Close()

		resp, err := http.Get(httpSrv.URL + "/probe")
		if err != nil {
			t.Fatalf("transparent HTTP request failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 Forbidden", resp.StatusCode)
		}
	})

	t.Run("transparent HTTPS SNI bypass preserves upstream cert", func(t *testing.T) {
		cli := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    upstreamPool,
					ServerName: "127.0.0.1",
				},
				DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					rawConn, err := (&net.Dialer{}).DialContext(ctx, network, tlsLn.Addr().String())
					if err != nil {
						return nil, err
					}
					origLookup.Set(rawConn.LocalAddr().String(), upstreamAddr)
					tlsConn := tls.Client(rawConn, &tls.Config{
						RootCAs:    upstreamPool,
						ServerName: "bypass.example",
						// ServerName é bypass.example para o proxy decidir bypass via SNI,
						// e validamos manualmente o certificado original do upstream abaixo.
						InsecureSkipVerify: true,
					})
					if err := tlsConn.HandshakeContext(ctx); err != nil {
						_ = rawConn.Close()
						return nil, err
					}
					return tlsConn, nil
				},
			},
		}

		resp, err := cli.Post("https://bypass.example/ok", "text/plain", strings.NewReader("AKIAIOSFODNN7EXAMPLE"))
		if err != nil {
			t.Fatalf("transparent bypass failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatal("expected peer certificate")
		}
		if !resp.TLS.PeerCertificates[0].Equal(upstream.Certificate()) {
			t.Fatalf("expected original upstream certificate, got %s", resp.TLS.PeerCertificates[0].Subject.CommonName)
		}
	})

	t.Run("transparent non-TLS on port 443 preserves exact bytes", func(t *testing.T) {
		rawConn, err := net.Dial("tcp", tlsLn.Addr().String())
		if err != nil {
			t.Fatalf("dial transparent listener: %v", err)
		}
		defer rawConn.Close()
		origLookup.Set(rawConn.LocalAddr().String(), nonTLSLn.Addr().String())

		msg := []byte("SSH-2.0-OpenSSH_9.6\r\n")
		if _, err := rawConn.Write(msg); err != nil {
			t.Fatalf("write non-TLS payload: %v", err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(rawConn, buf); err != nil {
			t.Fatalf("read echoed non-TLS payload: %v", err)
		}
		if !bytes.Equal(buf, msg) {
			t.Fatalf("got %q, want %q", buf, msg)
		}
	})
}
