package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
)

// DefaultMaxInspectBytes define o limite padrão de 2 MB para inspeção de corpo (FR-020).
const DefaultMaxInspectBytes int64 = 2 * 1024 * 1024

// OriginalDstLookup resolve o endereço remoto original (IP:porta) de conexões
// redirecionadas transparentemente pelo WinDivert.
type OriginalDstLookup interface {
	LookupOriginalDst(clientAddr string) (targetAddr string, ok bool)
}

// Config agrupa as dependências e parâmetros do servidor proxy MITM.
type Config struct {
	CA              *CertAuthority
	Policies        domain.PolicyRepository
	Inspector       *application.InspectRequestUseCase
	MaxInspectBytes int64
	Transport       *http.Transport   // Opcional: permite injetar RootCAs em testes sem desabilitar validação TLS.
	OriginalDst     OriginalDstLookup // Opcional: tabela NAT usada no modo transparente (Fase 3).
	Logger          *slog.Logger
}

// Server implementa http.Handler atendendo requisições HTTP explícitas, túneis HTTPS CONNECT
// e conexões redirecionadas transparentemente (HTTP por Host e HTTPS por SNI).
type Server struct {
	ca              *CertAuthority
	policies        domain.PolicyRepository
	inspector       *application.InspectRequestUseCase
	maxInspectBytes int64
	transport       *http.Transport
	originalDst     OriginalDstLookup
	logger          *slog.Logger
}

// NewServer cria uma instância pronta do motor proxy MITM.
func NewServer(cfg Config) (*Server, error) {
	if cfg.CA == nil {
		return nil, errors.New("proxy requires non-nil CertAuthority")
	}
	if cfg.Policies == nil {
		return nil, errors.New("proxy requires non-nil PolicyRepository")
	}
	if cfg.Inspector == nil {
		return nil, errors.New("proxy requires non-nil InspectRequestUseCase")
	}
	maxBytes := cfg.MaxInspectBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInspectBytes
	}
	tr := cfg.Transport
	if tr == nil {
		tr = &http.Transport{
			Proxy:               nil, // Nunca encadeia no proxy do sistema para evitar loop.
			DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     60 * time.Second,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Server{
		ca:              cfg.CA,
		policies:        cfg.Policies,
		inspector:       cfg.Inspector,
		maxInspectBytes: maxBytes,
		transport:       tr,
		originalDst:     cfg.OriginalDst,
		logger:          logger,
	}, nil
}

// TransparentHTTPHandler retorna um http.Handler para tráfego HTTP porta 80
// redirecionado transparentemente, preservando o fallback de destino original via NAT.
func (s *Server) TransparentHTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Em modo transparente, exige entrada ativa na tabela NAT local para impedir que
		// máquinas externas da LAN abusem do listener como open-proxy / pivô SSRF.
		if s.originalDst != nil {
			orig, ok := s.originalDst.LookupOriginalDst(r.RemoteAddr)
			if !ok || orig == "" {
				s.logger.Warn("transparent HTTP rejected: missing NAT entry", "remote", r.RemoteAddr)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			if r.Host == "" {
				r.Host = orig
			}
		}
		s.handleHTTP(w, r)
	})
}

// ServeTransparentHTTPS aceita conexões redirecionadas da porta 443 até o cancelamento de ctx.
func (s *Server) ServeTransparentHTTPS(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.logger.Warn("transparent HTTPS accept error", "err", err)
			continue
		}
		go s.HandleTransparentHTTPSConn(conn)
	}
}

// HandleTransparentHTTPSConn inspeciona o SNI do ClientHello sem perder bytes, aplica
// Bypass/PassThrough em túnel TCP bruto e reutiliza o mesmo motor MITM para domínios monitorados.
func (s *Server) HandleTransparentHTTPSConn(clientConn net.Conn) {
	sni, isTLS, peekedConn, err := PeekClientHelloSNI(clientConn)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			s.logger.Debug("transparent HTTPS peek failed", "remote", clientConn.RemoteAddr().String(), "err", err)
		}
		_ = clientConn.Close()
		return
	}

	var origDst string
	if s.originalDst != nil {
		var hasNAT bool
		origDst, hasNAT = s.originalDst.LookupOriginalDst(clientConn.RemoteAddr().String())
		if !hasNAT || origDst == "" {
			s.logger.Warn("transparent HTTPS rejected: missing NAT entry", "remote", clientConn.RemoteAddr().String())
			_ = peekedConn.Close()
			return
		}
	}

	// Tráfego não-TLS na porta 443 (ex.: SSH ou protocolo proprietário): tunela sem corromper bytes.
	if !isTLS {
		if origDst == "" {
			s.logger.Warn("non-TLS traffic on transparent 443 without original destination", "remote", clientConn.RemoteAddr().String())
			_ = peekedConn.Close()
			return
		}
		upstreamConn, dialErr := net.DialTimeout("tcp", origDst, 15*time.Second)
		if dialErr != nil {
			s.logger.Warn("non-TLS passthrough dial failed", "target", origDst, "err", dialErr)
			_ = peekedConn.Close()
			return
		}
		pipeRawConns(peekedConn, upstreamConn)
		return
	}

	policy := s.policies.GetActive()
	domainDec := domain.DomainPassThrough
	evalHost := sni
	if evalHost == "" {
		// Sem SNI explícito (ex.: conexão TLS direta por IP), avalia pelo destino NAT original
		// para não contornar silenciosamente o monitoramento em políticas amplas.
		evalHost = origDst
	}
	if policy != nil && evalHost != "" {
		domainDec = policy.DecideDomain(evalHost)
	}

	if domainDec != domain.DomainInspect {
		dialTarget := origDst
		if dialTarget == "" && s.originalDst == nil && sni != "" {
			dialTarget = net.JoinHostPort(sni, "443")
		}
		if dialTarget == "" {
			s.logger.Warn("transparent TLS passthrough missing destination", "remote", clientConn.RemoteAddr().String())
			_ = peekedConn.Close()
			return
		}
		upstreamConn, dialErr := net.DialTimeout("tcp", dialTarget, 15*time.Second)
		if dialErr != nil {
			s.logger.Warn("transparent bypass dial failed", "target", dialTarget, "sni", sni, "err", dialErr)
			_ = peekedConn.Close()
			return
		}
		pipeRawConns(peekedConn, upstreamConn)
		return
	}

	port := "443"
	if origDst != "" {
		if _, origPort, splitErr := net.SplitHostPort(origDst); splitErr == nil && origPort != "" {
			port = origPort
		}
	}
	hostOnly := domain.NormalizeHost(evalHost)
	targetAddr := net.JoinHostPort(hostOnly, port)
	s.serveMITMTLSConn(peekedConn, targetAddr, hostOnly)
}

// ServeHTTP roteia entre túnel HTTPS (método CONNECT) e requisições HTTP planas.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	fullURL := r.URL.String()
	if !strings.HasPrefix(strings.ToLower(fullURL), "http://") {
		fullURL = "http://" + host + r.URL.RequestURI()
	}

	ib, err := inspectRequestBody(r.Body, r.Header, s.maxInspectBytes)
	if err != nil {
		s.logger.Error("failed reading HTTP body", "host", host, "err", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	restoredBody := ib.restored
	r.Body = restoredBody

	decision := s.inspector.Execute(domain.InspectionRequest{
		Host:          host,
		Method:        r.Method,
		URL:           fullURL,
		Headers:       r.Header.Clone(),
		BodySample:    ib.text,
		BodyTruncated: ib.truncated,
		BodyIsJSON:    ib.json,
		BodyTextual:   ib.textual,
	})

	if decision.Action == domain.DecisionBlock {
		_ = restoredBody.Close()
		writeForbiddenResponse(w, r, decision.PrimaryRuleID, host)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = host
	}
	outReq.Body = restoredBody
	removeHopByHopHeaders(outReq.Header)
	// Substituição in-place de credenciais (FR-006): URL, cabeçalhos e corpo sanitizados.
	applyReplacement(outReq, ib, decision, s.logger)

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		s.logger.Warn("upstream HTTP roundtrip failed", "host", host, "err", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	removeHopByHopHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetAddr := r.Host
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":443"
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	policy := s.policies.GetActive()
	var domainDec domain.DomainDecision = domain.DomainPassThrough
	if policy != nil {
		domainDec = policy.DecideDomain(targetAddr)
	}

	// Bypass TLS tem precedência máxima; PassThrough também tunela sem decriptar.
	if domainDec != domain.DomainInspect {
		s.tunnelRaw(w, hijacker, targetAddr)
		return
	}

	s.interceptTLS(w, hijacker, targetAddr)
}

func (s *Server) tunnelRaw(w http.ResponseWriter, hijacker http.Hijacker, targetAddr string) {
	upstreamConn, err := net.DialTimeout("tcp", targetAddr, 15*time.Second)
	if err != nil {
		s.logger.Warn("bypass tunnel dial failed", "target", targetAddr, "err", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		s.logger.Error("hijack failed on tunnel", "target", targetAddr, "err", err)
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}

	// Copia bidirecional de bytes brutos sem quebrar o handshake TLS do servidor real.
	pipeRawConns(clientConn, upstreamConn)
}

func pipeRawConns(clientConn, upstreamConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstreamConn, clientConn)
		closeWrite(upstreamConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstreamConn)
		closeWrite(clientConn)
	}()
	wg.Wait()

	_ = clientConn.Close()
	_ = upstreamConn.Close()
}

func (s *Server) interceptTLS(w http.ResponseWriter, hijacker http.Hijacker, targetAddr string) {
	hostOnly := domain.NormalizeHost(targetAddr)
	if _, err := s.ca.GetCertificateForHost(hostOnly); err != nil {
		s.logger.Error("failed issuing dynamic TLS cert", "host", hostOnly, "err", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		s.logger.Error("hijack failed on MITM", "target", targetAddr, "err", err)
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		return
	}

	s.serveMITMTLSConn(clientConn, targetAddr, hostOnly)
}

func (s *Server) serveMITMTLSConn(clientConn net.Conn, targetAddr, hostOnly string) {
	leafCert, err := s.ca.GetCertificateForHost(hostOnly)
	if err != nil {
		s.logger.Error("failed issuing dynamic TLS cert", "host", hostOnly, "err", err)
		_ = clientConn.Close()
		return
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	}
	tlsConn := tls.Server(clientConn, tlsCfg)
	defer tlsConn.Close()

	// Limita o handshake TLS do cliente para impedir esgotamento de goroutines (Slowloris).
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		// Falhas de handshake (ex.: tráfego não-TLS na 443 ou cliente rejeitou CA) não derrubam o agente.
		s.logger.Debug("client TLS handshake failed", "host", hostOnly, "err", err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	reader := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(reader)
		_ = tlsConn.SetReadDeadline(time.Time{})
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.logger.Debug("read request inside TLS tunnel ended", "host", hostOnly, "err", err)
			}
			return
		}

		reqHost := req.Host
		if reqHost == "" {
			reqHost = targetAddr
		}
		// Previne bypass de DLP via cabeçalho Host forjado divergindo do túnel CONNECT/SNI autenticado.
		if req.Host != "" && domain.NormalizeHost(reqHost) != hostOnly {
			s.logger.Warn("mismatched Host header inside TLS MITM tunnel", "tunnel_host", hostOnly, "req_host", domain.NormalizeHost(reqHost))
			_ = writeSimpleHTTPResponse(tlsConn, http.StatusMisdirectedRequest, "Misdirected Request\n")
			return
		}
		fullURL := fmt.Sprintf("https://%s%s", reqHost, req.URL.RequestURI())

		ib, err := inspectRequestBody(req.Body, req.Header, s.maxInspectBytes)
		if err != nil {
			s.logger.Error("failed reading HTTPS body", "host", hostOnly, "err", err)
			_ = writeSimpleHTTPResponse(tlsConn, http.StatusBadGateway, "Bad Gateway\n")
			return
		}
		restoredBody := ib.restored
		req.Body = restoredBody

		decision := s.inspector.Execute(domain.InspectionRequest{
			Host:          reqHost,
			Method:        req.Method,
			URL:           fullURL,
			Headers:       req.Header.Clone(),
			BodySample:    ib.text,
			BodyTruncated: ib.truncated,
			BodyIsJSON:    ib.json,
			BodyTextual:   ib.textual,
		})

		if decision.Action == domain.DecisionBlock {
			_ = restoredBody.Close()
			_ = writeForbiddenRawResponse(tlsConn, req, decision.PrimaryRuleID, reqHost)
			return
		}

		outReq := req.Clone(req.Context())
		outReq.RequestURI = ""
		outReq.URL.Scheme = "https"
		outReq.URL.Host = targetAddr
		outReq.Host = reqHost
		outReq.Body = restoredBody
		removeHopByHopHeaders(outReq.Header)
		applyReplacement(outReq, ib, decision, s.logger)

		resp, err := s.transport.RoundTrip(outReq)
		if err != nil {
			// Preserva falhas de validação TLS do destino sem mascarar erro como confiável.
			s.logger.Warn("upstream HTTPS roundtrip failed", "host", hostOnly, "err", err)
			_ = writeSimpleHTTPResponse(tlsConn, http.StatusBadGateway, "Bad Gateway\n")
			return
		}

		// Mantemos o corpo e escrevemos a resposta completa no túnel TLS do cliente.
		err = resp.Write(tlsConn)
		_ = resp.Body.Close()
		if err != nil || req.Close || resp.Close {
			return
		}
	}
}

// restoredReadCloser combina um prefixo já inspecionado em memória com o restante
// do stream original sem perder bytes nem o fechamento do descriptor subjacente.
type restoredReadCloser struct {
	io.Reader
	closer io.Closer
}

func (r *restoredReadCloser) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

// readAndRestoreBody lê no máximo maxBytes (+1 byte sentinela para detectar truncamento)
// e reconstrói um io.ReadCloser integral via io.MultiReader para envio íntegro ao destino.
func readAndRestoreBody(body io.ReadCloser, maxBytes int64) (sample []byte, truncated bool, restored io.ReadCloser, err error) {
	if body == nil || body == http.NoBody {
		return nil, false, http.NoBody, nil
	}

	buf, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, false, body, fmt.Errorf("read body sample: %w", err)
	}

	if int64(len(buf)) > maxBytes {
		truncated = true
		sample = buf[:maxBytes]
	} else {
		sample = buf
	}

	// Todos os bytes lidos (inclusive o byte maxBytes+1, se houver) são devolvidos
	// na frente do stream restante original para garantir integridade byte a byte.
	restored = &restoredReadCloser{
		Reader: io.MultiReader(bytes.NewReader(buf), body),
		closer: body,
	}
	return sample, truncated, restored, nil
}

func writeSimpleHTTPResponse(w io.Writer, statusCode int, body string) error {
	statusText := http.StatusText(statusCode)
	raw := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s",
		statusCode,
		statusText,
		strconv.Itoa(len(body)),
		body,
	)
	_, err := io.WriteString(w, raw)
	return err
}

func removeHopByHopHeaders(h http.Header) {
	hopHeaders := []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
