package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"testing"
)

func TestPeekClientHelloSNI_RealTLSHandshakeAndReplay(t *testing.T) {
	caCertPEM, caKeyPEM, err := GenerateSelfSignedCA("Anjo SNI Test CA")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCA: %v", err)
	}
	ca, err := NewCertAuthority(caCertPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("NewCertAuthority: %v", err)
	}
	leafCert, err := ca.GetCertificateForHost("pastebin.com")
	if err != nil {
		t.Fatalf("GetCertificateForHost: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca.RootCert())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	clientErrCh := make(chan error, 1)
	go func() {
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			clientErrCh <- err
			return
		}
		tlsCli := tls.Client(raw, &tls.Config{
			ServerName: "pastebin.com",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsCli.Handshake(); err != nil {
			_ = raw.Close()
			clientErrCh <- err
			return
		}
		_, err = tlsCli.Write([]byte("ping-sni"))
		_ = tlsCli.Close()
		clientErrCh <- err
	}()

	serverRaw, err := ln.Accept()
	if err != nil {
		t.Fatalf("ln.Accept: %v", err)
	}
	defer serverRaw.Close()

	sni, isTLS, peeked, err := PeekClientHelloSNI(serverRaw)
	if err != nil {
		t.Fatalf("PeekClientHelloSNI error: %v", err)
	}
	if !isTLS {
		t.Fatal("expected isTLS=true")
	}
	if sni != "pastebin.com" {
		t.Fatalf("expected sni=pastebin.com, got %q", sni)
	}

	// Confirma que tls.Server completa o handshake usando o peeked sem perder nenhum byte.
	tlsSrv := tls.Server(peeked, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsSrv.Handshake(); err != nil {
		t.Fatalf("tls.Server Handshake after peek failed: %v", err)
	}

	buf := make([]byte, 8)
	if _, err := io.ReadFull(tlsSrv, buf); err != nil {
		t.Fatalf("read from tls.Server failed: %v", err)
	}
	if string(buf) != "ping-sni" {
		t.Fatalf("expected ping-sni, got %q", string(buf))
	}
	_ = tlsSrv.Close()

	if cliErr := <-clientErrCh; cliErr != nil {
		t.Fatalf("client handshake/write error: %v", cliErr)
	}
}

func TestPeekClientHelloSNI_NonTLSPreservesExactBytes(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	payload := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	go func() {
		_, _ = clientRaw.Write(payload)
		_ = clientRaw.Close()
	}()

	sni, isTLS, peeked, err := PeekClientHelloSNI(serverRaw)
	if err != nil {
		t.Fatalf("unexpected error on non-TLS payload: %v", err)
	}
	if isTLS {
		t.Fatal("expected isTLS=false for SSH banner")
	}
	if sni != "" {
		t.Fatalf("expected empty sni, got %q", sni)
	}

	got, err := io.ReadAll(peeked)
	if err != nil {
		t.Fatalf("readAll peeked failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("non-TLS stream corrupted: got %q, want %q", got, payload)
	}
}

func TestParseClientHelloSNI_EdgeCases(t *testing.T) {
	// ClientHello mínimo válido sem extensões.
	noExt := make([]byte, 4+34+1+2+1)
	noExt[0] = tlsHandshakeClientHello
	bodyLen := len(noExt) - 4
	noExt[1] = byte(bodyLen >> 16)
	noExt[2] = byte(bodyLen >> 8)
	noExt[3] = byte(bodyLen)
	noExt[4] = 0x03
	noExt[5] = 0x03
	// SessionIDLen=0, CipherLen=0, CompLen=0 -> todos zero.

	if sni, ok := parseClientHelloSNI(noExt); !ok || sni != "" {
		t.Fatalf("expected ok=true and empty sni when no extensions, got ok=%v sni=%q", ok, sni)
	}

	// Entradas truncadas ou malformadas nunca devem causar panic.
	malformedInputs := [][]byte{
		nil,
		{},
		{0x01, 0x00, 0x00, 0x10},
		bytes.Repeat([]byte{0xff}, 64),
		{0x01, 0x00, 0x00, 0x24, 0x03, 0x03},
	}
	for i, input := range malformedInputs {
		if _, ok := parseClientHelloSNI(input); ok {
			t.Fatalf("case %d: expected ok=false for malformed ClientHello", i)
		}
	}
}
