// Package proxy implementa o motor de Proxy HTTP/HTTPS MITM explícito (Fase 1)
// e a emissão dinâmica de certificados TLS assinados pela Root CA corporativa.
package proxy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Fet0b/anjo/internal/domain"
)

// CertAuthority carrega uma Root CA corporativa e assina certificados de servidor
// sob demanda durante o handshake TLS MITM, com cache em memória protegido por RWMutex.
type CertAuthority struct {
	rootCert *x509.Certificate
	rootKey  crypto.Signer

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// LoadCertAuthority lê os arquivos PEM do disco (ca.crt e ca.key) e inicializa a CA.
func LoadCertAuthority(certPath, keyPath string) (*CertAuthority, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate %q: %w", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA private key %q: %w", keyPath, err)
	}
	return NewCertAuthority(certPEM, keyPEM)
}

// NewCertAuthority decodifica certificado e chave privada em formato PEM.
func NewCertAuthority(certPEM, keyPEM []byte) (*CertAuthority, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("failed to decode CA certificate PEM")
	}
	rootCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("failed to decode CA private key PEM")
	}
	signer, err := parsePrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA private key: %w", err)
	}

	return &CertAuthority{
		rootCert: rootCert,
		rootKey:  signer,
		cache:    make(map[string]*tls.Certificate),
	}, nil
}

// GenerateSelfSignedCA gera um par Root CA ECDSA P-256 em PEM para desenvolvimento e testes.
func GenerateSelfSignedCA(commonName string) (certPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Anjo Endpoint DLP"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal CA private key: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// WriteCAFiles grava ca.crt e ca.key no disco criando os diretórios necessários.
// A chave privada é salva com permissão restrita 0600.
func WriteCAFiles(certPath, keyPath string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return fmt.Errorf("create cert directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return fmt.Errorf("create key directory: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write CA cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write CA key: %w", err)
	}
	return nil
}

// RootCert retorna o certificado público da Root CA carregada.
func (ca *CertAuthority) RootCert() *x509.Certificate {
	return ca.rootCert
}

// GetCertificateForHost emite ou reutiliza do cache um certificado TLS válido para o host.
// Usa double-checked locking com RWMutex para evitar assinatura repetida sob carga.
func (ca *CertAuthority) GetCertificateForHost(rawHost string) (*tls.Certificate, error) {
	host := domain.NormalizeHost(rawHost)
	if host == "" {
		return nil, errors.New("empty host for certificate generation")
	}

	// Caminho rápido: leitura concorrente com RLock.
	ca.mu.RLock()
	if cached, ok := ca.cache[host]; ok && cached.Leaf != nil && time.Now().UTC().Add(10*time.Minute).Before(cached.Leaf.NotAfter) {
		ca.mu.RUnlock()
		return cached, nil
	}
	ca.mu.RUnlock()

	// Caminho lento: adquire Lock exclusivo e revalida antes de gerar o certificado.
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if cached, ok := ca.cache[host]; ok && cached.Leaf != nil && time.Now().UTC().Add(10*time.Minute).Before(cached.Leaf.NotAfter) {
		return cached, nil
	}

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.rootCert, &leafPriv.PublicKey, ca.rootKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %q: %w", host, err)
	}
	leafParsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse generated leaf cert: %w", err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.rootCert.Raw},
		PrivateKey:  leafPriv,
		Leaf:        leafParsed,
	}
	ca.cache[host] = tlsCert
	return tlsCert, nil
}

func parsePrivateKey(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, nil
		}
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("unsupported private key format (expected PKCS#8, EC, or PKCS#1)")
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	return serial, nil
}
