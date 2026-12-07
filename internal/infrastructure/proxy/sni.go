package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/Fet0b/anjo/internal/domain"
)

const (
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsServerNameTypeHost   = 0x00

	// Limite máximo de um registro TLS (16 KB padrão + folga de 2 KB para extensões).
	maxTLSRecordPayload = 16384 + 2048
)

// peekConn envolve uma net.Conn preservando em memória os bytes já inspecionados
// (ex.: registro ClientHello TLS) por meio de io.MultiReader, garantindo que
// tls.Server ou um túnel TCP bruto recebam exatamente o stream desde o byte 0.
type peekConn struct {
	net.Conn
	reader io.Reader
}

func (p *peekConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

// PeekClientHelloSNI lê o cabeçalho do primeiro registro na conexão sem descartá-lo.
// Se for um ClientHello TLS válido, retorna isTLS=true e o SNI normalizado (se presente).
// Caso seja tráfego não-TLS na porta 443 (ex.: SSH ou protocolo proprietário),
// retorna isTLS=false mantendo 100% dos bytes lidos disponíveis em peeked.
func PeekClientHelloSNI(conn net.Conn) (sni string, isTLS bool, peeked net.Conn, err error) {
	if conn == nil {
		return "", false, nil, errors.New("nil connection")
	}

	// Timeout curto apenas durante a espiada inicial para evitar conexões ociosas presas.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	var header [5]byte
	n, readErr := io.ReadFull(conn, header[:])
	if readErr != nil {
		// Se houve leitura parcial antes de EOF/erro, devolve os bytes já lidos em peeked.
		wrapped := &peekConn{
			Conn:   conn,
			reader: io.MultiReader(bytes.NewReader(header[:n]), conn),
		}
		if errors.Is(readErr, io.EOF) && n == 0 {
			return "", false, wrapped, io.EOF
		}
		if errors.Is(readErr, io.ErrUnexpectedEOF) && n > 0 && header[0] != tlsContentTypeHandshake {
			return "", false, wrapped, nil
		}
		return "", false, wrapped, fmt.Errorf("peek tls record header: %w", readErr)
	}

	if header[0] != tlsContentTypeHandshake {
		return "", false, &peekConn{
			Conn:   conn,
			reader: io.MultiReader(bytes.NewReader(header[:]), conn),
		}, nil
	}

	recordLen := int(binary.BigEndian.Uint16(header[3:5]))
	if recordLen == 0 || recordLen > maxTLSRecordPayload {
		return "", false, &peekConn{
			Conn:   conn,
			reader: io.MultiReader(bytes.NewReader(header[:]), conn),
		}, nil
	}

	payload := make([]byte, recordLen)
	nPayload, payloadErr := io.ReadFull(conn, payload)
	raw := make([]byte, 0, len(header)+nPayload)
	raw = append(raw, header[:]...)
	raw = append(raw, payload[:nPayload]...)
	wrapped := &peekConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(raw), conn),
	}
	if payloadErr != nil {
		return "", false, wrapped, fmt.Errorf("peek tls clienthello payload: %w", payloadErr)
	}

	parsedSNI, ok := parseClientHelloSNI(payload)
	if !ok {
		// Registro Handshake diferente de ClientHello ou malformado: segue preservado.
		return "", false, wrapped, nil
	}
	return parsedSNI, true, wrapped, nil
}

// parseClientHelloSNI analisa um registro TLS Handshake ClientHello com checagem
// estrita de limites em todos os offsets (zero panics em pacotes malformados).
func parseClientHelloSNI(payload []byte) (string, bool) {
	// Mínimo: HandshakeType (1) + Length (3) + LegacyVersion (2) + Random (32) + SessionIDLen (1) = 39 bytes.
	if len(payload) < 39 || payload[0] != tlsHandshakeClientHello {
		return "", false
	}

	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if hsLen <= 0 || 4+hsLen > len(payload) {
		return "", false
	}
	hello := payload[4 : 4+hsLen]

	// Pula ClientVersion (2) + Random (32).
	pos := 34
	if pos >= len(hello) {
		return "", false
	}

	// SessionID (1 byte de tamanho + dados).
	sessionIDLen := int(hello[pos])
	pos++
	if pos+sessionIDLen > len(hello) {
		return "", false
	}
	pos += sessionIDLen

	// CipherSuites (2 bytes de tamanho + dados).
	if pos+2 > len(hello) {
		return "", false
	}
	cipherLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if pos+cipherLen > len(hello) {
		return "", false
	}
	pos += cipherLen

	// CompressionMethods (1 byte de tamanho + dados).
	if pos >= len(hello) {
		return "", false
	}
	compLen := int(hello[pos])
	pos++
	if pos+compLen > len(hello) {
		return "", false
	}
	pos += compLen

	// Sem bloco de extensões: ClientHello válido, porém sem SNI.
	if pos == len(hello) {
		return "", true
	}
	if pos+2 > len(hello) {
		return "", false
	}

	extTotalLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(hello) {
		return "", false
	}
	exts := hello[pos : pos+extTotalLen]

	for i := 0; i+4 <= len(exts); {
		extType := binary.BigEndian.Uint16(exts[i : i+2])
		extLen := int(binary.BigEndian.Uint16(exts[i+2 : i+4]))
		i += 4
		if i+extLen > len(exts) {
			return "", false
		}
		if extType == tlsExtServerName {
			return parseServerNameExtension(exts[i : i+extLen]), true
		}
		i += extLen
	}
	return "", true
}

func parseServerNameExtension(ext []byte) string {
	if len(ext) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	if 2+listLen > len(ext) {
		return ""
	}
	list := ext[2 : 2+listLen]
	for i := 0; i+3 <= len(list); {
		nameType := list[i]
		nameLen := int(binary.BigEndian.Uint16(list[i+1 : i+3]))
		i += 3
		if i+nameLen > len(list) {
			return ""
		}
		if nameType == tlsServerNameTypeHost && nameLen > 0 {
			return domain.NormalizeHost(string(list[i : i+nameLen]))
		}
		i += nameLen
	}
	return ""
}
