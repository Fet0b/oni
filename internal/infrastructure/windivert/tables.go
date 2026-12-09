package windivert

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

// FlowKey identifica univocamente uma conexão TCP IPv4 pela 5-tupla reduzida (proto TCP implícito).
type FlowKey struct {
	LocalAddr  netip.Addr
	LocalPort  uint16
	RemoteAddr netip.Addr
	RemotePort uint16
}

type flowEntry struct {
	pid      uint32
	lastSeen time.Time
}

// FlowTable armazena o mapeamento concorrente (5-tupla -> PID) populado pela camada
// WINDIVERT_LAYER_FLOW para impedir que conexões do próprio agente entrem em loop.
type FlowTable struct {
	mu      sync.RWMutex
	selfPID uint32
	entries map[FlowKey]flowEntry
}

// NewFlowTable inicializa uma FlowTable associada ao PID do próprio processo do agente.
func NewFlowTable(selfPID uint32) *FlowTable {
	return &FlowTable{
		selfPID: selfPID,
		entries: make(map[FlowKey]flowEntry),
	}
}

// Set registra ou atualiza o PID dono de um fluxo TCP.
func (t *FlowTable) Set(key FlowKey, pid uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries[key] = flowEntry{
		pid:      pid,
		lastSeen: time.Now(),
	}
}

// Delete remove um fluxo encerrado da tabela.
func (t *FlowTable) Delete(key FlowKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, key)
}

// LookupPID retorna o PID associado ao fluxo usando RLock (múltiplos leitores paralelos).
func (t *FlowTable) LookupPID(key FlowKey) (uint32, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	e, ok := t.entries[key]
	if !ok {
		return 0, false
	}
	return e.pid, true
}

// IsSelfFlow retorna true quando o fluxo pertence ao próprio PID do agente.
// Regra crítica de segurança: pacotes do próprio agente DEVEM ser ignorados para evitar loop infinito.
func (t *FlowTable) IsSelfFlow(key FlowKey) bool {
	pid, ok := t.LookupPID(key)
	return ok && pid == t.selfPID
}

// CleanupExpired remove entradas mais antigas que maxAge para limitar o uso de memória.
func (t *FlowTable) CleanupExpired(maxAge time.Duration) int {
	cutoff := time.Now().Add(-maxAge)
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for k, v := range t.entries {
		if v.lastSeen.Before(cutoff) {
			delete(t.entries, k)
			removed++
		}
	}
	return removed
}

// Len retorna a quantidade atual de fluxos rastreados.
func (t *FlowTable) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.entries)
}

// NATKey indexa a sessão redirecionada pelo endereço e porta efêmera do cliente local.
type NATKey struct {
	ClientAddr netip.Addr
	ClientPort uint16
}

// NATEntry guarda o destino remoto original (antes do DNAT para o proxy local).
type NATEntry struct {
	OrigDstAddr  netip.Addr
	OrigDstPort  uint16
	RedirectPort uint16
	LastSeen     time.Time
}

// NATTable mantém o estado DNAT/SNAT thread-safe entre o redirecionador WinDivert
// e os listeners transparentes do proxy (via interface implícita proxy.OriginalDstLookup).
type NATTable struct {
	mu      sync.RWMutex
	entries map[NATKey]NATEntry
}

// NewNATTable cria uma tabela NAT vazia pronta para uso concorrente.
func NewNATTable() *NATTable {
	return &NATTable{
		entries: make(map[NATKey]NATEntry),
	}
}

// Put grava ou renova o mapeamento NAT da porta efêmera do cliente.
func (n *NATTable) Put(key NATKey, entry NATEntry) {
	if entry.LastSeen.IsZero() {
		entry.LastSeen = time.Now()
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.entries[key] = entry
}

// Get consulta o destino original exato para (ClientAddr, ClientPort).
func (n *NATTable) Get(key NATKey) (NATEntry, bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	e, ok := n.entries[key]
	return e, ok
}

// GetByClientPort busca o destino original apenas pela porta efêmera quando o
// endereço local observado no socket difere do IP de saída (ex.: 127.0.0.1 vs IP da NIC).
func (n *NATTable) GetByClientPort(port uint16) (NATEntry, bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	for k, v := range n.entries {
		if k.ClientPort == port {
			return v, true
		}
	}
	return NATEntry{}, false
}

// Delete remove uma entrada NAT após encerramento da conexão.
func (n *NATTable) Delete(key NATKey) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.entries, key)
}

// LookupOriginalDst satisfaz implicitamente proxy.OriginalDstLookup sem criar dependência de pacote.
func (n *NATTable) LookupOriginalDst(clientAddr string) (string, bool) {
	ap, err := netip.ParseAddrPort(clientAddr)
	if err != nil {
		return "", false
	}
	addr := ap.Addr().Unmap()
	if entry, ok := n.Get(NATKey{ClientAddr: addr, ClientPort: ap.Port()}); ok {
		return netip.AddrPortFrom(entry.OrigDstAddr, entry.OrigDstPort).String(), true
	}
	// Restringe o fallback por porta apenas à interface loopback local para impedir que
	// outro host da LAN sequestre entradas NAT colidindo em ClientPort.
	if addr.IsLoopback() {
		if entry, ok := n.GetByClientPort(ap.Port()); ok {
			return netip.AddrPortFrom(entry.OrigDstAddr, entry.OrigDstPort).String(), true
		}
	}
	return "", false
}

// CleanupExpired remove entradas NAT inativas além de maxAge.
func (n *NATTable) CleanupExpired(maxAge time.Duration) int {
	cutoff := time.Now().Add(-maxAge)
	n.mu.Lock()
	defer n.mu.Unlock()
	removed := 0
	for k, v := range n.entries {
		if v.LastSeen.Before(cutoff) {
			delete(n.entries, k)
			removed++
		}
	}
	return removed
}

// Len retorna a quantidade de sessões NAT ativas.
func (n *NATTable) Len() int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return len(n.entries)
}

// IPv4TCPPacket contém os campos extraídos de um pacote IPv4/TCP bruto.
type IPv4TCPPacket struct {
	IHL     int
	SrcIP   [4]byte
	DstIP   [4]byte
	SrcPort uint16
	DstPort uint16
	Flags   byte
}

// ParseIPv4TCP extrai endereços, portas e flags TCP validando tamanho e versão do cabeçalho.
func ParseIPv4TCP(pkt []byte) (IPv4TCPPacket, bool) {
	if len(pkt) < 20 {
		return IPv4TCPPacket{}, false
	}
	version := pkt[0] >> 4
	ihl := int(pkt[0]&0x0f) * 4
	if version != 4 || ihl < 20 || len(pkt) < ihl+20 {
		return IPv4TCPPacket{}, false
	}
	// Protocolo IP 6 = TCP.
	if pkt[9] != 6 {
		return IPv4TCPPacket{}, false
	}
	var out IPv4TCPPacket
	out.IHL = ihl
	copy(out.SrcIP[:], pkt[12:16])
	copy(out.DstIP[:], pkt[16:20])
	out.SrcPort = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	out.DstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	out.Flags = pkt[ihl+13]
	return out, true
}

// RewriteIPv4TCPDest aplica DNAT in-place alterando IP e porta de destino no buffer do pacote.
// Checksums devem ser recalculados em seguida via WinDivertHelperCalcChecksums.
func RewriteIPv4TCPDest(pkt []byte, newDstIP [4]byte, newDstPort uint16) bool {
	parsed, ok := ParseIPv4TCP(pkt)
	if !ok {
		return false
	}
	copy(pkt[16:20], newDstIP[:])
	binary.BigEndian.PutUint16(pkt[parsed.IHL+2:parsed.IHL+4], newDstPort)
	return true
}

// RewriteIPv4TCPSrc aplica SNAT in-place restaurando IP e porta de origem nos pacotes de retorno.
func RewriteIPv4TCPSrc(pkt []byte, newSrcIP [4]byte, newSrcPort uint16) bool {
	parsed, ok := ParseIPv4TCP(pkt)
	if !ok {
		return false
	}
	copy(pkt[12:16], newSrcIP[:])
	binary.BigEndian.PutUint16(pkt[parsed.IHL:parsed.IHL+2], newSrcPort)
	return true
}

// IPv6TCPPacket contém os campos extraídos de um pacote IPv6/TCP bruto (cabeçalho fixo de 40 bytes).
type IPv6TCPPacket struct {
	SrcIP   [16]byte
	DstIP   [16]byte
	SrcPort uint16
	DstPort uint16
	Flags   byte
}

// ParseIPv6TCP extrai endereços, portas e flags TCP de um pacote IPv6 sem cabeçalhos de extensão.
func ParseIPv6TCP(pkt []byte) (IPv6TCPPacket, bool) {
	if len(pkt) < 60 {
		return IPv6TCPPacket{}, false
	}
	version := pkt[0] >> 4
	// NextHeader (byte 6) == 6 indica TCP imediatamente após o cabeçalho fixo de 40 bytes.
	if version != 6 || pkt[6] != 6 {
		return IPv6TCPPacket{}, false
	}
	var out IPv6TCPPacket
	copy(out.SrcIP[:], pkt[8:24])
	copy(out.DstIP[:], pkt[24:40])
	out.SrcPort = binary.BigEndian.Uint16(pkt[40:42])
	out.DstPort = binary.BigEndian.Uint16(pkt[42:44])
	out.Flags = pkt[53]
	return out, true
}

// RewriteIPv6TCPDest reescreve IPv6 e porta de destino in-place.
func RewriteIPv6TCPDest(pkt []byte, newDstIP [16]byte, newDstPort uint16) bool {
	if _, ok := ParseIPv6TCP(pkt); !ok {
		return false
	}
	copy(pkt[24:40], newDstIP[:])
	binary.BigEndian.PutUint16(pkt[42:44], newDstPort)
	return true
}

// RewriteIPv6TCPSrc reescreve IPv6 e porta de origem in-place.
func RewriteIPv6TCPSrc(pkt []byte, newSrcIP [16]byte, newSrcPort uint16) bool {
	if _, ok := ParseIPv6TCP(pkt); !ok {
		return false
	}
	copy(pkt[8:24], newSrcIP[:])
	binary.BigEndian.PutUint16(pkt[40:42], newSrcPort)
	return true
}
