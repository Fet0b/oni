//go:build windows

package windivert

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	layerNetwork uint32 = 0
	layerFlow    uint32 = 2

	flagSniff    uint64 = 0x0001
	flagDrop     uint64 = 0x0002
	flagRecvOnly uint64 = 0x0004

	// Valores exatos do enum WINDIVERT_EVENT em windivert.h (v2.2.2):
	// WINDIVERT_EVENT_FLOW_ESTABLISHED = 1, WINDIVERT_EVENT_FLOW_DELETED = 2.
	eventFlowEstablished uint8 = 1
	eventFlowDeleted     uint8 = 2

	shutdownBoth uint32 = 3

	flagOutbound uint32 = 1 << 17
	flagIPv6     uint32 = 1 << 20

	maxPacketBytes = 65535
)

// windivertAddress espelha a struct C WINDIVERT_ADDRESS (80 bytes exatos na ABI 2.2).
// Usamos asserção em tempo de compilação logo abaixo para garantir alinhamento binário sem CGO.
type windivertAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved2 uint32
	Data      [64]byte
}

// Asserção em tempo de compilação: falha o build imediatamente se o tamanho não for 80 bytes.
var _ [80]byte = [unsafe.Sizeof(windivertAddress{})]byte{}

func (a *windivertAddress) event() uint8 {
	return uint8((a.Flags >> 8) & 0xff)
}

func (a *windivertAddress) isIPv6() bool {
	return (a.Flags & flagIPv6) != 0
}

func (a *windivertAddress) clearOutbound() {
	a.Flags &^= flagOutbound
}

type flowData struct {
	processID  uint32
	localAddr  netip.Addr
	remoteAddr netip.Addr
	localPort  uint16
	remotePort uint16
	protocol   uint8
}

func parseFlowData(data *[64]byte, isIPv6 bool) flowData {
	var f flowData
	f.processID = binary.LittleEndian.Uint32(data[16:20])
	if isIPv6 {
		// No WinDivert 2.2, WinDivertHelperNtohIPv6Address inverte os 16 bytes (WinDivertByteSwap128):
		// LocalAddr[3] contém os 4 primeiros bytes da rede em little-endian e LocalAddr[0] os 4 últimos.
		var local16, remote16 [16]byte
		for i := 0; i < 16; i++ {
			local16[i] = data[20+(15-i)]
			remote16[i] = data[36+(15-i)]
		}
		f.localAddr = netip.AddrFrom16(local16)
		f.remoteAddr = netip.AddrFrom16(remote16)
	} else {
		// No WinDivert 2.2, LocalAddr[0]/RemoteAddr[0] IPv4 vêm em host-order (uint32);
		// PutUint32 BigEndian converte diretamente para os 4 octetos da rede.
		var local4, remote4 [4]byte
		binary.BigEndian.PutUint32(local4[:], binary.LittleEndian.Uint32(data[20:24]))
		binary.BigEndian.PutUint32(remote4[:], binary.LittleEndian.Uint32(data[36:40]))
		f.localAddr = netip.AddrFrom4(local4)
		f.remoteAddr = netip.AddrFrom4(remote4)
	}
	f.localPort = binary.LittleEndian.Uint16(data[52:54])
	f.remotePort = binary.LittleEndian.Uint16(data[54:56])
	f.protocol = data[56]
	return f
}

// Config agrupa parâmetros do redirecionador transparente WinDivert no Windows.
type Config struct {
	HTTPProxyPort  uint16
	HTTPSProxyPort uint16
	NAT            *NATTable
	Logger         *slog.Logger
}

// Redirector intercepta tráfego TCP de saída nas portas 80 e 443 via WinDivert.dll
// (lazy-loaded sem CGO), previne loop pelo PID do agente e garante Fail-Open no encerramento.
type Redirector struct {
	httpPort  uint16
	httpsPort uint16
	selfPID   uint32
	flows     *FlowTable
	nat       *NATTable
	logger    *slog.Logger

	dll              *windows.LazyDLL
	procOpen         *windows.LazyProc
	procRecv         *windows.LazyProc
	procSend         *windows.LazyProc
	procCalcChecksum *windows.LazyProc
	procShutdown     *windows.LazyProc
	procClose        *windows.LazyProc
	procGetTCPTable  *windows.LazyProc

	mu         sync.Mutex
	flowHandle windows.Handle
	netHandle  windows.Handle
	quicHandle windows.Handle
	closeOnce  sync.Once
}

// NewRedirector carrega WinDivert.dll dinamicamente (sem CGO) e prepara as tabelas de fluxo e NAT.
func NewRedirector(cfg Config) (*Redirector, error) {
	if cfg.HTTPProxyPort == 0 || cfg.HTTPSProxyPort == 0 {
		return nil, errors.New("transparent proxy ports must be non-zero")
	}
	nat := cfg.NAT
	if nat == nil {
		nat = NewNATTable()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// Carrega WinDivert.dll apenas por caminho absoluto no diretório do executável para
	// mitigar DLL Search Order Hijacking (CWE-427) quando executado como Administrador/SYSTEM.
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve agent executable path: %w", err)
	}
	dllPath := filepath.Join(filepath.Dir(exePath), "WinDivert.dll")
	info, statErr := os.Stat(dllPath)
	if statErr != nil {
		return nil, fmt.Errorf("WinDivert.dll not found next to executable (%s): %w", dllPath, statErr)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("expected file at %s, found directory", dllPath)
	}

	dll := windows.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("failed loading %s (ensure WinDivert.dll and WinDivert64.sys are next to oni-agent.exe): %w", dllPath, err)
	}

	selfPID := uint32(os.Getpid())
	iphlpapi := windows.NewLazySystemDLL("iphlpapi.dll")

	return &Redirector{
		httpPort:         cfg.HTTPProxyPort,
		httpsPort:        cfg.HTTPSProxyPort,
		selfPID:          selfPID,
		flows:            NewFlowTable(selfPID),
		nat:              nat,
		logger:           logger,
		dll:              dll,
		procOpen:         dll.NewProc("WinDivertOpen"),
		procRecv:         dll.NewProc("WinDivertRecv"),
		procSend:         dll.NewProc("WinDivertSend"),
		procCalcChecksum: dll.NewProc("WinDivertHelperCalcChecksums"),
		procShutdown:     dll.NewProc("WinDivertShutdown"),
		procClose:        dll.NewProc("WinDivertClose"),
		procGetTCPTable:  iphlpapi.NewProc("GetExtendedTcpTable"),
	}, nil
}

// Start abre os handles FLOW, NETWORK e DROP-QUIC (UDP 443) e executa os loops até cancelamento ou Close().
// Em qualquer saída (graciosa ou erro), Close() fecha todos os handles garantindo Fail-Open imediato.
func (r *Redirector) Start(ctx context.Context) error {
	// Na camada WINDIVERT_LAYER_FLOW, campos de cabeçalho de pacote (ip, tcp.DstPort) são inválidos
	// e causam ERROR_INVALID_PARAMETER; sem filtro de família, cobrimos IPv4 e IPv6.
	flowFilter := "outbound and tcp and (remotePort == 80 or remotePort == 443)"
	flowHandle, err := r.openHandle(flowFilter, layerFlow, 1000, flagSniff|flagRecvOnly)
	if err != nil {
		return fmt.Errorf("open WinDivert FLOW handle (run as Administrator): %w", err)
	}

	netFilter := fmt.Sprintf(
		"tcp and ((outbound and !loopback and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (outbound and (tcp.SrcPort == %d or tcp.SrcPort == %d)))",
		r.httpPort,
		r.httpsPort,
	)
	netHandle, err := r.openHandle(netFilter, layerNetwork, 0, 0)
	if err != nil {
		_ = r.closeHandle(flowHandle)
		return fmt.Errorf("open WinDivert NETWORK handle (run as Administrator): %w", err)
	}

	// Descarta UDP/443 (QUIC / HTTP/3) diretamente no kernel enquanto o agente está ativo para que
	// navegadores modernos (Chrome/Edge) façam fallback transparente para TLS sobre TCP/443.
	// No Close() ou crash do processo, o handle é encerrado restaurando UDP/443 (Fail-Open).
	quicHandle, err := r.openHandle("outbound and !loopback and udp and udp.DstPort == 443", layerNetwork, -100, flagDrop|flagRecvOnly)
	if err != nil {
		_ = r.closeHandle(netHandle)
		_ = r.closeHandle(flowHandle)
		return fmt.Errorf("open WinDivert QUIC drop handle (run as Administrator): %w", err)
	}

	r.mu.Lock()
	r.flowHandle = flowHandle
	r.netHandle = netHandle
	r.quicHandle = quicHandle
	r.mu.Unlock()

	// Fail-Open garantido: assim que ctx cancelar, fecha ambos handles para liberar o tráfego direto.
	go func() {
		<-ctx.Done()
		_ = r.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		r.runFlowLoop(ctx, flowHandle)
	}()

	go func() {
		defer wg.Done()
		r.runNetworkLoop(ctx, netHandle)
	}()

	go func() {
		defer wg.Done()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.flows.CleanupExpired(10 * time.Minute)
				r.nat.CleanupExpired(10 * time.Minute)
			}
		}
	}()

	wg.Wait()
	_ = r.Close()
	return nil
}

// Close encerra os handles WinDivert de forma idempotente restaurando o fluxo direto (Fail-Open).
func (r *Redirector) Close() error {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		fh := r.flowHandle
		nh := r.netHandle
		qh := r.quicHandle
		r.flowHandle = 0
		r.netHandle = 0
		r.quicHandle = 0
		r.mu.Unlock()

		if qh != 0 && qh != windows.InvalidHandle {
			_, _, _ = r.procShutdown.Call(uintptr(qh), uintptr(shutdownBoth))
			_ = r.closeHandle(qh)
		}
		if nh != 0 && nh != windows.InvalidHandle {
			_, _, _ = r.procShutdown.Call(uintptr(nh), uintptr(shutdownBoth))
			_ = r.closeHandle(nh)
		}
		if fh != 0 && fh != windows.InvalidHandle {
			_, _, _ = r.procShutdown.Call(uintptr(fh), uintptr(shutdownBoth))
			_ = r.closeHandle(fh)
		}
		r.logger.Info("windivert handles closed (fail-open direct traffic restored)")
	})
	return nil
}

func (r *Redirector) runFlowLoop(ctx context.Context, h windows.Handle) {
	var addr windivertAddress
	for {
		if ctx.Err() != nil {
			return
		}
		if err := r.recvEvent(h, &addr); err != nil {
			if ctx.Err() == nil {
				r.logger.Debug("windivert flow loop ended", "err", err)
			}
			return
		}
		fd := parseFlowData(&addr.Data, addr.isIPv6())
		if fd.protocol != 6 {
			continue
		}
		key := FlowKey{
			LocalAddr:  fd.localAddr,
			LocalPort:  fd.localPort,
			RemoteAddr: fd.remoteAddr,
			RemotePort: fd.remotePort,
		}
		switch addr.event() {
		case eventFlowEstablished:
			r.flows.Set(key, fd.processID)
		case eventFlowDeleted:
			r.flows.Delete(key)
		}
	}
}

func (r *Redirector) runNetworkLoop(ctx context.Context, h windows.Handle) {
	pktBuf := make([]byte, maxPacketBytes)
	var addr windivertAddress

	for {
		if ctx.Err() != nil {
			return
		}
		n, err := r.recvPacket(h, pktBuf, &addr)
		if err != nil {
			if ctx.Err() == nil {
				r.logger.Debug("windivert network loop ended", "err", err)
			}
			return
		}
		pkt := pktBuf[:n]
		if addr.isIPv6() {
			r.handleIPv6Packet(h, pkt, &addr)
			continue
		}
		r.handleIPv4Packet(h, pkt, &addr)
	}
}

func (r *Redirector) handleIPv4Packet(h windows.Handle, pkt []byte, addr *windivertAddress) {
	parsed, ok := ParseIPv4TCP(pkt)
	if !ok {
		_ = r.sendPacket(h, pkt, addr)
		return
	}

	// Ramo A: tráfego de saída para portas 80 ou 443.
	if parsed.DstPort == 80 || parsed.DstPort == 443 {
		flowKey := FlowKey{
			LocalAddr:  netip.AddrFrom4(parsed.SrcIP),
			LocalPort:  parsed.SrcPort,
			RemoteAddr: netip.AddrFrom4(parsed.DstIP),
			RemotePort: parsed.DstPort,
		}
		// Prevenção de loop infinito (sem corrida entre FLOW e NETWORK):
		// tráfego originado pelo próprio PID do agente passa direto sem DNAT.
		if r.isSelfFlow(flowKey) {
			_ = r.sendPacket(h, pkt, addr)
			return
		}

		redirectPort := r.httpPort
		if parsed.DstPort == 443 {
			redirectPort = r.httpsPort
		}

		// Após a reflexão (troca SrcIP <-> DstIP), o listener local enxerga
		// RemoteAddr = OrigDstIP:ClientPort; indexamos a NATTable por essa tupla.
		natKey := NATKey{
			ClientAddr: netip.AddrFrom4(parsed.DstIP),
			ClientPort: parsed.SrcPort,
		}
		r.nat.Put(natKey, NATEntry{
			OrigDstAddr:  netip.AddrFrom4(parsed.DstIP),
			OrigDstPort:  parsed.DstPort,
			RedirectPort: redirectPort,
		})

		// Reflexão padrão WinDivert (streamdump.c): troca SrcIP <-> DstIP e altera
		// DstPort para o listener local (18080/18443) com Outbound=0. Evita SrcIP==DstIP
		// que o kernel TCP/IP do Windows descarta silenciosamente (proteção contra ataque LAND).
		origSrcIP := parsed.SrcIP
		origDstIP := parsed.DstIP
		RewriteIPv4TCPSrc(pkt, origDstIP, parsed.SrcPort)
		RewriteIPv4TCPDest(pkt, origSrcIP, redirectPort)
		addr.clearOutbound()
		r.calcChecksums(pkt, addr)
		_ = r.sendPacket(h, pkt, addr)
		return
	}

	// Ramo B: pacotes de resposta do proxy transparente (porta 18080/18443 -> cliente refletido).
	if parsed.SrcPort == r.httpPort || parsed.SrcPort == r.httpsPort {
		natKey := NATKey{
			ClientAddr: netip.AddrFrom4(parsed.DstIP),
			ClientPort: parsed.DstPort,
		}
		if entry, found := r.nat.Get(natKey); found && entry.OrigDstAddr.Is4() {
			// Reflexão inversa: restaura Src=OrigDstIP:OrigDstPort e Dst=ClientIP:ClientPort
			// e reinjeta como entrada (Outbound=0) para o cliente original.
			localIP := parsed.SrcIP
			RewriteIPv4TCPSrc(pkt, entry.OrigDstAddr.As4(), entry.OrigDstPort)
			RewriteIPv4TCPDest(pkt, localIP, parsed.DstPort)
			addr.clearOutbound()
			r.calcChecksums(pkt, addr)
		}
		_ = r.sendPacket(h, pkt, addr)
		return
	}

	_ = r.sendPacket(h, pkt, addr)
}

func (r *Redirector) handleIPv6Packet(h windows.Handle, pkt []byte, addr *windivertAddress) {
	parsed, ok := ParseIPv6TCP(pkt)
	if !ok {
		_ = r.sendPacket(h, pkt, addr)
		return
	}

	// Ramo A: tráfego de saída IPv6 para portas 80 ou 443.
	if parsed.DstPort == 80 || parsed.DstPort == 443 {
		flowKey := FlowKey{
			LocalAddr:  netip.AddrFrom16(parsed.SrcIP),
			LocalPort:  parsed.SrcPort,
			RemoteAddr: netip.AddrFrom16(parsed.DstIP),
			RemotePort: parsed.DstPort,
		}
		if r.isSelfFlow(flowKey) {
			_ = r.sendPacket(h, pkt, addr)
			return
		}

		redirectPort := r.httpPort
		if parsed.DstPort == 443 {
			redirectPort = r.httpsPort
		}

		natKey := NATKey{
			ClientAddr: netip.AddrFrom16(parsed.DstIP),
			ClientPort: parsed.SrcPort,
		}
		r.nat.Put(natKey, NATEntry{
			OrigDstAddr:  netip.AddrFrom16(parsed.DstIP),
			OrigDstPort:  parsed.DstPort,
			RedirectPort: redirectPort,
		})

		origSrcIP := parsed.SrcIP
		origDstIP := parsed.DstIP
		RewriteIPv6TCPSrc(pkt, origDstIP, parsed.SrcPort)
		RewriteIPv6TCPDest(pkt, origSrcIP, redirectPort)
		addr.clearOutbound()
		r.calcChecksums(pkt, addr)
		_ = r.sendPacket(h, pkt, addr)
		return
	}

	// Ramo B: resposta IPv6 do proxy transparente (porta 18080/18443 -> cliente refletido).
	if parsed.SrcPort == r.httpPort || parsed.SrcPort == r.httpsPort {
		natKey := NATKey{
			ClientAddr: netip.AddrFrom16(parsed.DstIP),
			ClientPort: parsed.DstPort,
		}
		if entry, found := r.nat.Get(natKey); found && entry.OrigDstAddr.Is6() {
			localIP := parsed.SrcIP
			RewriteIPv6TCPSrc(pkt, entry.OrigDstAddr.As16(), entry.OrigDstPort)
			RewriteIPv6TCPDest(pkt, localIP, parsed.DstPort)
			addr.clearOutbound()
			r.calcChecksums(pkt, addr)
		}
		_ = r.sendPacket(h, pkt, addr)
		return
	}

	_ = r.sendPacket(h, pkt, addr)
}

func (r *Redirector) openHandle(filter string, layer uint32, priority int16, flags uint64) (windows.Handle, error) {
	filterPtr, err := windows.BytePtrFromString(filter)
	if err != nil {
		return windows.InvalidHandle, err
	}
	ret, _, callErr := r.procOpen.Call(
		uintptr(unsafe.Pointer(filterPtr)),
		uintptr(layer),
		uintptr(uint16(priority)),
		uintptr(flags),
	)
	h := windows.Handle(ret)
	if h == windows.InvalidHandle || h == 0 {
		return windows.InvalidHandle, callErr
	}
	return h, nil
}

func (r *Redirector) recvEvent(h windows.Handle, addr *windivertAddress) error {
	ret, _, callErr := r.procRecv.Call(
		uintptr(h),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(addr)),
	)
	if ret == 0 {
		return callErr
	}
	return nil
}

func (r *Redirector) recvPacket(h windows.Handle, buf []byte, addr *windivertAddress) (uint32, error) {
	var recvLen uint32
	ret, _, callErr := r.procRecv.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if ret == 0 {
		return 0, callErr
	}
	return recvLen, nil
}

func (r *Redirector) sendPacket(h windows.Handle, pkt []byte, addr *windivertAddress) error {
	var sendLen uint32
	ret, _, callErr := r.procSend.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if ret == 0 {
		return callErr
	}
	return nil
}

func (r *Redirector) calcChecksums(pkt []byte, addr *windivertAddress) {
	_, _, _ = r.procCalcChecksum.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(addr)),
		0,
	)
}

func (r *Redirector) closeHandle(h windows.Handle) error {
	ret, _, callErr := r.procClose.Call(uintptr(h))
	if ret == 0 {
		return callErr
	}
	return nil
}

// isSelfFlow verifica se o fluxo pertence ao PID do próprio agente.
// Consulta primeiro o cache RAM populado pela camada WINDIVERT_LAYER_FLOW; quando o primeiro
// SYN chega antes do evento assíncrono de fluxo, faz fallback síncrono via GetExtendedTcpTable
// (iphlpapi.dll) e grava o PID no cache para eliminar corrida de inicialização de conexão.
func (r *Redirector) isSelfFlow(key FlowKey) bool {
	if pid, ok := r.flows.LookupPID(key); ok {
		return pid == r.selfPID
	}
	var pid uint32
	var ok bool
	if key.LocalAddr.Is6() {
		pid, ok = r.lookupIPv6TCPPID(key)
	} else {
		pid, ok = r.lookupIPv4TCPPID(key)
	}
	if ok {
		r.flows.Set(key, pid)
		return pid == r.selfPID
	}
	return false
}

const (
	afInet                     = 2
	afInet6                    = 23
	tcpTableOwnerPIDConnection = 4
	mibTCPRowOwnerPIDSize      = 24
	mibTCP6RowOwnerPIDSize     = 56
	errInsufficientBuffer      = 122
)

func (r *Redirector) lookupIPv4TCPPID(key FlowKey) (uint32, bool) {
	if r.procGetTCPTable == nil || !key.LocalAddr.Is4() || !key.RemoteAddr.Is4() {
		return 0, false
	}
	size := uint32(16 * 1024)
	var buf []byte
	for attempt := 0; attempt < 3; attempt++ {
		buf = make([]byte, size)
		ret, _, _ := r.procGetTCPTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			uintptr(afInet),
			uintptr(tcpTableOwnerPIDConnection),
			0,
		)
		if ret == 0 {
			break
		}
		if ret == errInsufficientBuffer {
			continue
		}
		return 0, false
	}
	if len(buf) < 4 {
		return 0, false
	}
	numEntries := int(binary.LittleEndian.Uint32(buf[0:4]))
	wantLocal := key.LocalAddr.As4()
	wantRemote := key.RemoteAddr.As4()
	for i := 0; i < numEntries; i++ {
		off := 4 + i*mibTCPRowOwnerPIDSize
		if off+mibTCPRowOwnerPIDSize > len(buf) {
			break
		}
		localPort := binary.BigEndian.Uint16(buf[off+8 : off+10])
		if localPort != key.LocalPort {
			continue
		}
		remotePort := binary.BigEndian.Uint16(buf[off+16 : off+18])
		if remotePort != key.RemotePort {
			continue
		}
		if [4]byte(buf[off+4:off+8]) == wantLocal && [4]byte(buf[off+12:off+16]) == wantRemote {
			return binary.LittleEndian.Uint32(buf[off+20 : off+24]), true
		}
	}
	return 0, false
}

func (r *Redirector) lookupIPv6TCPPID(key FlowKey) (uint32, bool) {
	if r.procGetTCPTable == nil || !key.LocalAddr.Is6() || !key.RemoteAddr.Is6() {
		return 0, false
	}
	size := uint32(16 * 1024)
	var buf []byte
	for attempt := 0; attempt < 3; attempt++ {
		buf = make([]byte, size)
		ret, _, _ := r.procGetTCPTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			uintptr(afInet6),
			uintptr(tcpTableOwnerPIDConnection),
			0,
		)
		if ret == 0 {
			break
		}
		if ret == errInsufficientBuffer {
			continue
		}
		return 0, false
	}
	if len(buf) < 4 {
		return 0, false
	}
	numEntries := int(binary.LittleEndian.Uint32(buf[0:4]))
	wantLocal := key.LocalAddr.As16()
	wantRemote := key.RemoteAddr.As16()
	for i := 0; i < numEntries; i++ {
		off := 4 + i*mibTCP6RowOwnerPIDSize
		if off+mibTCP6RowOwnerPIDSize > len(buf) {
			break
		}
		localPort := binary.BigEndian.Uint16(buf[off+20 : off+22])
		if localPort != key.LocalPort {
			continue
		}
		remotePort := binary.BigEndian.Uint16(buf[off+44 : off+46])
		if remotePort != key.RemotePort {
			continue
		}
		if [16]byte(buf[off:off+16]) == wantLocal && [16]byte(buf[off+24:off+40]) == wantRemote {
			return binary.LittleEndian.Uint32(buf[off+52 : off+56]), true
		}
	}
	return 0, false
}
