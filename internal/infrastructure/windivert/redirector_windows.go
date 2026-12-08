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
	flagRecvOnly uint64 = 0x0004

	eventFlowEstablished uint8 = 3
	eventFlowDeleted     uint8 = 4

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
	localAddr  [4]byte
	remoteAddr [4]byte
	localPort  uint16
	remotePort uint16
	protocol   uint8
}

func parseFlowData(data *[64]byte) flowData {
	var f flowData
	f.processID = binary.LittleEndian.Uint32(data[16:20])
	// No WinDivert 2.2, LocalAddr[0]/RemoteAddr[0] IPv4 vêm em host-order (uint32);
	// PutUint32 BigEndian converte diretamente para os 4 octetos da rede.
	binary.BigEndian.PutUint32(f.localAddr[:], binary.LittleEndian.Uint32(data[20:24]))
	binary.BigEndian.PutUint32(f.remoteAddr[:], binary.LittleEndian.Uint32(data[36:40]))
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

	mu         sync.Mutex
	flowHandle windows.Handle
	netHandle  windows.Handle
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

	return &Redirector{
		httpPort:         cfg.HTTPProxyPort,
		httpsPort:        cfg.HTTPSProxyPort,
		flows:            NewFlowTable(uint32(os.Getpid())),
		nat:              nat,
		logger:           logger,
		dll:              dll,
		procOpen:         dll.NewProc("WinDivertOpen"),
		procRecv:         dll.NewProc("WinDivertRecv"),
		procSend:         dll.NewProc("WinDivertSend"),
		procCalcChecksum: dll.NewProc("WinDivertHelperCalcChecksums"),
		procShutdown:     dll.NewProc("WinDivertShutdown"),
		procClose:        dll.NewProc("WinDivertClose"),
	}, nil
}

// Start abre os handles FLOW e NETWORK e executa os loops até cancelamento ou Close().
// Em qualquer saída (graciosa ou erro), Close() fecha os handles garantindo Fail-Open imediato.
func (r *Redirector) Start(ctx context.Context) error {
	flowFilter := "outbound and tcp and ip and (tcp.DstPort == 80 or tcp.DstPort == 443)"
	flowHandle, err := r.openHandle(flowFilter, layerFlow, 1000, flagSniff|flagRecvOnly)
	if err != nil {
		return fmt.Errorf("open WinDivert FLOW handle (run as Administrator): %w", err)
	}

	netFilter := fmt.Sprintf(
		"tcp and ip and ((outbound and !loopback and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (outbound and (tcp.SrcPort == %d or tcp.SrcPort == %d)))",
		r.httpPort,
		r.httpsPort,
	)
	netHandle, err := r.openHandle(netFilter, layerNetwork, 0, 0)
	if err != nil {
		_ = r.closeHandle(flowHandle)
		return fmt.Errorf("open WinDivert NETWORK handle (run as Administrator): %w", err)
	}

	r.mu.Lock()
	r.flowHandle = flowHandle
	r.netHandle = netHandle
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
		r.flowHandle = 0
		r.netHandle = 0
		r.mu.Unlock()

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
		if addr.isIPv6() {
			continue
		}
		fd := parseFlowData(&addr.Data)
		if fd.protocol != 6 {
			continue
		}
		key := FlowKey{
			LocalAddr:  netip.AddrFrom4(fd.localAddr),
			LocalPort:  fd.localPort,
			RemoteAddr: netip.AddrFrom4(fd.remoteAddr),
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
		parsed, ok := ParseIPv4TCP(pkt)
		if !ok {
			_ = r.sendPacket(h, pkt, &addr)
			continue
		}

		// Ramo A: tráfego de saída para portas 80 ou 443.
		if parsed.DstPort == 80 || parsed.DstPort == 443 {
			flowKey := FlowKey{
				LocalAddr:  netip.AddrFrom4(parsed.SrcIP),
				LocalPort:  parsed.SrcPort,
				RemoteAddr: netip.AddrFrom4(parsed.DstIP),
				RemotePort: parsed.DstPort,
			}
			// Prevenção de loop infinito: tráfego originado pelo próprio PID do agente passa direto.
			if r.flows.IsSelfFlow(flowKey) {
				_ = r.sendPacket(h, pkt, &addr)
				continue
			}

			redirectPort := r.httpPort
			if parsed.DstPort == 443 {
				redirectPort = r.httpsPort
			}

			natKey := NATKey{
				ClientAddr: netip.AddrFrom4(parsed.SrcIP),
				ClientPort: parsed.SrcPort,
			}
			r.nat.Put(natKey, NATEntry{
				OrigDstAddr:  netip.AddrFrom4(parsed.DstIP),
				OrigDstPort:  parsed.DstPort,
				RedirectPort: redirectPort,
			})

			// Aplica DNAT local (destino vira o próprio IP do cliente + porta transparente do proxy)
			// e limpa a flag Outbound para injetar como entrada no listener local.
			RewriteIPv4TCPDest(pkt, parsed.SrcIP, redirectPort)
			addr.clearOutbound()
			r.calcChecksums(pkt, &addr)
			_ = r.sendPacket(h, pkt, &addr)
			continue
		}

		// Ramo B: pacotes de resposta do proxy transparente (porta 18080/18443 -> cliente).
		if parsed.SrcPort == r.httpPort || parsed.SrcPort == r.httpsPort {
			natKey := NATKey{
				ClientAddr: netip.AddrFrom4(parsed.DstIP),
				ClientPort: parsed.DstPort,
			}
			if entry, found := r.nat.Get(natKey); found {
				RewriteIPv4TCPSrc(pkt, entry.OrigDstAddr.As4(), entry.OrigDstPort)
				addr.clearOutbound()
				r.calcChecksums(pkt, &addr)
			}
			_ = r.sendPacket(h, pkt, &addr)
			continue
		}

		_ = r.sendPacket(h, pkt, &addr)
	}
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
