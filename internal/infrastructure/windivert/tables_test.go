package windivert

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestFlowTableConcurrencyAndSelfPID(t *testing.T) {
	const selfPID uint32 = 4242
	ft := NewFlowTable(selfPID)

	selfKey := FlowKey{
		LocalAddr:  netip.MustParseAddr("192.168.1.50"),
		LocalPort:  50000,
		RemoteAddr: netip.MustParseAddr("93.184.216.34"),
		RemotePort: 443,
	}
	browserKey := FlowKey{
		LocalAddr:  netip.MustParseAddr("192.168.1.50"),
		LocalPort:  50001,
		RemoteAddr: netip.MustParseAddr("93.184.216.34"),
		RemotePort: 443,
	}

	ft.Set(selfKey, selfPID)
	ft.Set(browserKey, 9999)

	if !ft.IsSelfFlow(selfKey) {
		t.Fatal("expected IsSelfFlow=true for agent PID")
	}
	if ft.IsSelfFlow(browserKey) {
		t.Fatal("expected IsSelfFlow=false for browser PID")
	}

	// Leitura e escrita concorrentes sob -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				k := FlowKey{
					LocalAddr:  netip.MustParseAddr("10.0.0.2"),
					LocalPort:  uint16(30000 + id*300 + i),
					RemoteAddr: netip.MustParseAddr("1.1.1.1"),
					RemotePort: 443,
				}
				ft.Set(k, uint32(1000+id))
				_, _ = ft.LookupPID(k)
				_ = ft.IsSelfFlow(selfKey)
				if i%5 == 0 {
					ft.Delete(k)
				}
			}
		}(g)
	}
	wg.Wait()

	if !ft.IsSelfFlow(selfKey) {
		t.Fatal("selfKey should remain tracked")
	}
	ft.Delete(browserKey)
	if _, ok := ft.LookupPID(browserKey); ok {
		t.Fatal("expected browserKey to be deleted")
	}
}

func TestNATTableLookupAndConcurrency(t *testing.T) {
	nt := NewNATTable()
	clientIP := netip.MustParseAddr("192.168.10.25")
	origDst := netip.MustParseAddr("104.16.132.229")

	key := NATKey{ClientAddr: clientIP, ClientPort: 54321}
	nt.Put(key, NATEntry{
		OrigDstAddr:  origDst,
		OrigDstPort:  443,
		RedirectPort: 18443,
	})

	got, ok := nt.LookupOriginalDst("192.168.10.25:54321")
	if !ok || got != "104.16.132.229:443" {
		t.Fatalf("expected 104.16.132.229:443, got ok=%v addr=%q", ok, got)
	}

	// Fallback por porta quando o socket local enxerga 127.0.0.1.
	gotFallback, ok := nt.LookupOriginalDst("127.0.0.1:54321")
	if !ok || gotFallback != "104.16.132.229:443" {
		t.Fatalf("expected fallback 104.16.132.229:443, got ok=%v addr=%q", ok, gotFallback)
	}

	// Host externo não-loopback com mesma porta efêmera NÃO pode usar o fallback NAT.
	if gotForeign, ok := nt.LookupOriginalDst("192.168.10.99:54321"); ok || gotForeign != "" {
		t.Fatalf("expected non-loopback host to be rejected, got ok=%v addr=%q", ok, gotForeign)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 150; i++ {
				k := NATKey{ClientAddr: clientIP, ClientPort: uint16(40000 + id*200 + i)}
				nt.Put(k, NATEntry{OrigDstAddr: origDst, OrigDstPort: 80, RedirectPort: 18080})
				_, _ = nt.Get(k)
				_, _ = nt.GetByClientPort(k.ClientPort)
				if i%4 == 0 {
					nt.Delete(k)
				}
			}
		}(g)
	}
	wg.Wait()

	// Verifica expiração.
	stale := NATKey{ClientAddr: clientIP, ClientPort: 11111}
	nt.Put(stale, NATEntry{
		OrigDstAddr:  origDst,
		OrigDstPort:  443,
		RedirectPort: 18443,
		LastSeen:     time.Now().Add(-10 * time.Minute),
	})
	if removed := nt.CleanupExpired(5 * time.Minute); removed < 1 {
		t.Fatalf("expected at least 1 expired NAT entry removed, got %d", removed)
	}
}

func TestIPv4TCPPacketParseAndRewrite(t *testing.T) {
	pkt := make([]byte, 40)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	pkt[9] = 6    // TCP
	copy(pkt[12:16], []byte{192, 168, 1, 10})
	copy(pkt[16:20], []byte{93, 184, 216, 34})
	binary.BigEndian.PutUint16(pkt[20:22], 51234)
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	pkt[33] = 0x02 // SYN

	parsed, ok := ParseIPv4TCP(pkt)
	if !ok {
		t.Fatal("expected valid IPv4/TCP packet")
	}
	if parsed.SrcPort != 51234 || parsed.DstPort != 443 || parsed.Flags != 0x02 {
		t.Fatalf("unexpected parsed fields: %+v", parsed)
	}

	if !RewriteIPv4TCPDest(pkt, [4]byte{192, 168, 1, 10}, 18443) {
		t.Fatal("RewriteIPv4TCPDest failed")
	}
	afterDNAT, ok := ParseIPv4TCP(pkt)
	if !ok || afterDNAT.DstIP != [4]byte{192, 168, 1, 10} || afterDNAT.DstPort != 18443 {
		t.Fatalf("unexpected packet after DNAT: %+v", afterDNAT)
	}

	if !RewriteIPv4TCPSrc(pkt, [4]byte{93, 184, 216, 34}, 443) {
		t.Fatal("RewriteIPv4TCPSrc failed")
	}
	afterSNAT, ok := ParseIPv4TCP(pkt)
	if !ok || afterSNAT.SrcIP != [4]byte{93, 184, 216, 34} || afterSNAT.SrcPort != 443 {
		t.Fatalf("unexpected packet after SNAT: %+v", afterSNAT)
	}

	// Pacote UDP (proto 17) e pacote curto devem falhar com segurança.
	udpPkt := append([]byte(nil), pkt...)
	udpPkt[9] = 17
	if _, ok := ParseIPv4TCP(udpPkt); ok {
		t.Fatal("expected UDP packet to be rejected")
	}
	if _, ok := ParseIPv4TCP(pkt[:10]); ok {
		t.Fatal("expected truncated packet to be rejected")
	}
}

func TestIPv6TCPPacketParseAndRewrite(t *testing.T) {
	pkt := make([]byte, 60)
	pkt[0] = 0x60 // IPv6
	pkt[6] = 6    // NextHeader = TCP
	src := netip.MustParseAddr("2804:1b3:adc0:e077::10").As16()
	dst := netip.MustParseAddr("2606:4700:4408::ac40:9bd1").As16()
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	binary.BigEndian.PutUint16(pkt[40:42], 54321)
	binary.BigEndian.PutUint16(pkt[42:44], 443)
	pkt[53] = 0x02 // SYN

	parsed, ok := ParseIPv6TCP(pkt)
	if !ok {
		t.Fatal("expected valid IPv6/TCP packet")
	}
	if parsed.SrcIP != src || parsed.DstIP != dst || parsed.SrcPort != 54321 || parsed.DstPort != 443 {
		t.Fatalf("unexpected parsed IPv6 fields: %+v", parsed)
	}

	// Reflexão para o proxy local (troca SrcIP <-> DstIP e porta destino -> 18443).
	if !RewriteIPv6TCPSrc(pkt, dst, parsed.SrcPort) || !RewriteIPv6TCPDest(pkt, src, 18443) {
		t.Fatal("IPv6 reflection rewrite failed")
	}
	after, ok := ParseIPv6TCP(pkt)
	if !ok || after.SrcIP != dst || after.DstIP != src || after.DstPort != 18443 {
		t.Fatalf("unexpected IPv6 packet after reflection: %+v", after)
	}

	// NextHeader diferente de TCP e pacote truncado devem ser rejeitados.
	udpPkt := append([]byte(nil), pkt...)
	udpPkt[6] = 17
	if _, ok := ParseIPv6TCP(udpPkt); ok {
		t.Fatal("expected IPv6 UDP packet to be rejected")
	}
	if _, ok := ParseIPv6TCP(pkt[:40]); ok {
		t.Fatal("expected truncated IPv6 packet to be rejected")
	}
}
