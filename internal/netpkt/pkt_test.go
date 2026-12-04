package netpkt

import (
	"net"
	"net/netip"
	"testing"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestChecksumsValidate(t *testing.T) {
	dg := UDPDatagram{
		Src:     mustAddr(t, "192.168.1.10"),
		Dst:     mustAddr(t, "224.0.0.251"),
		SrcPort: 5353,
		DstPort: 5353,
		TTL:     255,
		Payload: []byte("hello mdns"),
	}
	pkt, err := dg.BuildUDP()
	if err != nil {
		t.Fatal(err)
	}
	if got := Checksum(pkt[:20]); got != 0 {
		t.Fatalf("header checksum verifies to %#04x, want 0", got)
	}
	if pkt[8] != 255 {
		t.Fatalf("ttl = %d", pkt[8])
	}
	if err := VerifyIPv4(pkt); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Odd-length payloads exercise the padding path.
	dg.Payload = []byte("odd")
	pkt2, err := dg.BuildUDP()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyIPv4(pkt2); err != nil {
		t.Fatalf("odd payload: %v", err)
	}
}

func TestBadChecksumDetected(t *testing.T) {
	dg := UDPDatagram{
		Src:     mustAddr(t, "192.168.1.10"),
		Dst:     mustAddr(t, "224.0.0.251"),
		SrcPort: 5353, DstPort: 5353, Payload: []byte("payload"),
	}
	pkt, err := dg.BuildUDP()
	if err != nil {
		t.Fatal(err)
	}
	pkt[30] ^= 0xFF // flip a payload byte, leaving the checksum field alone
	if err := VerifyIPv4(pkt); err == nil {
		t.Fatal("expected the UDP checksum to fail")
	}
}

func TestFragmentation(t *testing.T) {
	payload := make([]byte, 4000)
	for i := range payload {
		payload[i] = byte(i)
	}
	dg := UDPDatagram{
		Src:     mustAddr(t, "192.168.1.10"),
		Dst:     mustAddr(t, "224.0.0.251"),
		SrcPort: 5353, DstPort: 5353, Payload: payload,
	}
	frags, err := dg.Fragments(1500)
	if err != nil {
		t.Fatal(err)
	}
	if len(frags) < 2 {
		t.Fatalf("fragments = %d", len(frags))
	}
	for i, f := range frags {
		if len(f) > 1500 {
			t.Fatalf("fragment %d is %d bytes", i, len(f))
		}
		if Checksum(f[:20]) != 0 {
			t.Fatalf("fragment %d has a bad header checksum", i)
		}
	}
	// Reassemble by fragment offset and compare with the unfragmented packet.
	whole, err := dg.BuildUDP()
	if err != nil {
		t.Fatal(err)
	}
	var joined []byte
	for _, f := range frags {
		joined = append(joined, f[20:]...)
	}
	if len(joined) != len(whole)-20 {
		t.Fatalf("reassembled %d bytes, want %d", len(joined), len(whole)-20)
	}
	for i := range joined {
		if joined[i] != whole[20+i] {
			t.Fatalf("byte %d differs after reassembly", i)
		}
	}
}

func TestMulticastMAC(t *testing.T) {
	got := MulticastMAC(netip.MustParseAddr("224.0.0.251"))
	want := net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}
	if got.String() != want.String() {
		t.Fatalf("mac = %s, want %s", got, want)
	}
}

func TestParseIPv4RoundTrip(t *testing.T) {
	dg := UDPDatagram{
		Src:     mustAddr(t, "172.18.0.5"),
		Dst:     mustAddr(t, "192.168.1.10"),
		SrcPort: 5353, DstPort: 5353, TTL: 255, Payload: []byte("dns payload"),
	}
	pkt, err := dg.BuildUDP()
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseIPv4(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if p.Src != dg.Src || p.Dst != dg.Dst || p.SrcPort != 5353 || p.DstPort != 5353 {
		t.Fatalf("parsed %+v", p)
	}
	if string(p.Payload) != "dns payload" {
		t.Fatalf("payload = %q", p.Payload)
	}
}

func TestEthernetFrame(t *testing.T) {
	src := net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	dst := net.HardwareAddr{0x01, 0, 0x5e, 0, 0, 0xfb}
	f := EthernetFrame(dst, src, []byte{0x45, 0, 0, 20})
	if len(f) != 18 {
		t.Fatalf("frame = %d bytes", len(f))
	}
	if f[12] != 0x08 || f[13] != 0x00 {
		t.Fatal("bad ethertype")
	}
}
