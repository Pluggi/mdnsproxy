// Package netpkt builds and parses the IPv4/UDP datagrams and Ethernet frames
// that the proxy injects. Everything is constructed by hand so that the
// transport checksum is computed by this code, not by the kernel.
package netpkt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	IPv4HeaderLen = 20
	UDPHeaderLen  = 8
	ProtoUDP      = 17

	maxIPv4Len = 65535
)

var (
	ErrBadIPv4  = errors.New("netpkt: malformed IPv4 datagram")
	ErrTooLarge = errors.New("netpkt: payload too large for IPv4")
)

var ipID atomic.Uint32

func init() {
	ipID.Store(uint32(time.Now().UnixNano()))
}

// Checksum computes the RFC 1071 one's-complement checksum of b.
func Checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return fold(sum)
}

func fold(sum uint32) uint16 {
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// UDPDatagram describes one datagram to emit.
type UDPDatagram struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	TTL              uint8
	Payload          []byte
	// TOS defaults to 0 (routine). mDNS is conventionally sent with 0.
	TOS uint8
}

// PseudoSum accumulates the IPv4/IPv6 pseudo-header used by the UDP checksum.
func PseudoSum(src, dst netip.Addr, proto uint8, length int) uint32 {
	var sum uint32
	add := func(b []byte) {
		for len(b) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(b))
			b = b[2:]
		}
		if len(b) == 1 {
			sum += uint32(b[0]) << 8
		}
	}
	if src.Is4() && dst.Is4() {
		s4, d4 := src.As4(), dst.As4()
		add(s4[:])
		add(d4[:])
		sum += uint32(proto)
		sum += uint32(length)
		return sum
	}
	s16, err1 := to16(src)
	d16, err2 := to16(dst)
	if err1 != nil || err2 != nil {
		return 0
	}
	add(s16[:])
	add(d16[:])
	sum += uint32(length)
	sum += uint32(proto)
	return sum
}

func to16(a netip.Addr) ([16]byte, error) {
	if a.Is4() {
		return [16]byte{}, fmt.Errorf("netpkt: %s is IPv4", a)
	}
	if !a.IsValid() {
		return [16]byte{}, errors.New("netpkt: invalid address")
	}
	return a.As16(), nil
}

// BuildUDP assembles the UDP header plus payload with a computed checksum and
// wraps it in an IPv4 header (also checksummed). The result is a single
// unfragmented IP packet; use Fragments to split it for a link MTU.
func (d UDPDatagram) BuildUDP() ([]byte, error) {
	if len(d.Payload)+UDPHeaderLen+IPv4HeaderLen > maxIPv4Len {
		return nil, ErrTooLarge
	}
	if !d.Src.Is4() || !d.Dst.Is4() {
		return nil, fmt.Errorf("netpkt: IPv4 header needs IPv4 addresses, got %s -> %s", d.Src, d.Dst)
	}
	udpLen := UDPHeaderLen + len(d.Payload)
	udp := make([]byte, UDPHeaderLen, udpLen)
	binary.BigEndian.PutUint16(udp[0:], d.SrcPort)
	binary.BigEndian.PutUint16(udp[2:], d.DstPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(udpLen))
	udp = append(udp, d.Payload...)

	sum := PseudoSum(d.Src, d.Dst, ProtoUDP, udpLen)
	sum = addBytes(sum, udp)
	cs := fold(sum)
	if cs == 0 {
		// A computed zero is transmitted as all ones (RFC 768).
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(udp[6:], cs)

	ttl := d.TTL
	if ttl == 0 {
		ttl = 255
	}
	ip := make([]byte, IPv4HeaderLen, IPv4HeaderLen+udpLen)
	ip[0] = 0x45
	ip[1] = d.TOS
	binary.BigEndian.PutUint16(ip[2:], uint16(IPv4HeaderLen+udpLen))
	binary.BigEndian.PutUint16(ip[4:], uint16(ipID.Add(1)))
	binary.BigEndian.PutUint16(ip[6:], 0) // DF=0, MF=0, offset=0
	ip[8] = ttl
	ip[9] = ProtoUDP
	s4, d4 := d.Src.As4(), d.Dst.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:], Checksum(ip))
	return append(ip, udp...), nil
}

func addBytes(sum uint32, b []byte) uint32 {
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

// Fragments splits the datagram into link-layer-sized IPv4 fragments. mDNS
// packets are normally far below the MTU, but a large TXT-heavy response can
// exceed it and raw injection bypasses the kernel's own fragmentation.
func (d UDPDatagram) Fragments(mtu int) ([][]byte, error) {
	if mtu <= 0 {
		mtu = 1500
	}
	pkt, err := d.BuildUDP()
	if err != nil {
		return nil, err
	}
	if len(pkt) <= mtu {
		return [][]byte{pkt}, nil
	}
	maxData := (mtu - IPv4HeaderLen) &^ 7
	if maxData < 8 {
		return nil, fmt.Errorf("netpkt: MTU %d too small", mtu)
	}
	payload := pkt[IPv4HeaderLen:]
	id := binary.BigEndian.Uint16(pkt[4:])
	var out [][]byte
	for off := 0; off < len(payload); off += maxData {
		end := off + maxData
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[off:end]
		frag := make([]byte, IPv4HeaderLen, IPv4HeaderLen+len(chunk))
		copy(frag, pkt[:IPv4HeaderLen])
		binary.BigEndian.PutUint16(frag[2:], uint16(IPv4HeaderLen+len(chunk)))
		binary.BigEndian.PutUint16(frag[4:], id)
		flagsOff := uint16(off / 8)
		if end < len(payload) {
			flagsOff |= 0x2000 // MF
		}
		binary.BigEndian.PutUint16(frag[6:], flagsOff)
		binary.BigEndian.PutUint16(frag[10:], 0)
		binary.BigEndian.PutUint16(frag[10:], Checksum(frag))
		frag = append(frag, chunk...)
		out = append(out, frag)
	}
	return out, nil
}

// EthernetFrame prefixes an IP packet with an Ethernet header.
func EthernetFrame(dst, src net.HardwareAddr, ipPacket []byte) []byte {
	frame := make([]byte, 0, 14+len(ipPacket))
	frame = append(frame, dst...)
	frame = append(frame, src...)
	frame = append(frame, 0x08, 0x00)
	return append(frame, ipPacket...)
}

// MulticastMAC maps an IPv4 multicast group to its Ethernet address
// (RFC 1112): 01:00:5e followed by the low 23 bits of the group.
func MulticastMAC(ip netip.Addr) net.HardwareAddr {
	a := ip.As4()
	return net.HardwareAddr{0x01, 0x00, 0x5e, a[1] & 0x7f, a[2], a[3]}
}

// VerifyIPv4 checks the header checksum and, for UDP, the transport checksum.
// Used by the tests and by --dry-run-wire output.
func VerifyIPv4(pkt []byte) error {
	if len(pkt) < IPv4HeaderLen {
		return ErrBadIPv4
	}
	if pkt[0]>>4 != 4 {
		return fmt.Errorf("%w: version %d", ErrBadIPv4, pkt[0]>>4)
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < IPv4HeaderLen || len(pkt) < ihl {
		return fmt.Errorf("%w: IHL %d", ErrBadIPv4, ihl)
	}
	if Checksum(pkt[:ihl]) != 0 {
		return fmt.Errorf("%w: bad header checksum", ErrBadIPv4)
	}
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	if total > len(pkt) {
		return fmt.Errorf("%w: total length %d > %d", ErrBadIPv4, total, len(pkt))
	}
	if pkt[9] != ProtoUDP {
		return nil
	}
	if binary.BigEndian.Uint16(pkt[6:])&0x3FFF != 0 {
		return nil // fragment: checksum only meaningful after reassembly
	}
	udp := pkt[ihl:total]
	if len(udp) < UDPHeaderLen {
		return fmt.Errorf("%w: short UDP header", ErrBadIPv4)
	}
	ul := int(binary.BigEndian.Uint16(udp[4:]))
	if ul < UDPHeaderLen || ul > len(udp) {
		return fmt.Errorf("%w: UDP length %d", ErrBadIPv4, ul)
	}
	udp = udp[:ul]
	want := binary.BigEndian.Uint16(udp[6:])
	src := netip.AddrFrom4([4]byte(pkt[12:16]))
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))
	sum := PseudoSum(src, dst, ProtoUDP, ul)
	sum = addBytes(sum, udp)
	if got := fold(sum); got != 0 {
		return fmt.Errorf("%w: bad UDP checksum (field %#04x)", ErrBadIPv4, want)
	}
	return nil
}

// ParsedPacket is the decoded form of an IPv4/UDP packet, for logging.
type ParsedPacket struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	TTL              uint8
	Payload          []byte
}

// ParseIPv4 extracts the UDP payload. Fragments are reported as an error since
// the proxy only needs to decode whole DNS messages.
func ParseIPv4(pkt []byte) (ParsedPacket, error) {
	if len(pkt) < IPv4HeaderLen || pkt[0]>>4 != 4 {
		return ParsedPacket{}, ErrBadIPv4
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < IPv4HeaderLen || len(pkt) < ihl {
		return ParsedPacket{}, ErrBadIPv4
	}
	if binary.BigEndian.Uint16(pkt[6:])&0x3FFF != 0 {
		return ParsedPacket{}, fmt.Errorf("%w: fragmented", ErrBadIPv4)
	}
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	if total > len(pkt) || total < ihl+UDPHeaderLen {
		return ParsedPacket{}, fmt.Errorf("%w: total length %d", ErrBadIPv4, total)
	}
	udp := pkt[ihl:total]
	ul := int(binary.BigEndian.Uint16(udp[4:]))
	if ul < UDPHeaderLen || ihl+ul > total {
		return ParsedPacket{}, fmt.Errorf("%w: UDP length %d", ErrBadIPv4, ul)
	}
	return ParsedPacket{
		Src:     netip.AddrFrom4([4]byte(pkt[12:16])),
		Dst:     netip.AddrFrom4([4]byte(pkt[16:20])),
		SrcPort: binary.BigEndian.Uint16(udp[0:]),
		DstPort: binary.BigEndian.Uint16(udp[2:]),
		TTL:     pkt[8],
		Payload: udp[UDPHeaderLen:ul],
	}, nil
}
