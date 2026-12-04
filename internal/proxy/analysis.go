package proxy

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"mdnsproxy/internal/dnswire"
	"mdnsproxy/internal/netpkt"
)

// Link describes the layer-2 path used for dry-run frame rendering.
type Link struct {
	SrcMAC net.HardwareAddr
	DstMAC net.HardwareAddr
	MTU    int
}

// Analysis is the full record of how one received packet would be handled.
type Analysis struct {
	Src      netip.AddrPort
	Raw      []byte
	Msg      *dnswire.Message
	Report   dnswire.Report
	Out      []byte
	Datagram netpkt.UDPDatagram
	Link     *Link
	Frames   [][]byte
	Frags    int
	// Decoded is the as-received record listing, captured before rewriting so
	// the report shows what arrived rather than what was produced.
	Decoded    string
	ChecksumOK bool
}

// Analyze parses, rewrites and encodes a received payload. link may be nil, in
// which case no Ethernet frames are produced.
func Analyze(payload []byte, src netip.AddrPort, opts Options, rw *dnswire.Rewriter, link *Link) (*Analysis, error) {
	m, err := dnswire.Parse(payload)
	if err != nil {
		return nil, err
	}
	a := &Analysis{Src: src, Raw: payload, Msg: m, Link: link, Frags: 1}
	a.Decoded = decodeListing(m)
	a.Report = rw.Apply(m)

	out := payload
	if a.Report.Changed {
		out, err = m.Encode()
		if err != nil {
			return nil, fmt.Errorf("re-encode: %w", err)
		}
	} else {
		// Nothing to change: forward the original bytes byte-for-byte, which
		// also preserves any record we do not model.
		a.Msg = m
	}
	if opts.MaxPayload > 0 && len(out) > opts.MaxPayload {
		return nil, fmt.Errorf("payload is %d bytes, above --max-payload=%d", len(out), opts.MaxPayload)
	}
	a.Out = out

	srcPort := uint16(5353)
	dst := opts.Dest
	if dst.Port() == 0 {
		dst = netip.AddrPortFrom(dst.Addr(), 5353)
	}
	a.Datagram = netpkt.UDPDatagram{
		Src:     opts.TargetIP,
		Dst:     dst.Addr(),
		SrcPort: srcPort,
		DstPort: dst.Port(),
		TTL:     opts.TTL,
		Payload: out,
	}
	if link != nil && link.SrcMAC != nil && link.DstMAC != nil {
		mtu := link.MTU
		if mtu == 0 {
			mtu = 1500
		}
		frags, err := a.Datagram.Fragments(mtu)
		if err == nil {
			a.Frags = len(frags)
			a.ChecksumOK = true
			for _, ip := range frags {
				if err := netpkt.VerifyIPv4(ip); err != nil {
					a.ChecksumOK = false
				}
				a.Frames = append(a.Frames, netpkt.EthernetFrame(link.DstMAC, link.SrcMAC, ip))
			}
		}
	}
	return a, nil
}

// Text renders the dry-run report: header fields, decoded records, every
// rewrite decision, and side-by-side hexdumps of the original and rewritten
// payloads (plus the frames that would hit the wire).
func (a *Analysis) Text(showWire bool) string {
	var b strings.Builder
	m := a.Msg

	fmt.Fprintf(&b, "\n=== %s -> %s  %d bytes\n", a.Src.String(), a.Datagram.Dst.String(), len(a.Raw))
	fmt.Fprintf(&b, "  header: id=0x%04x flags=0x%04x qr=%d opcode=%d aa=%d tc=%d rcode=%d\n",
		m.ID, m.Flags, b2i(m.QR()), m.Opcode(), b2i(m.Flags&dnswire.FlagAA != 0),
		b2i(m.Flags&dnswire.FlagTC != 0), m.RCode())
	fmt.Fprintf(&b, "  counts: qd=%d an=%d ns=%d ar=%d\n",
		len(m.Questions), len(m.Answers), len(m.Authorities), len(m.Additionals))

	b.WriteString(a.Decoded)

	if len(a.Report.Changes) == 0 && len(a.Report.Dropped) == 0 {
		b.WriteString("  rewrite: no change\n")
	}
	for _, c := range a.Report.Changes {
		fmt.Fprintf(&b, "  rewrite: %s\n", c.String())
	}
	for _, d := range a.Report.Dropped {
		fmt.Fprintf(&b, "  drop   : %s %s %s  %s (%s)\n", d.Section, d.Name, d.Type, d.From, d.Note)
	}
	for _, n := range a.Report.Notes {
		fmt.Fprintf(&b, "  note   : %s\n", n)
	}

	fmt.Fprintf(&b, "  --- raw payload (%d bytes) ---\n", len(a.Raw))
	b.WriteString(indent(hexdump(a.Raw), "  "))
	fmt.Fprintf(&b, "  --- rewritten payload (%d bytes) ---\n", len(a.Out))
	b.WriteString(indent(hexdump(a.Out), "  "))

	if showWire {
		fmt.Fprintf(&b, "  --- wire: %d IPv4/UDP datagram(s), src %s:%d -> %s:%d ttl=%d ---\n",
			a.Frags, a.Datagram.Src, a.Datagram.SrcPort, a.Datagram.Dst, a.Datagram.DstPort, a.Datagram.TTL)
		for i, f := range a.Frames {
			fmt.Fprintf(&b, "  frame %d/%d (%d bytes)\n", i+1, len(a.Frames), len(f))
			b.WriteString(indent(hexdump(f), "  "))
		}
		if a.ChecksumOK {
			b.WriteString("  checksums: IPv4 header and UDP verified after rewrite\n")
		}
		if len(a.Frames) == 0 {
			pkt, err := a.Datagram.BuildUDP()
			if err == nil {
				fmt.Fprintf(&b, "  ipv4/udp (%d bytes, checksums computed)\n", len(pkt))
				b.WriteString(indent(hexdump(pkt), "  "))
			}
		}
	}
	return b.String()
}

// decodeListing renders the records as they arrived.
func decodeListing(m *dnswire.Message) string {
	var b strings.Builder
	for _, q := range m.Questions {
		flags := ""
		if q.Class&dnswire.UnicastResponse != 0 {
			flags = " QU"
		}
		fmt.Fprintf(&b, "  question: %s %s IN%s\n", q.Name, dnswire.TypeString(q.Type), flags)
	}
	writeSection := func(name string, rrs []dnswire.RR) {
		for _, rr := range rrs {
			fmt.Fprintf(&b, "  %-10s %s\n", name+":", dnswire.Describe(rr))
		}
	}
	writeSection("answer", m.Answers)
	writeSection("authority", m.Authorities)
	writeSection("additional", m.Additionals)
	return b.String()
}

func b2i(v bool) int {
	if v {
		return 1
	}
	return 0
}

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n") + "\n"
}

// hexdump renders the classic 16-byte-per-line offset/hex/ASCII view.
func hexdump(b []byte) string {
	var sb strings.Builder
	for off := 0; off < len(b); off += 16 {
		end := off + 16
		if end > len(b) {
			end = len(b)
		}
		fmt.Fprintf(&sb, "%08x  ", off)
		for i := 0; i < 16; i++ {
			if off+i < end {
				fmt.Fprintf(&sb, "%02x ", b[off+i])
			} else {
				sb.WriteString("   ")
			}
			if i == 7 {
				sb.WriteByte(' ')
			}
		}
		sb.WriteString(" |")
		for i := off; i < end; i++ {
			c := b[i]
			if c < 0x20 || c > 0x7e {
				c = '.'
			}
			sb.WriteByte(c)
		}
		sb.WriteString("|\n")
	}
	return sb.String()
}

// BestEffortLink resolves MAC addresses for dry-run rendering. Failures are
// non-fatal: the report then shows the IP datagram only.
func BestEffortLink(opts Options) *Link {
	ifi, err := net.InterfaceByName(opts.TargetIface)
	if err != nil {
		return nil
	}
	dst := netpkt.MulticastMAC(opts.Dest.Addr())
	if !opts.Dest.Addr().IsMulticast() {
		mac, err := netpkt.NeighborMAC(opts.TargetIface, opts.Dest.Addr())
		if err != nil {
			return nil
		}
		dst = mac
	}
	mtu := ifi.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	return &Link{SrcMAC: ifi.HardwareAddr, DstMAC: dst, MTU: mtu}
}

// discardForwarder is used in dry-run mode so that no privileges are needed.
type discardForwarder struct{}

func (discardForwarder) Forward(netpkt.UDPDatagram) error { return nil }
func (discardForwarder) Describe() string                 { return "dry-run (no socket)" }
func (discardForwarder) Close() error                     { return nil }
