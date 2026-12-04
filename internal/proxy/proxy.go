// Package proxy wires the DNS rewriter to real sockets: one socket receives
// reflected mDNS traffic from the container network, another path injects the
// rewritten datagrams onto the LAN.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"mdnsproxy/internal/dnswire"
	"mdnsproxy/internal/netpkt"
)

// Options is the resolved runtime configuration.
type Options struct {
	Listen         string
	IngressIface   string
	TargetIface    string
	TargetIP       netip.Addr
	ForwardMode    string // raw | udp
	Dest           netip.AddrPort
	TTL            uint8
	AllowSources   []netip.Prefix
	ForwardQueries bool
	DryRun         bool
	DryRunWire     bool
	MaxPayload     int
	DedupeWindow   time.Duration
}

// Stats are monotonic counters exposed for logging and tests.
type Stats struct {
	Received   atomic.Uint64
	Rejected   atomic.Uint64
	Forwarded  atomic.Uint64
	Unchanged  atomic.Uint64
	ParseError atomic.Uint64
	SendError  atomic.Uint64
	Loop       atomic.Uint64
}

// Proxy is a running (or ready to run) mDNS rewriting relay.
type Proxy struct {
	opts       Options
	log        *slog.Logger
	rw         *dnswire.Rewriter
	conn       *net.UDPConn
	targetConn *net.UDPConn
	fwd        Forwarder
	link       *Link
	stats      Stats

	mu     sync.Mutex
	recent map[uint64]time.Time
}

// Forwarder emits one datagram onto the target network.
type Forwarder interface {
	Forward(dg netpkt.UDPDatagram) error
	Describe() string
	Close() error
}

// New builds a proxy and binds the listening socket. It does not start the
// read loop; call Run for that.
func New(opts Options, rw *dnswire.Rewriter, log *slog.Logger) (*Proxy, error) {
	if log == nil {
		log = slog.Default()
	}
	p := &Proxy{opts: opts, log: log, rw: rw, recent: make(map[uint64]time.Time)}

	ingressIP, _ := netpkt.InterfaceIPv4(opts.IngressIface)

	lc := net.ListenConfig{Control: netpkt.ListenOpts{
		ReuseAddr:      true,
		ReusePort:      true,
		BindDevice:     opts.IngressIface,
		MulticastIface: ingressIP,
		TTL:            int(opts.TTL),
		MulticastLoop:  false,
		JoinMulticast:  true,
	}.Control()}
	pc, err := lc.ListenPacket(context.Background(), "udp4", opts.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", opts.Listen, err)
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, errors.New("unexpected packet connection type")
	}
	p.conn = conn

	// If IngressIface and TargetIface are configured and distinct, open a listener
	// on TargetIface as well so we can receive queries from the LAN/host and proxy them.
	if opts.IngressIface != "" && opts.TargetIface != "" && opts.IngressIface != opts.TargetIface {
		lcTarget := net.ListenConfig{Control: netpkt.ListenOpts{
			ReuseAddr:      true,
			ReusePort:      true,
			BindDevice:     opts.TargetIface,
			MulticastIface: opts.TargetIP,
			TTL:            int(opts.TTL),
			MulticastLoop:  true,
			JoinMulticast:  true,
		}.Control()}
		targetPC, err := lcTarget.ListenPacket(context.Background(), "udp4", ":5353")
		if err != nil {
			p.log.Warn("cannot bind target interface listener", "target_iface", opts.TargetIface, "err", err)
		} else if tc, ok := targetPC.(*net.UDPConn); ok {
			p.targetConn = tc
		} else {
			targetPC.Close()
		}
	}

	if opts.DryRun {
		// Dry run must work unprivileged and without touching the network,
		// but it still renders the exact frames that would be injected.
		p.fwd = discardForwarder{}
		if link := BestEffortLink(opts); link != nil {
			p.link = link
		} else {
			log.Warn("dry-run: could not resolve link-layer addresses; wire dump will show IP only",
				"target_iface", opts.TargetIface)
		}
		return p, nil
	}

	fwdConn := conn
	if p.targetConn != nil {
		fwdConn = p.targetConn
	}

	switch opts.ForwardMode {
	case "raw":
		if opts.TargetIface == "lo" {
			log.Warn("raw mode unsupported on loopback interface; falling back to udp mode")
			p.fwd = &udpForwarder{conn: fwdConn, dst: opts.Dest}
		} else {
			f, err := newRawForwarder(opts)
			if err != nil {
				conn.Close()
				if p.targetConn != nil {
					p.targetConn.Close()
				}
				return nil, err
			}
			p.fwd = f
		}
	case "udp", "":
		p.fwd = &udpForwarder{conn: fwdConn, dst: opts.Dest}
	default:
		conn.Close()
		if p.targetConn != nil {
			p.targetConn.Close()
		}
		return nil, fmt.Errorf("unknown forward mode %q", opts.ForwardMode)
	}
	return p, nil
}

// Run reads and forwards packets until ctx is cancelled.
func (p *Proxy) Run(ctx context.Context) error {
	defer p.conn.Close()
	defer p.fwd.Close()
	if p.targetConn != nil {
		defer p.targetConn.Close()
	}

	go func() {
		<-ctx.Done()
		p.conn.SetReadDeadline(time.Now())
		if p.targetConn != nil {
			p.targetConn.SetReadDeadline(time.Now())
		}
	}()

	if p.targetConn != nil {
		go p.readLoopTarget(ctx, p.targetConn)
	}

	p.log.Info("mdns proxy listening",
		"listen", p.opts.Listen,
		"ingress_iface", orAny(p.opts.IngressIface),
		"target_iface", p.opts.TargetIface,
		"target_ip", p.opts.TargetIP.String(),
		"forward_mode", p.fwd.Describe(),
		"dest", p.opts.Dest.String(),
		"dry_run", p.opts.DryRun)

	buf := make([]byte, 9000)
	for {
		n, src, err := p.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if ctx.Err() != nil {
					return nil
				}
				continue
			}
			return fmt.Errorf("read: %w", err)
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		p.handle(src, pkt)
	}
}

// StatsSnapshot returns the counters.
func (p *Proxy) StatsSnapshot() map[string]uint64 {
	return map[string]uint64{
		"received":    p.stats.Received.Load(),
		"rejected":    p.stats.Rejected.Load(),
		"forwarded":   p.stats.Forwarded.Load(),
		"unchanged":   p.stats.Unchanged.Load(),
		"parse_error": p.stats.ParseError.Load(),
		"send_error":  p.stats.SendError.Load(),
		"loop":        p.stats.Loop.Load(),
	}
}

func (p *Proxy) handle(src netip.AddrPort, payload []byte) {
	p.stats.Received.Add(1)
	srcIP := src.Addr()

	if !p.allowed(srcIP) {
		p.stats.Rejected.Add(1)
		p.log.Debug("reject: source outside allowed container networks", "src", src.String())
		return
	}
	if p.isSelf(srcIP) {
		p.stats.Loop.Add(1)
		p.log.Debug("reject: own address", "src", src.String())
		return
	}
	if p.seenBefore(srcIP, payload) {
		p.stats.Loop.Add(1)
		p.log.Debug("reject: duplicate within dedupe window", "src", src.String())
		return
	}

	a, err := Analyze(payload, src, p.opts, p.rw, p.link)
	if err != nil {
		p.stats.ParseError.Add(1)
		p.log.Warn("dropping undecodable packet", "src", src.String(), "len", len(payload), "err", err)
		return
	}
	if a.Msg.Opcode() != 0 {
		p.stats.Rejected.Add(1)
		p.log.Debug("reject: non-query opcode", "opcode", a.Msg.Opcode())
		return
	}
	if !a.Msg.QR() && !p.opts.ForwardQueries {
		p.stats.Rejected.Add(1)
		p.log.Debug("reject: queries disabled", "src", src.String())
		return
	}
	for _, n := range a.Report.Notes {
		p.log.Debug("rewrite note", "note", n)
	}

	if p.opts.DryRun {
		p.log.Info("dry-run: packet rewritten but not sent", "src", src.String())
		fmt.Print(a.Text(p.opts.DryRunWire))
		p.stats.Unchanged.Add(1)
		return
	}

	if err := p.fwd.Forward(a.Datagram); err != nil {
		p.stats.SendError.Add(1)
		p.log.Error("forward failed", "src", src.String(), "dst", p.opts.Dest.String(), "err", err)
		return
	}
	p.stats.Forwarded.Add(1)
	if len(a.Report.Changes) == 0 {
		p.stats.Unchanged.Add(1)
	}
	p.log.Info("forwarded",
		"src", src.String(),
		"answers", len(a.Msg.Answers),
		"changes", len(a.Report.Changes),
		"bytes", len(a.Datagram.Payload))
	for _, c := range a.Report.Changes {
		p.log.Info("rewrote", "change", c.String())
	}
}

func (p *Proxy) allowed(ip netip.Addr) bool {
	if len(p.opts.AllowSources) == 0 {
		return true
	}
	for _, pfx := range p.opts.AllowSources {
		if pfx.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (p *Proxy) isSelf(ip netip.Addr) bool {
	return p.opts.TargetIP.IsValid() && ip.Unmap() == p.opts.TargetIP
}

func (p *Proxy) seenBefore(src netip.Addr, payload []byte) bool {
	if p.opts.DedupeWindow <= 0 {
		return false
	}
	h := fnv.New64a()
	var b [16]byte
	a := src.As16()
	copy(b[:], a[:])
	h.Write(b[:])
	h.Write(payload)
	sum := h.Sum64()

	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if t, ok := p.recent[sum]; ok && now.Sub(t) < p.opts.DedupeWindow {
		return true
	}
	if len(p.recent) > 4096 {
		for k, t := range p.recent {
			if now.Sub(t) > p.opts.DedupeWindow {
				delete(p.recent, k)
			}
		}
	}
	p.recent[sum] = now
	return false
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// ---------------------------------------------------------------------------
// Forwarders
// ---------------------------------------------------------------------------

type rawForwarder struct {
	sender *netpkt.RawSender
	dstMAC net.HardwareAddr
}

func newRawForwarder(opts Options) (*rawForwarder, error) {
	s, err := netpkt.OpenRaw(opts.TargetIface)
	if err != nil {
		return nil, err
	}
	mac := netpkt.MulticastMAC(opts.Dest.Addr())
	if !opts.Dest.Addr().IsMulticast() {
		mac, err = netpkt.NeighborMAC(opts.TargetIface, opts.Dest.Addr())
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("resolve %s on %s: %w", opts.Dest.Addr(), opts.TargetIface, err)
		}
	}
	return &rawForwarder{sender: s, dstMAC: mac}, nil
}

func (f *rawForwarder) Forward(dg netpkt.UDPDatagram) error {
	frags, err := dg.Fragments(f.sender.MTU)
	if err != nil {
		return err
	}
	for _, ip := range frags {
		frame := netpkt.EthernetFrame(f.dstMAC, f.sender.MAC, ip)
		if err := f.sender.SendFrame(frame); err != nil {
			return fmt.Errorf("send frame: %w", err)
		}
	}
	return nil
}

func (f *rawForwarder) Describe() string {
	return fmt.Sprintf("raw(AF_PACKET %s mtu=%d dstmac=%s)", f.sender.IfName, f.sender.MTU, f.dstMAC)
}

func (f *rawForwarder) Close() error { return f.sender.Close() }

type udpForwarder struct {
	conn *net.UDPConn
	dst  netip.AddrPort
}

func (f *udpForwarder) Forward(dg netpkt.UDPDatagram) error {
	_, err := f.conn.WriteToUDPAddrPort(dg.Payload, f.dst)
	if err != nil && errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("%w (udp mode needs no NET_RAW; check the destination)", err)
	}
	return err
}

func (f *udpForwarder) Describe() string { return "udp(kernel checksums)" }
func (f *udpForwarder) Close() error     { return nil }

func (p *Proxy) readLoopTarget(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 9000)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			p.log.Debug("target read error", "err", err)
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		p.handleTarget(src, pkt)
	}
}

func (p *Proxy) handleTarget(src netip.AddrPort, payload []byte) {
	srcIP := src.Addr()
	if p.allowed(srcIP) {
		return
	}
	if p.seenBefore(srcIP, payload) {
		return
	}

	m, err := dnswire.Parse(payload)
	if err != nil || m.Opcode() != 0 {
		return
	}

	if !m.QR() && p.opts.ForwardQueries {
		dst := netip.MustParseAddrPort("224.0.0.251:5353")
		_, err := p.conn.WriteToUDPAddrPort(payload, dst)
		if err != nil {
			p.log.Debug("forward query to bridge failed", "err", err)
		} else {
			p.log.Debug("forwarded query to bridge", "src", src.String(), "questions", len(m.Questions))
		}
	}
}

