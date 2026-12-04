package proxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"mdnsproxy/internal/dnswire"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

// advertisement builds the payload a containerised responder would emit.
func advertisement(t *testing.T) []byte {
	t.Helper()
	name := func(s string) dnswire.Name {
		n, err := dnswire.ParseName(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	instance := name("Test Printer._ipp._tcp.local")
	host := name("test-printer.local")
	m := &dnswire.Message{
		Flags: dnswire.FlagQR | dnswire.FlagAA,
		Answers: []dnswire.RR{
			{Name: name("_ipp._tcp.local"), Type: dnswire.TypePTR, Class: dnswire.ClassINET, TTL: 4500,
				Data: dnswire.PTR{Name: instance}},
			{Name: instance, Type: dnswire.TypeSRV, Class: dnswire.ClassINET | dnswire.CacheFlush, TTL: 120,
				Data: dnswire.SRV{Port: 631, Target: host}},
		},
		Additionals: []dnswire.RR{
			{Name: host, Type: dnswire.TypeA, Class: dnswire.ClassINET | dnswire.CacheFlush, TTL: 120,
				Data: dnswire.A{IP: netip.MustParseAddr("172.18.0.5")}},
			{Name: host, Type: dnswire.TypeAAAA, Class: dnswire.ClassINET | dnswire.CacheFlush, TTL: 120,
				Data: dnswire.AAAA{IP: netip.MustParseAddr("fd00::5")}},
		},
	}
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func freePort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func testRewriter() *dnswire.Rewriter {
	return &dnswire.Rewriter{
		Rules:       []dnswire.Rule{{Prefix: netip.MustParsePrefix("172.16.0.0/12")}},
		AutoAddr:    netip.MustParseAddr("192.168.1.10"),
		Synthesize:  true,
		StripDNSSEC: true,
		AAAAMode:    dnswire.AAAADropInternal,
		Hosts:       dnswire.NewHostCache(),
	}
}

// TestEndToEndUDP drives the whole pipeline: a reflected packet arrives on the
// listen socket, gets rewritten, and is emitted on a second socket.
func TestEndToEndUDP(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	recvPort := recv.LocalAddr().(*net.UDPAddr).Port

	listenPort := freePort(t)
	opts := Options{
		Listen:         "127.0.0.1:" + itoa(listenPort),
		TargetIface:    "lo",
		TargetIP:       netip.MustParseAddr("192.168.1.10"),
		ForwardMode:    "udp",
		Dest:           netip.MustParseAddrPort("127.0.0.1:" + itoa(recvPort)),
		TTL:            255,
		AllowSources:   []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		ForwardQueries: true,
		MaxPayload:     1400,
		DedupeWindow:   time.Second,
	}
	p, err := New(opts, testRewriter(), quietLogger())
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		p.Run(ctx)
		close(done)
	}()

	client, err := net.Dial("udp4", "127.0.0.1:"+itoa(listenPort))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write(advertisement(t)); err != nil {
		t.Fatal(err)
	}

	recv.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	nRead, _, err := recv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no forwarded packet: %v", err)
	}
	out, err := dnswire.Parse(buf[:nRead])
	if err != nil {
		t.Fatalf("forwarded payload does not parse: %v", err)
	}

	var gotA []string
	for _, rr := range out.Additionals {
		switch d := rr.Data.(type) {
		case dnswire.A:
			gotA = append(gotA, d.IP.String())
		case dnswire.AAAA:
			t.Fatalf("internal AAAA was forwarded: %s", d.IP)
		}
	}
	if len(gotA) != 1 || gotA[0] != "192.168.1.10" {
		t.Fatalf("A records = %v, want [192.168.1.10]", gotA)
	}
	// PTR and SRV survive untouched.
	if out.Answers[0].Type != dnswire.TypePTR {
		t.Fatal("PTR record missing")
	}
	srv, ok := out.Answers[1].Data.(dnswire.SRV)
	if !ok || srv.Port != 631 || srv.Target.String() != "test-printer.local." {
		t.Fatalf("SRV = %+v", out.Answers[1].Data)
	}

	stats := p.StatsSnapshot()
	if stats["forwarded"] != 1 || stats["parse_error"] != 0 {
		t.Fatalf("stats = %v", stats)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not stop")
	}
}

func TestSourceFilterRejectsForeignPackets(t *testing.T) {
	listenPort := freePort(t)
	opts := Options{
		Listen:       "127.0.0.1:" + itoa(listenPort),
		TargetIface:  "lo",
		TargetIP:     netip.MustParseAddr("192.168.1.10"),
		ForwardMode:  "udp",
		Dest:         netip.MustParseAddrPort("224.0.0.251:5353"),
		TTL:          255,
		AllowSources: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")},
		MaxPayload:   1400,
		DedupeWindow: time.Second,
	}
	p, err := New(opts, testRewriter(), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx)

	client, err := net.Dial("udp4", "127.0.0.1:"+itoa(listenPort))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.Write(advertisement(t))
	time.Sleep(150 * time.Millisecond)

	stats := p.StatsSnapshot()
	if stats["received"] != 1 || stats["rejected"] != 1 || stats["forwarded"] != 0 {
		t.Fatalf("stats = %v", stats)
	}
}

// TestDryRunAnalysis checks the offline report used by --dry-run and inspect.
func TestDryRunAnalysis(t *testing.T) {
	opts := Options{
		TargetIface: "lo",
		TargetIP:    netip.MustParseAddr("192.168.1.10"),
		Dest:        netip.MustParseAddrPort("224.0.0.251:5353"),
		TTL:         255,
		MaxPayload:  1400,
		DryRun:      true,
	}
	a, err := Analyze(advertisement(t), netip.MustParseAddrPort("172.18.0.5:5353"), opts, testRewriter(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Raw) == string(a.Out) {
		t.Fatal("expected a different rewritten payload")
	}
	if len(a.Report.Changes) == 0 {
		t.Fatal("expected change records")
	}
	text := a.Text(true)
	for _, want := range []string{"--- raw payload", "--- rewritten payload", "192.168.1.10"} {
		if !contains(text, want) {
			t.Fatalf("report missing %q:\n%s", want, text)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [12]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
