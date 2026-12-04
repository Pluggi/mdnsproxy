package dnswire

import (
	"bytes"
	"net/netip"
	"testing"
)

func a(t *testing.T, s string) netip.Addr {
	t.Helper()
	ip, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("bad addr %q: %v", s, err)
	}
	return ip
}

func n(t *testing.T, s string) Name {
	t.Helper()
	name, err := ParseName(s)
	if err != nil {
		t.Fatalf("bad name %q: %v", s, err)
	}
	return name
}

// printerResponse models a typical mDNS response: a PTR, an SRV and a TXT in
// the answer section, with the target's A and AAAA records in the additional
// section.
func printerResponse(t *testing.T) *Message {
	t.Helper()
	instance := n(t, "Brother HL-2270DW._ipp._tcp.local")
	host := n(t, "printer.local")
	return &Message{
		Flags: FlagQR | FlagAA,
		Answers: []RR{
			{Name: n(t, "_ipp._tcp.local"), Type: TypePTR, Class: ClassINET, TTL: 4500,
				Data: PTR{Name: instance}},
			{Name: instance, Type: TypeSRV, Class: ClassINET | CacheFlush, TTL: 120,
				Data: SRV{Priority: 0, Weight: 0, Port: 631, Target: host}},
			{Name: instance, Type: TypeTXT, Class: ClassINET | CacheFlush, TTL: 4500,
				Data: TXT{Texts: [][]byte{[]byte("txtvers=1"), []byte("qtotal=1")}}},
		},
		Additionals: []RR{
			{Name: host, Type: TypeA, Class: ClassINET | CacheFlush, TTL: 120,
				Data: A{IP: a(t, "172.18.0.5")}},
			{Name: host, Type: TypeAAAA, Class: ClassINET | CacheFlush, TTL: 120,
				Data: AAAA{IP: a(t, "fe80::42:acff:fe12:5")}},
		},
	}
}

func TestParseHandBuiltCompressedMessage(t *testing.T) {
	// Two questions; the second one's name is a pointer to the first.
	var b []byte
	b = append(b, 0, 0, 0x84, 0x00, 0, 2, 0, 0, 0, 0, 0, 0)
	b = append(b, 1, 'a', 5, 'l', 'o', 'c', 'a', 'l', 0)
	b = append(b, 0, 1, 0, 1)
	ptrAt := len(b)
	b = append(b, 0xC0, 0x0C)
	b = append(b, 0, 1, 0, 1)

	m, err := Parse(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(m.Questions) != 2 {
		t.Fatalf("questions = %d", len(m.Questions))
	}
	if got := m.Questions[1].Name.String(); got != "a.local." {
		t.Fatalf("compressed name = %q", got)
	}
	if m.Questions[1].Name.Key() != m.Questions[0].Name.Key() {
		t.Fatal("pointer did not resolve to the same name")
	}
	if m.Trailing != 0 {
		t.Fatalf("trailing = %d", m.Trailing)
	}
	_ = ptrAt
}

func TestPointerLoopRejected(t *testing.T) {
	b := []byte{0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	b = append(b, 0xC0, 0x0C) // points at itself
	b = append(b, 0, 1, 0, 1)
	if _, err := Parse(b); err == nil {
		t.Fatal("expected an error for a self-referential pointer")
	}
}

func TestRoundTrip(t *testing.T) {
	m := printerResponse(t)
	wire, err := m.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.Contains(wire, []byte{0xC0}) {
		t.Fatal("expected at least one compression pointer in the encoded message")
	}
	back, err := Parse(wire)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got, want := len(back.Answers), 3; got != want {
		t.Fatalf("answers = %d, want %d", got, want)
	}
	if got, want := Describe(back.Answers[1]), Describe(m.Answers[1]); got != want {
		t.Fatalf("srv record changed:\n got %q\nwant %q", got, want)
	}
	if got, want := Describe(back.Additionals[0]), Describe(m.Additionals[0]); got != want {
		t.Fatalf("A record changed:\n got %q\nwant %q", got, want)
	}
	if back.Additionals[0].Class&CacheFlush == 0 {
		t.Fatal("cache-flush bit lost")
	}
}

func TestRewriteAddressesAndAAAA(t *testing.T) {
	host := n(t, "printer.local")
	m := printerResponse(t)
	rw := &Rewriter{
		Rules:       []Rule{{Prefix: netip.MustParsePrefix("172.16.0.0/12"), To: netip.Addr{}}},
		AutoAddr:    a(t, "192.168.1.10"),
		Synthesize:  true,
		StripDNSSEC: true,
		AAAAMode:    AAAADropInternal,
		Hosts:       NewHostCache(),
	}
	rep := rw.Apply(m)
	if !rep.Changed {
		t.Fatal("expected changes")
	}
	if got := m.Additionals[0].Data.(A).IP; got != a(t, "192.168.1.10") {
		t.Fatalf("A = %s", got)
	}
	for _, rr := range m.Additionals {
		if rr.Type == TypeAAAA {
			t.Fatal("internal AAAA should have been dropped")
		}
	}
	// The SRV target's address is already present in this message, so no
	// synthetic record is needed.
	for _, rr := range m.Additionals {
		if rr.Type == TypeA && !rr.Name.Equal(host) {
			t.Fatalf("unexpected synthetic record for %s", rr.Name)
		}
	}
	if len(rep.Changes) != 1 {
		t.Fatalf("changes = %v", rep.Changes)
	}
	// TTL and cache-flush semantics survive the rewrite.
	if m.Additionals[0].TTL != 120 || !m.Additionals[0].CacheFlushSet() {
		t.Fatal("TTL/class not preserved")
	}
}

func TestRewriteLeavesPublicAddressesAlone(t *testing.T) {
	host := n(t, "nas.local")
	m := &Message{
		Flags: FlagQR,
		Answers: []RR{{Name: host, Type: TypeA, Class: ClassINET, TTL: 120,
			Data: A{IP: a(t, "203.0.113.9")}}},
	}
	rw := &Rewriter{
		Rules:    []Rule{{Prefix: netip.MustParsePrefix("172.16.0.0/12")}},
		AutoAddr: a(t, "192.168.1.10"),
		AAAAMode: AAAADropInternal,
		Hosts:    NewHostCache(),
	}
	rep := rw.Apply(m)
	if rep.Changed {
		t.Fatalf("unexpected change: %v", rep.Changes)
	}
	if got := m.Answers[0].Data.(A).IP; got != a(t, "203.0.113.9") {
		t.Fatalf("address changed to %s", got)
	}
}

func TestSynthesizeAFromCache(t *testing.T) {
	host := n(t, "printer.local")
	instance := n(t, "Printer._ipp._tcp.local")
	cache := NewHostCache()
	cache.Put(host, a(t, "192.168.1.10"), 120)

	m := &Message{
		Flags: FlagQR,
		Answers: []RR{{Name: instance, Type: TypeSRV, Class: ClassINET, TTL: 120,
			Data: SRV{Port: 631, Target: host}}},
	}
	rw := &Rewriter{
		Rules:      []Rule{{Prefix: netip.MustParsePrefix("172.16.0.0/12")}},
		AutoAddr:   a(t, "192.168.1.10"),
		Synthesize: true,
		AAAAMode:   AAAADropInternal,
		Hosts:      cache,
	}
	rep := rw.Apply(m)
	if len(m.Additionals) != 1 {
		t.Fatalf("additionals = %d, want 1", len(m.Additionals))
	}
	rr := m.Additionals[0]
	if rr.Type != TypeA || !rr.Name.Equal(host) {
		t.Fatalf("synthesised %s %s", rr.Name, TypeString(rr.Type))
	}
	if got := rr.Data.(A).IP; got != a(t, "192.168.1.10") {
		t.Fatalf("synthetic A = %s", got)
	}
	if !rr.CacheFlushSet() {
		t.Fatal("synthetic record should set cache-flush")
	}
	if len(rep.Changes) != 1 {
		t.Fatalf("changes = %v", rep.Changes)
	}

	// A second call must not duplicate the record: it is now cached.
	rep2 := rw.Apply(m)
	if len(m.Additionals) != 1 {
		t.Fatalf("additionals after second pass = %d", len(m.Additionals))
	}
	_ = rep2
}

func TestSRVAlias(t *testing.T) {
	host := n(t, "printer.local")
	newHost := n(t, "printer.lan.local")
	instance := n(t, "Printer._ipp._tcp.local")
	m := &Message{
		Flags: FlagQR,
		Answers: []RR{{Name: instance, Type: TypeSRV, Class: ClassINET, TTL: 120,
			Data: SRV{Port: 631, Target: host}}},
	}
	rw := &Rewriter{
		Rules:      []Rule{{Prefix: netip.MustParsePrefix("172.16.0.0/12")}},
		AutoAddr:   a(t, "192.168.1.10"),
		SRVAliases: map[string]string{host.Key(): newHost.String()},
		Synthesize: true,
		AAAAMode:   AAAADropInternal,
		Hosts:      NewHostCache(),
	}
	rw.Apply(m)
	if got := m.Answers[0].Data.(SRV).Target; !got.Equal(newHost) {
		t.Fatalf("srv target = %s", got)
	}
	if len(m.Additionals) != 1 || !m.Additionals[0].Name.Equal(newHost) {
		t.Fatalf("expected a synthetic A for the aliased target, got %v", m.Additionals)
	}
	if got := m.Additionals[0].Data.(A).IP; got != a(t, "192.168.1.10") {
		t.Fatalf("synthetic A = %s", got)
	}
}

func TestDNSSECStrippedOnlyWhenChanged(t *testing.T) {
	host := n(t, "printer.local")
	sig := RR{Name: host, Type: TypeRRSIG, Class: ClassINET, TTL: 120,
		Data: RRSIG{TypeCovered: TypeA, Algorithm: 8, Signer: n(t, "local"), Signature: []byte{1, 2, 3}}}

	// Unchanged message: signature kept.
	m := &Message{Flags: FlagQR, Answers: []RR{sig}}
	rw := &Rewriter{
		Rules:       []Rule{{Prefix: netip.MustParsePrefix("172.16.0.0/12")}},
		AutoAddr:    a(t, "192.168.1.10"),
		StripDNSSEC: true,
		AAAAMode:    AAAADropInternal,
		Hosts:       NewHostCache(),
	}
	rw.Apply(m)
	if len(m.Answers) != 1 {
		t.Fatal("RRSIG should be kept when nothing was rewritten")
	}

	// Rewritten message: signature removed.
	m2 := &Message{Flags: FlagQR, Answers: []RR{
		{Name: host, Type: TypeA, Class: ClassINET, TTL: 120, Data: A{IP: a(t, "172.18.0.5")}},
		sig,
	}}
	rep := rw.Apply(m2)
	if len(m2.Answers) != 1 || m2.Answers[0].Type != TypeA {
		t.Fatalf("answers = %+v", m2.Answers)
	}
	if len(rep.Dropped) == 0 {
		t.Fatal("expected a drop entry")
	}
}

func TestDedupeIdenticalRecords(t *testing.T) {
	host := n(t, "a.local")
	m := &Message{Flags: FlagQR, Answers: []RR{
		{Name: host, Type: TypeA, Class: ClassINET, TTL: 120, Data: A{IP: a(t, "172.18.0.5")}},
		{Name: host, Type: TypeA, Class: ClassINET, TTL: 120, Data: A{IP: a(t, "172.18.0.6")}},
	}}
	rw := &Rewriter{
		Rules:    []Rule{{Prefix: netip.MustParsePrefix("172.16.0.0/12")}},
		AutoAddr: a(t, "192.168.1.10"),
		AAAAMode: AAAADropInternal,
		Hosts:    NewHostCache(),
	}
	rw.Apply(m)
	if len(m.Answers) != 1 {
		t.Fatalf("answers = %d, want 1 after dedupe", len(m.Answers))
	}
}

func TestNamesWithDotsAndEscapes(t *testing.T) {
	nm := n(t, `Living\.Room._airplay._tcp.local`)
	if len(nm.Labels) != 4 {
		t.Fatalf("labels = %d (%v)", len(nm.Labels), nm.Labels)
	}
	if nm.Labels[0] != "Living.Room" {
		t.Fatalf("first label = %q", nm.Labels[0])
	}
	if got := nm.String(); got != `Living\.Room._airplay._tcp.local.` {
		t.Fatalf("round trip = %q", got)
	}
}

func TestOversizedMessageRejected(t *testing.T) {
	m := &Message{Flags: FlagQR}
	big := make([]byte, 300)
	for i := range big {
		big[i] = byte('a')
	}
	m.Answers = []RR{{Name: n(t, "x.local"), Type: TypeTXT, Class: ClassINET, TTL: 1, Data: TXT{Texts: [][]byte{big}}}}
	if _, err := m.Encode(); err == nil {
		t.Fatal("expected an error for a TXT segment longer than 255 bytes")
	}
}

func TestSRVPortMap(t *testing.T) {
	host := n(t, "printer.local")
	instance := n(t, "Printer._ipp._tcp.local")
	m := &Message{
		Flags: FlagQR,
		Answers: []RR{{Name: instance, Type: TypeSRV, Class: ClassINET, TTL: 120,
			Data: SRV{Port: 631, Target: host}}},
		Additionals: []RR{{Name: host, Type: TypeA, Class: ClassINET, TTL: 120,
			Data: A{IP: a(t, "172.18.0.5")}}},
	}
	rw := &Rewriter{
		Rules:      []Rule{{Prefix: netip.MustParsePrefix("172.16.0.0/12")}},
		AutoAddr:   a(t, "192.168.1.10"),
		SRVPortMap: map[uint16]uint16{631: 1631},
		Synthesize: true,
		AAAAMode:   AAAADropInternal,
		Hosts:      NewHostCache(),
	}
	rw.Apply(m)
	if got := m.Answers[0].Data.(SRV).Port; got != 1631 {
		t.Fatalf("port = %d, want 1631", got)
	}
}
