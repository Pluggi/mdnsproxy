// Package dnswire implements the subset of the DNS wire format that mDNS
// responders actually emit: names with compression, questions, and the record
// types that carry addressing information (A, AAAA, SRV, PTR, TXT, ...).
//
// It is deliberately self-contained: no external dependencies, no cgo.
package dnswire

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Record types.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeNAPTR uint16 = 35
	TypeDNAME uint16 = 39
	TypeOPT   uint16 = 41
	TypeRRSIG uint16 = 46
	TypeNSEC  uint16 = 47
	TypeNSEC3 uint16 = 50
	TypeANY   uint16 = 255
)

// Classes and class-bit flags.
const (
	ClassINET uint16 = 1

	// CacheFlush is the top bit of the class field on resource records:
	// RFC 6762 section 10.2.
	CacheFlush uint16 = 0x8000
	// UnicastResponse is the top bit of the class field on questions (QU).
	UnicastResponse uint16 = 0x8000
)

// Header flag bits.
const (
	FlagQR uint16 = 1 << 15
	FlagAA uint16 = 1 << 10
	FlagTC uint16 = 1 << 9
	FlagRD uint16 = 1 << 8
	FlagRA uint16 = 1 << 7
)

var (
	ErrTruncated  = errors.New("dnswire: truncated message")
	ErrBadName    = errors.New("dnswire: malformed name")
	ErrBadPointer = errors.New("dnswire: compression pointer loop")
	ErrTooMany    = errors.New("dnswire: implausible record count")
	ErrBadRData   = errors.New("dnswire: malformed rdata")
	ErrTooLarge   = errors.New("dnswire: message exceeds 65535 bytes")
)

// TypeString renders a record type in the usual presentation form.
func TypeString(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeNAPTR:
		return "NAPTR"
	case TypeDNAME:
		return "DNAME"
	case TypeOPT:
		return "OPT"
	case TypeRRSIG:
		return "RRSIG"
	case TypeNSEC:
		return "NSEC"
	case TypeNSEC3:
		return "NSEC3"
	case TypeANY:
		return "ANY"
	}
	return fmt.Sprintf("TYPE%d", t)
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

// Name is a DNS name held as a sequence of labels. Keeping labels separate
// (rather than a dotted string) matters: mDNS service instance labels may
// legitimately contain dots, e.g. "Living.Room._airplay._tcp.local." has
// four labels, not five.
type Name struct {
	Labels []string
}

// Root is the DNS root name (zero labels).
var Root = Name{}

// ParseName reads the escaped presentation form used on the command line.
// A dot separates labels; "\." is a literal dot inside a label and "\\" a
// literal backslash. A trailing dot is accepted and ignored.
func ParseName(s string) (Name, error) {
	if s == "" || s == "." {
		return Root, nil
	}
	var labels []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			cur.WriteByte(c)
			escaped = false
		case c == '\\':
			escaped = true
		case c == '.':
			labels = append(labels, cur.String())
			cur.Reset()
		default:
			if c < 0x20 || c > 0x7e {
				return Name{}, fmt.Errorf("%w: non-ASCII byte in %q", ErrBadName, s)
			}
			cur.WriteByte(c)
		}
	}
	if escaped {
		return Name{}, fmt.Errorf("%w: trailing backslash in %q", ErrBadName, s)
	}
	if cur.Len() > 0 {
		labels = append(labels, cur.String())
	}
	for _, l := range labels {
		if l == "" {
			return Name{}, fmt.Errorf("%w: empty label in %q", ErrBadName, s)
		}
		if len(l) > 63 {
			return Name{}, fmt.Errorf("%w: label longer than 63 bytes in %q", ErrBadName, s)
		}
	}
	return Name{Labels: labels}, nil
}

// MustParseName is ParseName for configuration values that were validated at
// startup.
func MustParseName(s string) Name {
	n, err := ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

// Key returns a canonical, case-folded key suitable for map lookups and for
// name compression. DNS comparison is case-insensitive (RFC 1035 2.3.3).
func (n Name) Key() string {
	if len(n.Labels) == 0 {
		return ""
	}
	var b strings.Builder
	for i, l := range n.Labels {
		if i > 0 {
			b.WriteByte(0)
		}
		b.WriteString(strings.ToLower(l))
	}
	return b.String()
}

// String renders the escaped presentation form, with a trailing dot.
func (n Name) String() string {
	if len(n.Labels) == 0 {
		return "."
	}
	var b strings.Builder
	for _, l := range n.Labels {
		for i := 0; i < len(l); i++ {
			if l[i] == '.' || l[i] == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(l[i])
		}
		b.WriteByte('.')
	}
	return b.String()
}

// Equal compares two names case-insensitively.
func (n Name) Equal(o Name) bool { return n.Key() == o.Key() }

// IsRoot reports whether the name has no labels.
func (n Name) IsRoot() bool { return len(n.Labels) == 0 }

// Parent drops the first label. It returns false for the root name.
func (n Name) Parent() (Name, bool) {
	if len(n.Labels) == 0 {
		return Root, false
	}
	return Name{Labels: n.Labels[1:]}, true
}

// ---------------------------------------------------------------------------
// Message model
// ---------------------------------------------------------------------------

// Question is a single entry in the question section.
type Question struct {
	Name  Name
	Type  uint16
	Class uint16 // includes the QU bit for mDNS
}

// RR is a resource record. Data holds one of the typed rdata structs below;
// unrecognised types are preserved verbatim in Raw.
type RR struct {
	Name  Name
	Type  uint16
	Class uint16 // includes the cache-flush bit
	TTL   uint32
	Data  any
}

// CacheFlushSet reports whether the record asks receivers to flush the RRset.
func (rr RR) CacheFlushSet() bool { return rr.Class&CacheFlush != 0 }

// SetCacheFlush sets or clears the cache-flush bit, preserving the class.
func (rr *RR) SetCacheFlush(on bool) {
	rr.Class &^= CacheFlush
	if on {
		rr.Class |= CacheFlush
	}
}

// Typed rdata.
type (
	A    struct{ IP netip.Addr }
	AAAA struct{ IP netip.Addr }
	SRV  struct {
		Priority uint16
		Weight   uint16
		Port     uint16
		Target   Name
	}
	PTR   struct{ Name Name }
	NS    struct{ Name Name }
	CNAME struct{ Name Name }
	DNAME struct{ Name Name }
	MX    struct {
		Preference uint16
		Host       Name
	}
	TXT struct{ Texts [][]byte }
	SOA struct {
		MName, RName                            Name
		Serial, Refresh, Retry, Expire, Minimum uint32
	}
	OPT struct {
		Options []byte
	}
	NSEC struct {
		Next  Name
		Types []uint16
	}
	RRSIG struct {
		TypeCovered           uint16
		Algorithm, Labels     uint8
		OrigTTL               uint32
		Expiration, Inception uint32
		KeyTag                uint16
		Signer                Name
		Signature             []byte
	}
	// Raw keeps rdata we do not interpret, byte for byte.
	Raw struct{ Bytes []byte }
)

// Message is a parsed DNS/mDNS message.
type Message struct {
	ID          uint16
	Flags       uint16
	Questions   []Question
	Answers     []RR
	Authorities []RR
	Additionals []RR

	// Trailing counts bytes present after the last record. mDNS messages
	// should not have any; it is recorded rather than rejected.
	Trailing int
}

func (m *Message) QR() bool        { return m.Flags&FlagQR != 0 }
func (m *Message) Opcode() int     { return int(m.Flags>>11) & 0xF }
func (m *Message) RCode() int      { return int(m.Flags & 0xF) }
func (m *Message) Truncated() bool { return m.Flags&FlagTC != 0 }

// Describe renders an RR in a dig-like one-line form.
func Describe(rr RR) string {
	owner := rr.Name.String()
	class := rr.Class &^ CacheFlush
	cls := "IN"
	if class != ClassINET {
		cls = fmt.Sprintf("CLASS%d", class)
	}
	if rr.Class&CacheFlush != 0 {
		cls += "|flush"
	}
	var body string
	switch d := rr.Data.(type) {
	case A:
		body = d.IP.String()
	case AAAA:
		body = d.IP.String()
	case SRV:
		body = fmt.Sprintf("%d %d %d %s", d.Priority, d.Weight, d.Port, d.Target.String())
	case PTR:
		body = d.Name.String()
	case NS:
		body = d.Name.String()
	case CNAME:
		body = d.Name.String()
	case DNAME:
		body = d.Name.String()
	case MX:
		body = fmt.Sprintf("%d %s", d.Preference, d.Host.String())
	case TXT:
		parts := make([]string, 0, len(d.Texts))
		for _, t := range d.Texts {
			parts = append(parts, fmt.Sprintf("%q", string(t)))
		}
		body = strings.Join(parts, " ")
	case SOA:
		body = fmt.Sprintf("%s %s %d %d %d %d %d", d.MName, d.RName, d.Serial, d.Refresh, d.Retry, d.Expire, d.Minimum)
	case OPT:
		body = fmt.Sprintf("udp=%d options=%dB", class, len(d.Options))
	case NSEC:
		ts := make([]string, len(d.Types))
		for i, t := range d.Types {
			ts[i] = TypeString(t)
		}
		body = d.Next.String() + " " + strings.Join(ts, " ")
	case RRSIG:
		body = fmt.Sprintf("%s alg=%d signer=%s", TypeString(d.TypeCovered), d.Algorithm, d.Signer)
	case Raw:
		body = fmt.Sprintf("%dB raw", len(d.Bytes))
	default:
		body = fmt.Sprintf("%v", d)
	}
	return fmt.Sprintf("%-45s %6d %-10s %-6s %s",
		owner, rr.TTL, cls, TypeString(rr.Type), body)
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

type parser struct {
	msg []byte
	off int
}

func be16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }
func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// Parse decodes a DNS message. Compression pointers are resolved against the
// whole message, and pointers must point strictly backwards, which is the
// standard defence against decompression loops.
func Parse(b []byte) (*Message, error) {
	if len(b) < 12 {
		return nil, ErrTruncated
	}
	m := &Message{ID: be16(b), Flags: be16(b[2:])}
	qd := int(be16(b[4:]))
	an := int(be16(b[6:]))
	ns := int(be16(b[8:]))
	ar := int(be16(b[10:]))
	if qd+an+ns+ar > 8192 {
		return nil, ErrTooMany
	}
	p := &parser{msg: b, off: 12}
	for i := 0; i < qd; i++ {
		q, err := p.question()
		if err != nil {
			return nil, fmt.Errorf("question %d: %w", i, err)
		}
		m.Questions = append(m.Questions, q)
	}
	for i := 0; i < an; i++ {
		rr, err := p.rr()
		if err != nil {
			return nil, fmt.Errorf("answer %d: %w", i, err)
		}
		m.Answers = append(m.Answers, rr)
	}
	for i := 0; i < ns; i++ {
		rr, err := p.rr()
		if err != nil {
			return nil, fmt.Errorf("authority %d: %w", i, err)
		}
		m.Authorities = append(m.Authorities, rr)
	}
	for i := 0; i < ar; i++ {
		rr, err := p.rr()
		if err != nil {
			return nil, fmt.Errorf("additional %d: %w", i, err)
		}
		m.Additionals = append(m.Additionals, rr)
	}
	m.Trailing = len(b) - p.off
	return m, nil
}

func (p *parser) question() (Question, error) {
	name, err := p.name()
	if err != nil {
		return Question{}, err
	}
	if p.off+4 > len(p.msg) {
		return Question{}, ErrTruncated
	}
	q := Question{Name: name, Type: be16(p.msg[p.off:]), Class: be16(p.msg[p.off+2:])}
	p.off += 4
	return q, nil
}

func (p *parser) rr() (RR, error) {
	name, err := p.name()
	if err != nil {
		return RR{}, err
	}
	if p.off+10 > len(p.msg) {
		return RR{}, ErrTruncated
	}
	rr := RR{
		Name:  name,
		Type:  be16(p.msg[p.off:]),
		Class: be16(p.msg[p.off+2:]),
		TTL:   be32(p.msg[p.off+4:]),
	}
	rdlen := int(be16(p.msg[p.off+8:]))
	p.off += 10
	if p.off+rdlen > len(p.msg) {
		return RR{}, ErrTruncated
	}
	end := p.off + rdlen
	data, err := p.rdata(rr.Type, end)
	if err != nil {
		return RR{}, fmt.Errorf("%s %s: %w", TypeString(rr.Type), name, err)
	}
	rr.Data = data
	p.off = end
	return rr, nil
}

// name decodes a possibly-compressed name at p.off and advances p.off past the
// bytes consumed in the current record.
func (p *parser) name() (Name, error) {
	var labels []string
	off := p.off
	jumps := 0
	afterJump := false
	total := 0
	for {
		if off >= len(p.msg) {
			return Name{}, ErrTruncated
		}
		l := int(p.msg[off])
		switch {
		case l == 0:
			off++
			if !afterJump {
				p.off = off
			}
			return Name{Labels: labels}, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(p.msg) {
				return Name{}, ErrTruncated
			}
			ptr := int(p.msg[off]&0x3F)<<8 | int(p.msg[off+1])
			if !afterJump {
				p.off = off + 2
				afterJump = true
			}
			if ptr >= off {
				return Name{}, ErrBadPointer
			}
			jumps++
			if jumps > 64 {
				return Name{}, ErrBadPointer
			}
			off = ptr
		case l&0xC0 != 0:
			return Name{}, ErrBadName
		default:
			if off+1+l > len(p.msg) {
				return Name{}, ErrTruncated
			}
			labels = append(labels, string(p.msg[off+1:off+1+l]))
			total += l + 1
			if total > 255 {
				return Name{}, ErrBadName
			}
			off += 1 + l
			if !afterJump {
				p.off = off
			}
		}
	}
}

func (p *parser) rdata(t uint16, end int) (any, error) {
	avail := end - p.off
	switch t {
	case TypeA:
		if avail != 4 {
			return nil, fmt.Errorf("%w: A rdata is %d bytes", ErrBadRData, avail)
		}
		var a [4]byte
		copy(a[:], p.msg[p.off:])
		return A{IP: netip.AddrFrom4(a)}, nil

	case TypeAAAA:
		if avail != 16 {
			return nil, fmt.Errorf("%w: AAAA rdata is %d bytes", ErrBadRData, avail)
		}
		var a [16]byte
		copy(a[:], p.msg[p.off:])
		return AAAA{IP: netip.AddrFrom16(a)}, nil

	case TypeSRV:
		if avail < 7 {
			return nil, ErrTruncated
		}
		d := SRV{
			Priority: be16(p.msg[p.off:]),
			Weight:   be16(p.msg[p.off+2:]),
			Port:     be16(p.msg[p.off+4:]),
		}
		p.off += 6
		target, err := p.name()
		if err != nil {
			return nil, err
		}
		d.Target = target
		return d, nil

	case TypePTR, TypeNS, TypeCNAME, TypeDNAME:
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		switch t {
		case TypePTR:
			return PTR{Name: n}, nil
		case TypeNS:
			return NS{Name: n}, nil
		case TypeCNAME:
			return CNAME{Name: n}, nil
		default:
			return DNAME{Name: n}, nil
		}

	case TypeMX:
		if avail < 3 {
			return nil, ErrTruncated
		}
		pref := be16(p.msg[p.off:])
		p.off += 2
		h, err := p.name()
		if err != nil {
			return nil, err
		}
		return MX{Preference: pref, Host: h}, nil

	case TypeSOA:
		mname, err := p.name()
		if err != nil {
			return nil, err
		}
		rname, err := p.name()
		if err != nil {
			return nil, err
		}
		if p.off+20 > end {
			return nil, ErrTruncated
		}
		d := SOA{
			MName: mname, RName: rname,
			Serial:  be32(p.msg[p.off:]),
			Refresh: be32(p.msg[p.off+4:]),
			Retry:   be32(p.msg[p.off+8:]),
			Expire:  be32(p.msg[p.off+12:]),
			Minimum: be32(p.msg[p.off+16:]),
		}
		p.off += 20
		return d, nil

	case TypeTXT:
		var segs [][]byte
		off := p.off
		for off < end {
			l := int(p.msg[off])
			off++
			if off+l > end {
				return nil, ErrBadRData
			}
			seg := make([]byte, l)
			copy(seg, p.msg[off:off+l])
			segs = append(segs, seg)
			off += l
		}
		return TXT{Texts: segs}, nil

	case TypeOPT:
		raw := make([]byte, avail)
		copy(raw, p.msg[p.off:])
		return OPT{Options: raw}, nil

	case TypeNSEC:
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		types, err := decodeBitmap(p.msg[p.off:end])
		if err != nil {
			return nil, err
		}
		return NSEC{Next: n, Types: types}, nil

	case TypeRRSIG:
		if avail < 18 {
			return nil, ErrTruncated
		}
		d := RRSIG{
			TypeCovered: be16(p.msg[p.off:]),
			Algorithm:   p.msg[p.off+2],
			Labels:      p.msg[p.off+3],
			OrigTTL:     be32(p.msg[p.off+4:]),
			Expiration:  be32(p.msg[p.off+8:]),
			Inception:   be32(p.msg[p.off+12:]),
			KeyTag:      be16(p.msg[p.off+16:]),
		}
		p.off += 18
		signer, err := p.name()
		if err != nil {
			return nil, err
		}
		d.Signer = signer
		if p.off > end {
			return nil, ErrBadRData
		}
		sig := make([]byte, end-p.off)
		copy(sig, p.msg[p.off:end])
		d.Signature = sig
		return d, nil
	}

	// Unknown rdata is copied verbatim. This is only safe when it contains no
	// compression pointers, which is the case for every type mDNS responders
	// commonly emit.
	raw := make([]byte, avail)
	copy(raw, p.msg[p.off:])
	return Raw{Bytes: raw}, nil
}

func decodeBitmap(b []byte) ([]uint16, error) {
	var out []uint16
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, ErrBadRData
		}
		window := int(b[0])
		length := int(b[1])
		b = b[2:]
		if length == 0 || length > 32 || len(b) < length {
			return nil, ErrBadRData
		}
		for i := 0; i < length; i++ {
			for bit := 0; bit < 8; bit++ {
				if b[i]&(0x80>>bit) != 0 {
					out = append(out, uint16(window*256+i*8+bit))
				}
			}
		}
		b = b[length:]
	}
	return out, nil
}

func encodeBitmap(types []uint16) []byte {
	if len(types) == 0 {
		return nil
	}
	var out []byte
	seen := map[uint16]bool{}
	for _, t := range types {
		if seen[t] {
			continue
		}
		seen[t] = true
		window := int(t / 256)
		// Windows must appear in ascending order; types are few enough to
		// rebuild the whole bitmap each time.
		idx := -1
		for i := 0; i+1 < len(out); i += 2 {
			if int(out[i]) == window {
				idx = i
				break
			}
		}
		if idx < 0 {
			// Only append if this window is greater than the last one.
			if len(out) >= 2 && int(out[len(out)-2]) > window {
				continue
			}
			out = append(out, byte(window), 0)
			idx = len(out) - 2
		}
		bit := int(t % 256)
		byteOff := bit / 8
		for len(out) < idx+2+byteOff+1 {
			out = append(out, 0)
		}
		if out[idx+1] < byte(byteOff+1) {
			out[idx+1] = byte(byteOff + 1)
		}
		out[idx+2+byteOff] |= 0x80 >> (bit % 8)
	}
	return out
}
