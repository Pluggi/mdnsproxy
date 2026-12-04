package dnswire

import (
	"fmt"
	"net/netip"
)

// encoder writes a message and maintains the compression dictionary.
type encoder struct {
	buf  []byte
	dict map[string]int
}

func put16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}

func put32(b []byte, v uint32) {
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}

// Encode serialises the message with name compression. It recomputes the
// section counts from the slices, so callers may add or remove records freely.
func (m *Message) Encode() ([]byte, error) {
	e := &encoder{dict: make(map[string]int, 32)}
	e.buf = make([]byte, 12)
	put16(e.buf[0:], m.ID)
	put16(e.buf[2:], m.Flags)
	put16(e.buf[4:], uint16(len(m.Questions)))
	put16(e.buf[6:], uint16(len(m.Answers)))
	put16(e.buf[8:], uint16(len(m.Authorities)))
	put16(e.buf[10:], uint16(len(m.Additionals)))

	for _, q := range m.Questions {
		if err := e.name(q.Name); err != nil {
			return nil, err
		}
		e.buf = append(e.buf, 0, 0, 0, 0)
		put16(e.buf[len(e.buf)-4:], q.Type)
		put16(e.buf[len(e.buf)-2:], q.Class)
	}
	for _, sec := range [][]RR{m.Answers, m.Authorities, m.Additionals} {
		for _, rr := range sec {
			if err := e.rr(rr); err != nil {
				return nil, err
			}
		}
	}
	if len(e.buf) > 65535 {
		return nil, ErrTooLarge
	}
	return e.buf, nil
}

func (e *encoder) name(n Name) error {
	if len(n.Labels) == 0 {
		e.buf = append(e.buf, 0)
		return nil
	}
	for i := range n.Labels {
		suffix := Name{Labels: n.Labels[i:]}
		key := suffix.Key()
		if off, ok := e.dict[key]; ok && off < 0x4000 {
			e.buf = append(e.buf, byte(0xC0|off>>8), byte(off))
			return nil
		}
		if len(e.buf) < 0x4000 && key != "" {
			e.dict[key] = len(e.buf)
		}
		l := n.Labels[i]
		if len(l) == 0 || len(l) > 63 {
			return fmt.Errorf("%w: label %q", ErrBadName, l)
		}
		e.buf = append(e.buf, byte(len(l)))
		e.buf = append(e.buf, l...)
	}
	e.buf = append(e.buf, 0)
	return nil
}

func (e *encoder) rr(rr RR) error {
	if err := e.name(rr.Name); err != nil {
		return err
	}
	e.buf = append(e.buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	hdr := len(e.buf) - 10
	put16(e.buf[hdr:], rr.Type)
	put16(e.buf[hdr+2:], rr.Class)
	put32(e.buf[hdr+4:], rr.TTL)

	rdataStart := len(e.buf)
	if err := e.rdata(rr); err != nil {
		return fmt.Errorf("%s %s: %w", TypeString(rr.Type), rr.Name, err)
	}
	rdlen := len(e.buf) - rdataStart
	if rdlen > 65535 {
		return ErrTooLarge
	}
	put16(e.buf[hdr+8:], uint16(rdlen))
	return nil
}

func (e *encoder) rdata(rr RR) error {
	switch d := rr.Data.(type) {
	case A:
		if !d.IP.Is4() {
			return fmt.Errorf("%w: not an IPv4 address: %s", ErrBadRData, d.IP)
		}
		b := d.IP.As4()
		e.buf = append(e.buf, b[:]...)

	case AAAA:
		if !d.IP.Is6() || d.IP.Is4In6() {
			return fmt.Errorf("%w: not an IPv6 address: %s", ErrBadRData, d.IP)
		}
		b := d.IP.As16()
		e.buf = append(e.buf, b[:]...)

	case SRV:
		var b [6]byte
		put16(b[0:], d.Priority)
		put16(b[2:], d.Weight)
		put16(b[4:], d.Port)
		e.buf = append(e.buf, b[:]...)
		return e.name(d.Target)

	case PTR:
		return e.name(d.Name)
	case NS:
		return e.name(d.Name)
	case CNAME:
		return e.name(d.Name)
	case DNAME:
		return e.name(d.Name)

	case MX:
		e.buf = append(e.buf, byte(d.Preference>>8), byte(d.Preference))
		return e.name(d.Host)

	case SOA:
		if err := e.name(d.MName); err != nil {
			return err
		}
		if err := e.name(d.RName); err != nil {
			return err
		}
		var b [20]byte
		put32(b[0:], d.Serial)
		put32(b[4:], d.Refresh)
		put32(b[8:], d.Retry)
		put32(b[12:], d.Expire)
		put32(b[16:], d.Minimum)
		e.buf = append(e.buf, b[:]...)

	case TXT:
		if len(d.Texts) == 0 {
			e.buf = append(e.buf, 0)
			return nil
		}
		for _, t := range d.Texts {
			if len(t) > 255 {
				return fmt.Errorf("%w: TXT segment too long", ErrBadRData)
			}
			e.buf = append(e.buf, byte(len(t)))
			e.buf = append(e.buf, t...)
		}

	case OPT:
		e.buf = append(e.buf, d.Options...)

	case NSEC:
		if err := e.name(d.Next); err != nil {
			return err
		}
		e.buf = append(e.buf, encodeBitmap(d.Types)...)

	case RRSIG:
		var b [18]byte
		put16(b[0:], d.TypeCovered)
		b[2] = d.Algorithm
		b[3] = d.Labels
		put32(b[4:], d.OrigTTL)
		put32(b[8:], d.Expiration)
		put32(b[12:], d.Inception)
		put16(b[16:], d.KeyTag)
		e.buf = append(e.buf, b[:]...)
		if err := e.name(d.Signer); err != nil {
			return err
		}
		e.buf = append(e.buf, d.Signature...)

	case Raw:
		e.buf = append(e.buf, d.Bytes...)

	default:
		return fmt.Errorf("%w: unsupported rdata %T", ErrBadRData, rr.Data)
	}
	return nil
}

// RDataKey returns a stable string used to de-duplicate identical records
// after rewriting (several containers can map onto the same gateway address).
func RDataKey(rr RR) string {
	switch d := rr.Data.(type) {
	case A:
		return d.IP.String()
	case AAAA:
		return d.IP.String()
	case SRV:
		return fmt.Sprintf("%d/%d/%d/%s", d.Priority, d.Weight, d.Port, d.Target.Key())
	case PTR:
		return d.Name.Key()
	case NS:
		return d.Name.Key()
	case CNAME:
		return d.Name.Key()
	case DNAME:
		return d.Name.Key()
	case MX:
		return fmt.Sprintf("%d/%s", d.Preference, d.Host.Key())
	case TXT:
		s := ""
		for _, t := range d.Texts {
			s += string(t) + "\x00"
		}
		return s
	case Raw:
		return string(d.Bytes)
	case OPT:
		return string(d.Options)
	case netip.Addr:
		return d.String()
	}
	return fmt.Sprintf("%v", rr.Data)
}
