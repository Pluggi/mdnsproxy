package dnswire

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Rule maps container addresses inside Prefix onto a single address, usually
// the Docker host's LAN address. An invalid To means "use the auto address"
// (the configured target interface address).
type Rule struct {
	Prefix netip.Prefix
	To     netip.Addr
}

// ParseRules parses "CIDR=auto", "CIDR=1.2.3.4" or bare "CIDR" (auto).
func ParseRules(specs []string) ([]Rule, error) {
	var out []Rule
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		left, right, hasTo := strings.Cut(spec, "=")
		pfx, err := netip.ParsePrefix(strings.TrimSpace(left))
		if err != nil {
			return nil, fmt.Errorf("rewrite rule %q: %w", spec, err)
		}
		rule := Rule{Prefix: pfx.Masked()}
		if hasTo {
			to := strings.TrimSpace(right)
			if to != "" && to != "auto" {
				a, err := netip.ParseAddr(to)
				if err != nil {
					return nil, fmt.Errorf("rewrite rule %q: %w", spec, err)
				}
				a = a.Unmap()
				if a.Is6() && pfx.Addr().Is4() {
					return nil, fmt.Errorf("rewrite rule %q: cannot map IPv4 prefix to IPv6 address", spec)
				}
				rule.To = a
			}
		}
		out = append(out, rule)
	}
	return out, nil
}

// Match returns the rule covering ip, if any.
func (r Rule) Covers(ip netip.Addr) bool {
	return ip.IsValid() && r.Prefix.Contains(ip.Unmap())
}

// Change describes one mutation, for logs and for the dry-run diff.
type Change struct {
	Section string
	Name    string
	Type    string
	From    string
	To      string
	Note    string
}

func (c Change) String() string {
	s := fmt.Sprintf("%s %s %s: %s -> %s", c.Section, c.Name, c.Type, c.From, c.To)
	if c.Note != "" {
		s += " (" + c.Note + ")"
	}
	return s
}

// Report is the outcome of one rewrite pass.
type Report struct {
	Changes []Change
	Dropped []Change
	Notes   []string
	Changed bool
}

// HostCache remembers which hostnames were advertised with which rewritten
// address. mDNS often spreads a service's SRV record and its target's A record
// across separate packets or separate responses, so a per-packet view is not
// enough to keep SRV targets usable.
type HostCache struct {
	mu sync.Mutex
	m  map[string]entry
}

type entry struct {
	addr netip.Addr
	exp  time.Time
}

// NewHostCache returns an empty cache.
func NewHostCache() *HostCache { return &HostCache{m: make(map[string]entry)} }

// Put records name -> addr for ttl.
func (c *HostCache) Put(name Name, addr netip.Addr, ttl uint32) {
	if c == nil || !addr.IsValid() {
		return
	}
	if ttl == 0 || ttl > 3600 {
		ttl = 3600
	}
	exp := time.Now().Add(time.Duration(ttl) * time.Second)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) > 4096 {
		now := time.Now()
		for k, v := range c.m {
			if v.exp.Before(now) {
				delete(c.m, k)
			}
		}
	}
	c.m[name.Key()] = entry{addr: addr, exp: exp}
}

// Get looks a name up.
func (c *HostCache) Get(name Name) (netip.Addr, bool) {
	if c == nil {
		return netip.Addr{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[name.Key()]
	if !ok || time.Now().After(e.exp) {
		return netip.Addr{}, false
	}
	return e.addr, true
}

// AAAAMode selects what happens to IPv6 address records.
type AAAAMode string

const (
	// AAAADropInternal removes ULA/link-local AAAA records: advertising a
	// container's IPv6 address is useless on the LAN and can make clients
	// prefer an unreachable path.
	AAAADropInternal AAAAMode = "drop-internal"
	AAAAKeep         AAAAMode = "keep"
	AAAARewrite      AAAAMode = "rewrite"
)

// Rewriter applies the configured address translation to a message.
type Rewriter struct {
	Rules       []Rule
	AutoAddr    netip.Addr
	SRVAliases  map[string]string // target name key -> replacement name (escaped form)
	SRVPortMap  map[uint16]uint16 // published-port translation, e.g. 631 -> 1631
	Synthesize  bool
	StripDNSSEC bool
	AAAAMode    AAAAMode
	MaxTTL      uint32
	Hosts       *HostCache
}

// Apply rewrites the message in place. The returned report records every
// mutation; when nothing changed the caller should forward the original bytes
// untouched rather than a re-encoding.
func (r *Rewriter) Apply(m *Message) Report {
	var rep Report

	haveAddr := make(map[string]bool)
	addrOf := make(map[string]netip.Addr)

	sections := []struct {
		name string
		rr   *[]RR
	}{
		{"answer", &m.Answers},
		{"authority", &m.Authorities},
		{"additional", &m.Additionals},
	}

	// Pass 1: address records.
	for _, sec := range sections {
		in := *sec.rr
		out := in[:0]
		for _, rr := range in {
			switch d := rr.Data.(type) {
			case A:
				key := rr.Name.Key()
				if rule, ok := r.match(d.IP); ok {
					to := rule.To
					if !to.IsValid() {
						to = r.AutoAddr
					}
					if !to.IsValid() {
						rep.Notes = append(rep.Notes, fmt.Sprintf(
							"%s A %s: internal address %s but no auto address is configured; left as is",
							sec.name, rr.Name, d.IP))
						haveAddr[key] = true
						out = append(out, rr)
						continue
					}
					rep.Changes = append(rep.Changes, Change{
						Section: sec.name, Name: rr.Name.String(), Type: "A",
						From: d.IP.String(), To: to.String(),
						Note: rule.Prefix.String(),
					})
					rr.Data = A{IP: to}
					rr.TTL = r.capTTL(rr.TTL)
					rep.Changed = true
					addrOf[key] = to
					haveAddr[key] = true
					r.Hosts.Put(rr.Name, to, rr.TTL)
				} else {
					haveAddr[key] = true
				}

			case AAAA:
				key := rr.Name.Key()
				switch r.AAAAAModeOrDefault() {
				case AAAARewrite:
					if rule, ok := r.match(d.IP); ok {
						to := rule.To
						if !to.IsValid() {
							to = r.AutoAddr
						}
						if to.IsValid() && to.Is6() {
							rep.Changes = append(rep.Changes, Change{
								Section: sec.name, Name: rr.Name.String(), Type: "AAAA",
								From: d.IP.String(), To: to.String(), Note: rule.Prefix.String(),
							})
							rr.Data = AAAA{IP: to}
							rr.TTL = r.capTTL(rr.TTL)
							rep.Changed = true
							addrOf[key] = to
							haveAddr[key] = true
							r.Hosts.Put(rr.Name, to, rr.TTL)
							out = append(out, rr)
							continue
						}
					}
					haveAddr[key] = true
				case AAAADropInternal:
					if isInternalV6(d.IP) {
						rep.Dropped = append(rep.Dropped, Change{
							Section: sec.name, Name: rr.Name.String(), Type: "AAAA",
							From: d.IP.String(), To: "(dropped)", Note: "internal IPv6",
						})
						rep.Changed = true
						continue
					}
					haveAddr[key] = true
				default:
					haveAddr[key] = true
				}
			}
			out = append(out, rr)
		}
		*sec.rr = out
	}

	// Pass 2: SRV targets. A SRV record carries a name, not an address, so the
	// translation only becomes usable on the LAN if the target's A record is
	// forwarded (or synthesised) with the rewritten address.
	var synth []RR
	for _, sec := range []*[]RR{&m.Answers, &m.Additionals} {
		for i := range *sec {
			d, ok := (*sec)[i].Data.(SRV)
			if !ok {
				continue
			}
			srv := &(*sec)[i]
			if newPort, ok := r.SRVPortMap[d.Port]; ok && newPort != d.Port {
				rep.Changes = append(rep.Changes, Change{
					Section: "srv", Name: srv.Name.String(), Type: "SRV",
					From: fmt.Sprintf("port %d", d.Port), To: fmt.Sprintf("port %d", newPort),
					Note: "published port",
				})
				rep.Changed = true
				d.Port = newPort
				srv.Data = d
			}

			target := d.Target
			targetKey := target.Key()
			aliased := false

			if alias, ok := r.SRVAliases[targetKey]; ok {
				aliased = true
				newName, err := ParseName(alias)
				if err == nil && !newName.Equal(target) {
					rep.Changes = append(rep.Changes, Change{
						Section: "srv", Name: srv.Name.String(), Type: "SRV",
						From: fmt.Sprintf("%s:%d", target, d.Port),
						To:   fmt.Sprintf("%s:%d", newName, d.Port),
						Note: "srv alias",
					})
					rep.Changed = true
					srv.Data = SRV{Priority: d.Priority, Weight: d.Weight, Port: d.Port, Target: newName}
					d = srv.Data.(SRV)
					target = newName
					targetKey = target.Key()
				}
			}

			if !r.Synthesize || haveAddr[targetKey] || srv.TTL == 0 {
				continue
			}
			ip, ok := addrOf[targetKey]
			if !ok {
				ip, ok = r.Hosts.Get(target)
			}
			if !ok && aliased && r.AutoAddr.IsValid() {
				// The target was renamed by configuration and has no address
				// record of its own: point it at the proxy address.
				ip, ok = r.AutoAddr, true
			}
			if !ok || !ip.IsValid() {
				rep.Notes = append(rep.Notes, fmt.Sprintf(
					"SRV %s: target %s has no address record in this message and none is cached; not synthesised",
					srv.Name, target))
				continue
			}
			ttl := srv.TTL
			if ttl > 120 {
				ttl = 120
			}
			a := RR{Name: target, Type: TypeA, Class: ClassINET | CacheFlush, TTL: ttl, Data: A{IP: ip}}
			synth = append(synth, a)
			haveAddr[targetKey] = true
			rep.Changes = append(rep.Changes, Change{
				Section: "additional", Name: target.String(), Type: "A",
				From: "(absent)", To: ip.String(), Note: "synthesised for SRV target",
			})
			rep.Changed = true
		}
	}
	m.Additionals = append(m.Additionals, synth...)

	// Pass 3: DNSSEC and duplicates. Rewritten rdata invalidates signatures, so
	// they are removed rather than left to fail validation.
	if rep.Changed {
		if r.StripDNSSEC {
			for _, sec := range sections {
				in := *sec.rr
				out := in[:0]
				for _, rr := range in {
					if rr.Type == TypeRRSIG || rr.Type == TypeNSEC || rr.Type == TypeNSEC3 {
						rep.Dropped = append(rep.Dropped, Change{
							Section: sec.name, Name: rr.Name.String(),
							Type: TypeString(rr.Type), From: "(present)", To: "(dropped)",
							Note: "signature invalidated by rewrite",
						})
						continue
					}
					out = append(out, rr)
				}
				*sec.rr = out
			}
		}
		for _, sec := range sections {
			seen := make(map[string]bool, len(*sec.rr))
			out := (*sec.rr)[:0]
			for _, rr := range *sec.rr {
				key := fmt.Sprintf("%s|%d|%d|%s", rr.Name.Key(), rr.Type, rr.Class, RDataKey(rr))
				if seen[key] {
					rep.Dropped = append(rep.Dropped, Change{
						Section: sec.name, Name: rr.Name.String(), Type: TypeString(rr.Type),
						From: RDataKey(rr), To: "(deduplicated)",
					})
					continue
				}
				seen[key] = true
				out = append(out, rr)
			}
			*sec.rr = out
		}
	}
	return rep
}

func (r *Rewriter) match(ip netip.Addr) (Rule, bool) {
	for _, rule := range r.Rules {
		if rule.Covers(ip) {
			return rule, true
		}
	}
	return Rule{}, false
}

func (r *Rewriter) capTTL(ttl uint32) uint32 {
	if r.MaxTTL > 0 && ttl > r.MaxTTL {
		return r.MaxTTL
	}
	return ttl
}

func (r *Rewriter) AAAAAModeOrDefault() AAAAMode {
	if r.AAAAMode == "" {
		return AAAADropInternal
	}
	return r.AAAAMode
}

func isInternalV6(ip netip.Addr) bool {
	if !ip.Is6() || ip.Is4In6() {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback()
}
