// Package config turns flags and environment variables into runtime options.
package config

import (
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"mdnsproxy/internal/dnswire"
	"mdnsproxy/internal/netpkt"
	"mdnsproxy/internal/proxy"
)

// Config holds the raw command-line/env configuration.
type Config struct {
	Listen         string
	IngressIface   string
	TargetIface    string
	RewriteIP      string
	Rewrite        []string
	AllowSource    []string
	ForwardMode    string
	Dest           string
	TTL            int
	MaxTTL         int
	AAAA           string
	SRVTarget      []string
	SRVPort        []string
	SynthesizeA    bool
	KeepDNSSEC     bool
	ForwardQueries bool
	DryRun         bool
	DryRunWire     bool
	Dedupe         bool
	MaxPayload     int
	LogLevel       string
}

// Default returns the baseline configuration.
func Default() Config {
	return Config{
		Listen:         envOr("MDR_LISTEN", ":5353"),
		IngressIface:   envOr("MDR_INGRESS_IFACE", ""),
		TargetIface:    envOr("MDR_TARGET_IFACE", "eth0"),
		RewriteIP:      envOr("MDR_REWRITE_IP", ""),
		Rewrite:        splitList(envOr("MDR_REWRITE", "172.16.0.0/12=auto")),
		AllowSource:    splitList(envOr("MDR_ALLOW_SOURCE", "")),
		ForwardMode:    envOr("MDR_FORWARD_MODE", "raw"),
		Dest:           envOr("MDR_DEST", "multicast"),
		TTL:            envInt("MDR_TTL", 255),
		MaxTTL:         envInt("MDR_MAX_TTL", 0),
		AAAA:           envOr("MDR_AAAA", "drop-internal"),
		SRVTarget:      splitList(envOr("MDR_SRV_TARGET", "")),
		SRVPort:        splitList(envOr("MDR_SRV_PORT", "")),
		SynthesizeA:    envBool("MDR_SYNTHESIZE_A", true),
		KeepDNSSEC:     envBool("MDR_KEEP_DNSSEC", false),
		ForwardQueries: envBool("MDR_FORWARD_QUERIES", true),
		DryRun:         envBool("MDR_DRY_RUN", false),
		DryRunWire:     envBool("MDR_DRY_RUN_WIRE", false),
		Dedupe:         envBool("MDR_DEDUPE", true),
		MaxPayload:     envInt("MDR_MAX_PAYLOAD", 1400),
		LogLevel:       envOr("MDR_LOG_LEVEL", "info"),
	}
}

// Register binds the configuration to a flag set.
func (c *Config) Register(fs *flag.FlagSet) {
	fs.StringVar(&c.Listen, "listen", c.Listen, "UDP address to receive reflected mDNS on")
	fs.StringVar(&c.IngressIface, "ingress-iface", c.IngressIface, "restrict the listener to one interface (SO_BINDTODEVICE); empty means all")
	fs.StringVar(&c.TargetIface, "target-iface", c.TargetIface, "interface used to inject rewritten packets onto the home network")
	fs.StringVar(&c.RewriteIP, "rewrite-ip", c.RewriteIP, "address that internal containers are rewritten to (default: first IPv4 of --target-iface)")
	listVar(fs, &c.Rewrite, "rewrite", "internal CIDR to translate, CIDR=auto or CIDR=IP (repeatable, comma-separated)")
	listVar(fs, &c.AllowSource, "allow-source", "only accept packets from these CIDRs (default: the rewrite prefixes)")
	fs.StringVar(&c.ForwardMode, "forward-mode", c.ForwardMode, "raw (AF_PACKET, own checksums) or udp (kernel checksums)")
	fs.StringVar(&c.Dest, "dest", c.Dest, "multicast, or an IP[:port] to send rewritten packets to")
	fs.IntVar(&c.TTL, "ttl", c.TTL, "IP TTL of rewritten packets (mDNS requires 255)")
	fs.IntVar(&c.MaxTTL, "max-ttl", c.MaxTTL, "cap record TTLs at this many seconds (0 keeps the original)")
	fs.StringVar(&c.AAAA, "aaaa", c.AAAA, "AAAA handling: drop-internal, keep or rewrite")
	listVar(fs, &c.SRVTarget, "srv-target", "rename SRV targets, OLD=NEW (repeatable)")
	listVar(fs, &c.SRVPort, "srv-port", "rewrite SRV ports, OLD=NEW (repeatable), for published host ports")
	fs.BoolVar(&c.SynthesizeA, "synthesize-a", c.SynthesizeA, "add an A record for SRV targets whose address was rewritten in another packet")
	fs.BoolVar(&c.KeepDNSSEC, "keep-dnssec", c.KeepDNSSEC, "keep RRSIG/NSEC records after rewriting (they will no longer validate)")
	fs.BoolVar(&c.ForwardQueries, "forward-queries", c.ForwardQueries, "forward mDNS queries as well as responses")
	fs.BoolVar(&c.DryRun, "dry-run", c.DryRun, "log raw and rewritten packets without sending anything")
	fs.BoolVar(&c.DryRunWire, "dry-run-wire", c.DryRunWire, "also dump the Ethernet/IPv4 frames in dry-run mode")
	fs.BoolVar(&c.Dedupe, "dedupe", c.Dedupe, "suppress identical packets seen within the dedupe window")
	fs.IntVar(&c.MaxPayload, "max-payload", c.MaxPayload, "refuse to forward DNS payloads larger than this many bytes")
	fs.StringVar(&c.LogLevel, "log-level", c.LogLevel, "debug, info, warn or error")
}

// Resolve validates the configuration and builds the runtime objects.
func Resolve(c Config) (proxy.Options, *dnswire.Rewriter, error) {
	var opts proxy.Options

	targetIP := netip.Addr{}
	if c.RewriteIP != "" {
		a, err := netip.ParseAddr(strings.TrimSpace(c.RewriteIP))
		if err != nil {
			return opts, nil, fmt.Errorf("--rewrite-ip: %w", err)
		}
		targetIP = a.Unmap()
	} else {
		a, err := netpkt.InterfaceIPv4(c.TargetIface)
		if err != nil {
			return opts, nil, fmt.Errorf("cannot determine the rewrite address: %w (use --rewrite-ip)", err)
		}
		targetIP = a
	}
	if !targetIP.Is4() {
		return opts, nil, fmt.Errorf("rewrite address %s is not IPv4", targetIP)
	}

	rules, err := dnswire.ParseRules(c.Rewrite)
	if err != nil {
		return opts, nil, err
	}
	if len(rules) == 0 {
		return opts, nil, fmt.Errorf("no rewrite rules configured")
	}

	dest, err := parseDest(c.Dest)
	if err != nil {
		return opts, nil, err
	}

	mode := dnswire.AAAAMode(c.AAAA)
	switch mode {
	case dnswire.AAAADropInternal, dnswire.AAAAKeep, dnswire.AAAARewrite:
	default:
		return opts, nil, fmt.Errorf("--aaaa: unknown mode %q", c.AAAA)
	}

	portMap := make(map[uint16]uint16, len(c.SRVPort))
	for _, spec := range c.SRVPort {
		oldS, newS, ok := strings.Cut(spec, "=")
		if !ok {
			return opts, nil, fmt.Errorf("--srv-port %q: expected OLD=NEW", spec)
		}
		oldP, err1 := strconv.Atoi(strings.TrimSpace(oldS))
		newP, err2 := strconv.Atoi(strings.TrimSpace(newS))
		if err1 != nil || err2 != nil || oldP < 1 || oldP > 65535 || newP < 1 || newP > 65535 {
			return opts, nil, fmt.Errorf("--srv-port %q: ports must be 1-65535", spec)
		}
		portMap[uint16(oldP)] = uint16(newP)
	}

	aliases := make(map[string]string, len(c.SRVTarget))
	for _, spec := range c.SRVTarget {
		old, new, ok := strings.Cut(spec, "=")
		if !ok {
			return opts, nil, fmt.Errorf("--srv-target %q: expected OLD=NEW", spec)
		}
		on, err := dnswire.ParseName(strings.TrimSpace(old))
		if err != nil {
			return opts, nil, fmt.Errorf("--srv-target %q: %w", spec, err)
		}
		nn, err := dnswire.ParseName(strings.TrimSpace(new))
		if err != nil {
			return opts, nil, fmt.Errorf("--srv-target %q: %w", spec, err)
		}
		aliases[on.Key()] = nn.String()
	}

	allow := make([]netip.Prefix, 0, len(c.AllowSource)+len(rules))
	if len(c.AllowSource) > 0 {
		for _, s := range c.AllowSource {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return opts, nil, fmt.Errorf("--allow-source %q: %w", s, err)
			}
			allow = append(allow, pfx.Masked())
		}
	} else {
		for _, r := range rules {
			allow = append(allow, r.Prefix)
		}
	}

	dedupe := time.Duration(0)
	if c.Dedupe {
		dedupe = time.Second
	}

	opts = proxy.Options{
		Listen:         c.Listen,
		IngressIface:   c.IngressIface,
		TargetIface:    c.TargetIface,
		TargetIP:       targetIP,
		ForwardMode:    c.ForwardMode,
		Dest:           dest,
		TTL:            uint8(c.TTL),
		AllowSources:   allow,
		ForwardQueries: c.ForwardQueries,
		DryRun:         c.DryRun || c.DryRunWire,
		DryRunWire:     c.DryRunWire,
		MaxPayload:     c.MaxPayload,
		DedupeWindow:   dedupe,
	}

	rw := &dnswire.Rewriter{
		Rules:       rules,
		AutoAddr:    targetIP,
		SRVAliases:  aliases,
		SRVPortMap:  portMap,
		Synthesize:  c.SynthesizeA,
		StripDNSSEC: !c.KeepDNSSEC,
		AAAAMode:    mode,
		MaxTTL:      uint32(c.MaxTTL),
		Hosts:       dnswire.NewHostCache(),
	}
	return opts, rw, nil
}

// Level maps --log-level onto slog.
func Level(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func parseDest(s string) (netip.AddrPort, error) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "multicast", "mdns", "224.0.0.251":
		return netip.MustParseAddrPort("224.0.0.251:5353"), nil
	}
	s = strings.TrimPrefix(s, "unicast:")
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("--dest %q: expected multicast or IP[:port]", s)
	}
	return netip.AddrPortFrom(a, 5353), nil
}

// ---------------------------------------------------------------------------
// flag/env plumbing
// ---------------------------------------------------------------------------

type listValue struct{ ptr *[]string }

func listVar(fs *flag.FlagSet, ptr *[]string, name, usage string) {
	fs.Var(&listValue{ptr: ptr}, name, usage)
}

func (l listValue) String() string {
	if l.ptr == nil {
		return ""
	}
	return strings.Join(*l.ptr, ",")
}

func (l listValue) Set(v string) error {
	*l.ptr = nil
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*l.ptr = append(*l.ptr, s)
		}
	}
	return nil
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return def
}
