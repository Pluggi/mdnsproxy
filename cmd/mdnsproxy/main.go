// Command mdnsproxy is an mDNS reflector proxy for Docker: it receives mDNS
// traffic reflected out of a container network, rewrites the container
// addresses it advertises, and injects the result onto the home LAN.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"mdnsproxy/internal/config"
	"mdnsproxy/internal/dnswire"
	"mdnsproxy/internal/netpkt"
	"mdnsproxy/internal/proxy"
)

const version = "0.1.0"

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "inspect":
			os.Exit(runInspect(args[1:]))
		case "run":
			args = args[1:]
		case "version", "-version", "--version":
			fmt.Printf("mdnsproxy %s\n", version)
			return
		case "help", "-h", "--help":
			usage()
			return
		}
	}
	os.Exit(runServe(args))
}

func usage() {
	fmt.Fprintf(os.Stderr, `mdnsproxy %s - rewriting mDNS proxy for Docker

Usage:
  mdnsproxy run [flags]         run the daemon (default)
  mdnsproxy inspect [flags] F   decode and rewrite packets offline (F may be -)
  mdnsproxy version

Run flags:
`, version)
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	c := config.Default()
	c.Register(fs)
	fmt.Fprint(os.Stderr, strings.TrimSpace(helpText(fs))+"\n")
	fmt.Fprint(os.Stderr, `
Inspect flags: the same rewrite flags, plus
  -src IP:port    source address shown in the report (default 172.17.0.2:5353)
  -wire           also dump the Ethernet/IPv4 frames that would be sent

Environment: every flag has an MDR_* equivalent, e.g. MDR_TARGET_IFACE=eth0,
MDR_REWRITE="172.16.0.0/12=auto,10.0.0.0/8=auto", MDR_DRY_RUN=1.
`)
}

func helpText(fs *flag.FlagSet) string {
	var b strings.Builder
	fs.SetOutput(&b)
	fs.PrintDefaults()
	return b.String()
}

func newLogger(level string) *slog.Logger {
	h := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: config.Level(level)})
	return slog.New(h)
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("mdnsproxy", flag.ContinueOnError)
	cfg := config.Default()
	cfg.Register(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := newLogger(cfg.LogLevel)

	opts, rw, err := config.Resolve(cfg)
	if err != nil {
		log.Error("configuration error", "err", err)
		return 2
	}
	if cfg.TTL != 255 {
		log.Warn("mDNS expects IP TTL 255 (RFC 6762 section 11); clients may ignore other values", "ttl", cfg.TTL)
	}

	p, err := proxy.New(opts, rw, log)
	if err != nil {
		log.Error("startup failed", "err", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := p.Run(ctx); err != nil {
		log.Error("proxy stopped", "err", err)
		return 1
	}
	log.Info("shutting down", "stats", p.StatsSnapshot())
	return 0
}

func runInspect(args []string) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	cfg := config.Default()
	cfg.Register(fs)
	src := fs.String("src", "172.17.0.2:5353", "source address shown in the report")
	wire := fs.Bool("wire", false, "also dump the frames that would be sent")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := newLogger("warn")
	cfg.DryRun = true

	opts, rw, err := config.Resolve(cfg)
	if err != nil {
		log.Error("configuration error", "err", err)
		return 2
	}
	srcAP, err := netip.ParseAddrPort(*src)
	if err != nil {
		log.Error("bad -src", "err", err)
		return 2
	}
	link := proxy.BestEffortLink(opts)

	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	rc := 0
	for _, name := range files {
		data, err := readInput(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			rc = 1
			continue
		}
		payload, srcUse, err := unwrap(data, srcAP)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			rc = 1
			continue
		}
		a, err := proxy.Analyze(payload, srcUse, opts, rw, link)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			rc = 1
			continue
		}
		fmt.Print(a.Text(*wire || opts.DryRunWire))
	}
	return rc
}

func readInput(name string) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(name)
}

// unwrap accepts either a bare DNS payload or a capture that starts with an
// IPv4 header (for example a single packet extracted from tcpdump).
func unwrap(data []byte, fallback netip.AddrPort) ([]byte, netip.AddrPort, error) {
	if len(data) >= 20 && data[0]>>4 == 4 {
		if p, err := netpkt.ParseIPv4(data); err == nil {
			return p.Payload, netip.AddrPortFrom(p.Src, p.SrcPort), nil
		}
	}
	if len(data) < 12 {
		return nil, fallback, errors.New("too short to be a DNS message")
	}
	if _, err := dnswire.Parse(data); err != nil {
		return nil, fallback, err
	}
	return data, fallback, nil
}
