// Command mdnsgen emits a synthetic mDNS service advertisement. It is a test
// fixture: write a packet to a file and feed it to "mdnsproxy inspect", or send
// it at a running proxy to watch the rewrite happen.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"mdnsproxy/internal/dnswire"
)

func main() {
	ip := flag.String("ip", "172.18.0.5", "address advertised by the fake responder")
	host := flag.String("host", "test-printer.local", "host name of the responder")
	service := flag.String("service", "_ipp._tcp.local", "service type")
	instance := flag.String("instance", "Test Printer", "service instance")
	port := flag.Int("port", 631, "SRV port")
	ttl := flag.Int("ttl", 120, "record TTL")
	out := flag.String("out", "-", "output file, or - for stdout")
	send := flag.String("send", "", "optional host:port to send the packet to")
	flag.Parse()

	name := func(s string) dnswire.Name {
		n, err := dnswire.ParseName(s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "bad name %q: %v\n", s, err)
			os.Exit(2)
		}
		return n
	}
	addr, err := netip.ParseAddr(*ip)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad -ip: %v\n", err)
		os.Exit(2)
	}

	svc := name(*service)
	inst := name(*instance + "." + *service)
	h := name(*host)

	m := &dnswire.Message{
		Flags: dnswire.FlagQR | dnswire.FlagAA,
		Answers: []dnswire.RR{
			{Name: svc, Type: dnswire.TypePTR, Class: dnswire.ClassINET, TTL: 4500,
				Data: dnswire.PTR{Name: inst}},
			{Name: inst, Type: dnswire.TypeSRV, Class: dnswire.ClassINET | dnswire.CacheFlush, TTL: uint32(*ttl),
				Data: dnswire.SRV{Port: uint16(*port), Target: h}},
			{Name: inst, Type: dnswire.TypeTXT, Class: dnswire.ClassINET | dnswire.CacheFlush, TTL: 4500,
				Data: dnswire.TXT{Texts: [][]byte{[]byte("txtvers=1"), []byte("note=mdnsproxy fixture")}}},
		},
		Additionals: []dnswire.RR{
			{Name: h, Type: dnswire.TypeA, Class: dnswire.ClassINET | dnswire.CacheFlush, TTL: uint32(*ttl),
				Data: dnswire.A{IP: addr}},
		},
	}
	if addr.Is6() {
		m.Additionals[0].Type = dnswire.TypeAAAA
		m.Additionals[0].Data = dnswire.AAAA{IP: addr}
	}

	wire, err := m.Encode()
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode: %v\n", err)
		os.Exit(1)
	}

	if *send != "" {
		c, err := net.Dial("udp4", *send)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial: %v\n", err)
			os.Exit(1)
		}
		defer c.Close()
		for i := 0; i < 3; i++ {
			if _, err := c.Write(wire); err != nil {
				fmt.Fprintf(os.Stderr, "send: %v\n", err)
				os.Exit(1)
			}
			time.Sleep(300 * time.Millisecond)
		}
		fmt.Fprintf(os.Stderr, "sent %d bytes to %s\n", len(wire), *send)
		return
	}

	if *out == "-" {
		os.Stdout.Write(wire)
		return
	}
	if err := os.WriteFile(*out, wire, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "wrote %d bytes to %s\n", len(wire), *out)
}
