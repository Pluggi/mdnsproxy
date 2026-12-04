package netpkt

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
)

const soReusePort = 0xf // not exported by package syscall on all versions

// RawSender injects complete Ethernet frames on a single interface. This is
// what makes it possible to set the IPv4 and UDP checksums ourselves rather
// than letting the kernel rewrite the header.
type RawSender struct {
	fd      int
	IfName  string
	IfIndex int
	MAC     net.HardwareAddr
	MTU     int
}

// OpenRaw opens an AF_PACKET socket bound to ifname. Requires CAP_NET_RAW.
func OpenRaw(ifname string) (*RawSender, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifname, err)
	}
	if len(ifi.HardwareAddr) != 6 {
		return nil, fmt.Errorf("interface %q: unsupported link address %s", ifname, ifi.HardwareAddr)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket: %w (needs CAP_NET_RAW, or use --forward-mode=udp)", err)
	}
	sa := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: ifi.Index}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bind AF_PACKET to %s: %w", ifname, err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 1<<20)
	mtu := ifi.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	return &RawSender{fd: fd, IfName: ifname, IfIndex: ifi.Index, MAC: ifi.HardwareAddr, MTU: mtu}, nil
}

// SendFrame transmits one Ethernet frame.
func (s *RawSender) SendFrame(frame []byte) error {
	var addr [8]byte
	copy(addr[:], frame[0:6])
	sa := &syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_IP),
		Ifindex:  s.IfIndex,
		Halen:    6,
		Addr:     addr,
	}
	return syscall.Sendto(s.fd, frame, 0, sa)
}

// Close releases the socket.
func (s *RawSender) Close() error { return syscall.Close(s.fd) }

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// ListenOpts controls the socket options applied before bind.
type ListenOpts struct {
	ReuseAddr      bool
	ReusePort      bool
	BindDevice     string
	MulticastIface netip.Addr
	TTL            int
	MulticastLoop  bool
	JoinMulticast  bool
}

// Control returns a net.ListenConfig control hook applying ListenOpts.
func (o ListenOpts) Control() func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var inner error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			if o.ReuseAddr {
				if err := syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil && inner == nil {
					inner = err
				}
			}
			if o.ReusePort {
				if err := syscall.SetsockoptInt(f, syscall.SOL_SOCKET, soReusePort, 1); err != nil && inner == nil {
					inner = err
				}
			}
			if o.BindDevice != "" {
				if err := syscall.SetsockoptString(f, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, o.BindDevice); err != nil && inner == nil {
					inner = err
				}
			}
			// Outbound interface selection is best effort: --rewrite-ip may be
			// an address the host does not own (a VIP, a NAT address), and that
			// must not stop the daemon from starting.
			if o.TTL > 0 {
				_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_TTL, o.TTL)
			}
			if o.MulticastIface.IsValid() && o.MulticastIface.Is4() {
				a := o.MulticastIface.As4()
				_ = syscall.SetsockoptInet4Addr(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, a)
				if o.TTL > 0 {
					_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, o.TTL)
				}
				loop := 0
				if o.MulticastLoop {
					loop = 1
				}
				_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, loop)
			}
			if o.JoinMulticast {
				mreq := &syscall.IPMreqn{
					Multiaddr: [4]byte{224, 0, 0, 251},
				}
				if o.BindDevice != "" {
					if ifi, err := net.InterfaceByName(o.BindDevice); err == nil {
						mreq.Ifindex = int32(ifi.Index)
						_ = syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
					}
				} else {
					_ = syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
				}
			}
		})
		if err != nil {
			return err
		}
		return inner
	}
}

// InterfaceIPv4 returns the first IPv4 address assigned to ifname.
func InterfaceIPv4(ifname string) (netip.Addr, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if ok {
			// Interface addresses may be 16-byte IPv4-mapped values.
			if ip = ip.Unmap(); ip.Is4() {
				return ip, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("interface %q has no IPv4 address", ifname)
}

// NeighborMAC resolves a next hop from the kernel neighbour table, nudging the
// kernel with a throwaway UDP packet if the entry is missing.
func NeighborMAC(ifname string, ip netip.Addr) (net.HardwareAddr, error) {
	deadline := time.Now().Add(1500 * time.Millisecond)
	var nudged bool
	for {
		if mac, ok := arpLookup(ifname, ip); ok {
			return mac, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("no neighbour entry for %s on %s (is it on-link?)", ip, ifname)
		}
		if !nudged {
			nudged = true
			// A UDP socket to a closed port still triggers ARP resolution.
			if c, err := net.Dial("udp4", netip.AddrPortFrom(ip, 9).String()); err == nil {
				_, _ = c.Write([]byte{0})
				c.Close()
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func arpLookup(ifname string, ip netip.Addr) (net.HardwareAddr, bool) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		if fields[5] != ifname {
			continue
		}
		if fields[2] != "0x2" { // ATF_COM
			continue
		}
		got, err := netip.ParseAddr(fields[0])
		if err != nil || got != ip {
			continue
		}
		mac, err := net.ParseMAC(fields[3])
		if err != nil {
			continue
		}
		return mac, true
	}
	return nil, false
}

// ErrNoRoute is returned when the destination is not reachable on-link and no
// explicit next hop was configured.
var ErrNoRoute = errors.New("netpkt: no route to destination")
