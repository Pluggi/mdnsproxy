# mdnsproxy

A packet-rewriting mDNS proxy for Docker. It receives the mDNS traffic that a
reflector carries out of a container network, replaces the container addresses
in the DNS payload with the Docker host's LAN address, and injects the result
onto the home network as a proper Ethernet/IPv4/UDP frame with checksums it
computes itself.

Written in Go with no third-party dependencies, no cgo, and no libpcap.

```
   container network (bridge)                     home LAN
 ┌──────────────────────────────┐            ┌────────────────────────┐
 │ service A 172.18.0.5:5353    │            │  printer / phone / TV  │
 │   advertises printer.local   │            │                        │
 │   A 172.18.0.5               │            │  sees printer.local    │
 │          │                   │            │  A 192.168.1.10        │
 │          ▼  reflected        │            │        ▲               │
 │   host socket :5353  ────────┼── rewrite ─┼────────┘               │
 └──────────────────────────────┘   A/AAAA   └────────────────────────┘
                                    SRV
```

## What it does

1. Listens on UDP 5353 (configurable) for mDNS packets reflected out of the
   container network, optionally bound to a single interface.
2. Parses the DNS message, including name compression, and walks every A, AAAA
   and SRV record in the answer, authority and additional sections.
3. Replaces any address inside the configured container CIDRs with the host or
   bridge-gateway address, handling the consequences: SRV targets get a
   usable A record, internal IPv6 records are dropped, signatures that would
   no longer validate are removed, and duplicate records are collapsed.
4. Re-encodes the message with name compression, builds the IPv4 and UDP
   headers, computes both checksums, and writes the Ethernet frame to the LAN
   interface with `AF_PACKET`.
5. Refuses to reflect its own output or anything that did not come from an
   allowed container network, so it cannot loop.

Packets that need no change are forwarded byte-for-byte, so record types the
parser does not model are never damaged.

## Quick start

Dry run first. It needs no privileges and sends nothing:

```sh
docker compose run --rm -e MDR_DRY_RUN=1 mdnsproxy
```

Then run it for real:

```sh
docker compose up -d --build
docker compose logs -f
```

`docker-compose.yml` uses `network_mode: host` (required to inject on the LAN
interface) and adds `NET_RAW`.

## How reflected packets reach the proxy

The proxy only rewrites; something has to carry the container's mDNS traffic to
it. Three patterns work, in decreasing order of convenience.

**1. Unicast reflector to the bridge gateway.** A reflector inside or beside
the container network sends packets to `172.17.0.1:5353` (the bridge address,
which belongs to the host). Bind the proxy to that address:

```sh
MDR_LISTEN=172.17.0.1:5353 MDR_ALLOW_SOURCE=172.17.0.0/16
```

This avoids fighting `avahi-daemon` for `0.0.0.0:5353`.

**2. Host-side reflector.** `avahi-daemon` with `enable-reflector=yes`, or a
small mdns-repeater, delivers the container's advertisements to the host's
5353 socket. The proxy listens on `:5353` alongside it. Both sockets need
`SO_REUSEADDR`/`SO_REUSEPORT`, which the proxy sets, but be aware that the
kernel then hashes each incoming datagram to one of the two sockets: stop the
host mDNS daemon if you see packets going missing.

**3. Direct multicast on the bridge.** If the proxy container is attached to
the container network (not host mode) it can read the multicast directly, but
it then has no route to the LAN interface. That pattern needs a second
interface plus `--forward-mode=udp`; host mode is simpler.

Whichever you choose, `--allow-source` is what keeps the proxy from reflecting
the LAN back at itself. It defaults to the rewrite prefixes.

## Rewriting semantics

| Record | Behaviour |
| --- | --- |
| `A` | rdata replaced when the address falls inside a rewrite prefix. TTL preserved (optionally capped with `--max-ttl`), cache-flush bit preserved. |
| `AAAA` | `drop-internal` (default) removes ULA, link-local and loopback addresses, which are useless on the LAN; `keep` leaves them; `rewrite` applies IPv6 rules. |
| `SRV` | The target is a name, not an address, so the translation only works if the target's A record is forwarded too. The proxy tracks the names it has rewritten and, when a SRV arrives whose target's address record was in an earlier packet, synthesises the missing A record with the cache-flush bit set. `--srv-target OLD=NEW` renames targets outright; `--srv-port 631=1631` rewrites ports for published host ports. |
| `PTR`, `TXT`, `NS`, `CNAME`, `DNAME`, `MX`, `SOA` | Untouched. |
| `RRSIG`, `NSEC`, `NSEC3` | Dropped when the message was modified (the signature no longer matches); `--keep-dnssec` overrides. Nothing is dropped if nothing changed. |

Reachability is a separate problem from discovery: every container behind the
proxy advertises the same host address, so the service port must be published
(`-p 631:631`) and, when two containers want the same port, translated with
`--srv-port`. mDNS gives clients a host and a port; it does not do NAT.

## Configuration

Every flag has an `MDR_*` environment variable, which is what the Compose file
uses.

| Flag | Env | Default | Meaning |
| --- | --- | --- | --- |
| `--listen` | `MDR_LISTEN` | `:5353` | UDP address for reflected packets |
| `--ingress-iface` | `MDR_INGRESS_IFACE` | all | `SO_BINDTODEVICE` on the listener |
| `--target-iface` | `MDR_TARGET_IFACE` | `eth0` | interface used to inject onto the LAN |
| `--rewrite-ip` | `MDR_REWRITE_IP` | target iface IPv4 | address containers are rewritten to |
| `--rewrite` | `MDR_REWRITE` | `172.16.0.0/12=auto` | `CIDR=auto` or `CIDR=IP`, repeatable |
| `--allow-source` | `MDR_ALLOW_SOURCE` | rewrite CIDRs | accepted source networks |
| `--forward-mode` | `MDR_FORWARD_MODE` | `raw` | `raw` (AF_PACKET, own checksums) or `udp` |
| `--dest` | `MDR_DEST` | `multicast` | `224.0.0.251:5353`, `unicast:IP[:port]` |
| `--ttl` | `MDR_TTL` | `255` | IP TTL (mDNS requires 255) |
| `--max-ttl` | `MDR_MAX_TTL` | `0` | cap record TTLs, 0 keeps them |
| `--aaaa` | `MDR_AAAA` | `drop-internal` | `drop-internal`, `keep`, `rewrite` |
| `--srv-target` | `MDR_SRV_TARGET` | none | `OLD=NEW` target rename, repeatable |
| `--srv-port` | `MDR_SRV_PORT` | none | `OLD=NEW` SRV port, repeatable |
| `--synthesize-a` | `MDR_SYNTHESIZE_A` | `true` | add A records for known SRV targets |
| `--keep-dnssec` | `MDR_KEEP_DNSSEC` | `false` | keep RRSIG/NSEC after a rewrite |
| `--forward-queries` | `MDR_FORWARD_QUERIES` | `true` | forward queries as well as responses |
| `--dedupe` | `MDR_DEDUPE` | `true` | 1 s duplicate suppression |
| `--max-payload` | `MDR_MAX_PAYLOAD` | `1400` | drop oversized rewritten messages |
| `--dry-run` | `MDR_DRY_RUN` | `false` | log, never send |
| `--dry-run-wire` | `MDR_DRY_RUN_WIRE` | `false` | also dump the frames |
| `--log-level` | `MDR_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

Lists are repeatable and comma-separated.

## Dry run

`--dry-run` prints the decoded message as received, every rewrite decision, the
raw and rewritten payloads side by side, and the frame that would go out:

```
=== 172.18.0.5:5353 -> 224.0.0.251  148 bytes
  header: id=0x0000 flags=0x8400 qr=1 opcode=0 aa=1 tc=0 rcode=0
  counts: qd=0 an=3 ns=0 ar=1
  answer:    _ipp._tcp.local.                                4500 IN         PTR    Test Printer._ipp._tcp.local.
  answer:    Test Printer._ipp._tcp.local.                    120 IN|flush   SRV    0 0 631 test-printer.local.
  answer:    Test Printer._ipp._tcp.local.                   4500 IN|flush   TXT    "txtvers=1" "note=mdnsproxy fixture"
  additional: test-printer.local.                              120 IN|flush   A      172.18.0.5
  rewrite: additional test-printer.local. A: 172.18.0.5 -> 192.168.1.10 (172.16.0.0/12)
  --- raw payload (148 bytes) ---
  00000000  00 00 84 00 00 00 00 03  00 00 00 01 04 5f 69 70  |............._ip|
  ...
  00000090  ac 12 00 05                                       |....|
  --- rewritten payload (148 bytes) ---
  00000000  00 00 84 00 00 00 00 03  00 00 00 01 04 5f 69 70  |............._ip|
  ...
  00000090  c0 a8 01 0a                                       |....|
  --- wire: 1 IPv4/UDP datagram(s), src 192.168.1.10:5353 -> 224.0.0.251:5353 ttl=255 ---
  frame 1/1 (190 bytes)
  00000000  01 00 5e 00 00 fb aa fc  00 00 00 51 08 00 45 00  |..^........Q..E.|
  ...
  checksums: IPv4 header and UDP verified after rewrite
```

The same report works offline on a captured payload, which is the fastest way
to check a rewrite rule without touching the network:

```sh
mdnsproxy inspect -rewrite 172.16.0.0/12=auto -rewrite-ip 192.168.1.10 packet.bin
tcpdump -i any -s0 -w - port 5353 | tcpdump -r - -w packet.bin -c 1   # capture one
```

`inspect` accepts either a bare DNS payload or a capture that begins with an
IPv4 header.

## Verification

Generate a synthetic advertisement, then inspect it:

```sh
go run ./cmd/mdnsgen -ip 172.18.0.5 -host test-printer.local -out /tmp/printer.bin
go run ./cmd/mdnsproxy inspect -rewrite 172.16.0.0/12=auto -rewrite-ip 192.168.1.10 -wire /tmp/printer.bin
```

End-to-end, with the daemon listening on a spare port and the generator sending
to it:

```sh
MDR_DRY_RUN=1 MDR_LISTEN=127.0.0.1:15353 MDR_ALLOW_SOURCE=127.0.0.0/8 \
  MDR_REWRITE_IP=192.168.1.10 MDR_LOG_LEVEL=debug go run ./cmd/mdnsproxy run
go run ./cmd/mdnsgen -send 127.0.0.1:15353
```

On the LAN side, confirm that the advertisement arrives and that the checksums
are right:

```sh
avahi-browse -rt _ipp._tcp        # should show the proxy address
tcpdump -i eth0 -vv -c1 udp port 5353   # "cksum 0x.... (correct)"
```

Unit tests cover name decompression and pointer loops, record round-trips,
rewrite rules, SRV synthesis, DNSSEC stripping, checksum verification,
fragmentation, and a full socket-to-socket run:

```sh
go test ./...
```

## Forward modes and privileges

`raw` (default) opens `AF_PACKET` and writes `Ethernet + IPv4 + UDP` itself. It
needs `CAP_NET_RAW`; in Compose that is `cap_add: [NET_RAW]`. Because the kernel
is bypassed, the proxy fragments the datagram when it exceeds the interface MTU
and computes the header and transport checksums, which `--dry-run-wire` then
re-verifies and reports.

`udp` writes through an ordinary socket bound to 5353 and lets the kernel build
the headers. It needs no capabilities, but the source port and TTL are whatever
the socket is configured for, and you cannot choose the Ethernet source.

## Operational notes

- Port 5353 on the host is usually owned by `avahi-daemon`. Prefer a unicast
  listen address (`172.17.0.1:5353`) or stop the host daemon; two
  `SO_REUSEPORT` sockets split the traffic rather than sharing it.
- The proxy refuses packets whose source is its own rewrite address, packets
  from outside `--allow-source`, duplicates within one second, and repeats of
  its own output, which is what prevents reflection loops. If you see repeated
  "duplicate within dedupe window" at debug level, that is the guard working.
- Multicast loopback is disabled on the send path, so the proxy does not
  consume its own frames.
- `--forward-queries` is on by default: without it, LAN clients can browse
  services but their queries never reach the containers.
- TTL is set to 255 on every forwarded packet; RFC 6762 requires it and some
  responders quietly ignore lower values.

## Layout

```
cmd/mdnsproxy        daemon (run) and offline report (inspect)
cmd/mdnsgen          synthetic advertisement generator / test fixture
internal/dnswire     DNS wire codec: names, compression, rdata, rewriting
internal/netpkt      checksums, IPv4/UDP construction, fragmentation, AF_PACKET
internal/proxy       listener, loop guards, forwarders, dry-run rendering
internal/config      flags, environment, validation
```

## Limitations

- IPv4 only for injection. IPv6 records are dropped or rewritten but never
  emitted on an IPv6 transport.
- Frames are untagged Ethernet. A VLAN-tagged uplink needs the tag added to
  `netpkt.EthernetFrame` plus the interface's VLAN id; nothing else changes.
- Unknown record types are copied verbatim. That is safe for every type mDNS
  responders commonly emit, because their rdata carries no compression
  pointers, but a custom type that compresses inside rdata would be mis-encoded.
- The host cache is in memory and per-process; a restart forgets which names it
  had rewritten until the next advertisement arrives.
- No DNAT. The proxy fixes discovery, not reachability: publish the ports.
