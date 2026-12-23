# socks2tun — userspace SOCKS5/HTTP → IP-packet bridge

Small Go executable shipped as `app/src/main/jniLibs/arm64-v8a/libsocks2tun.so`
(same pattern as `libobfs4proxy.so` / `libopenvpn-xor.so`: a PIE executable
extracted to `nativeLibraryDir` and run as a child process; the app already
uses `useLegacyPackaging = true`, so it is extracted and executable).

Purpose: proxy mode for engines that only expose an IP-packet TUN fd
(OpenVPN XOR, IKEv2/charon, OpenConnect, SSTP, AmneziaWG). The bridge owns a
gVisor netstack (`golang.zx2c4.com/wireguard/tun/netstack.CreateNetTUN`);
local apps use SOCKS5/HTTP on 127.0.0.1 and every outbound connection —
including DNS lookups for domain targets — is dialed through the netstack,
so traffic leaves only as IP packets on the engine fd. Nothing is resolved
or dialed on the host network.

Licenses of bundled code: wireguard-go MIT, gVisor Apache-2.0,
golang.org/x/{sys,net} BSD-3. Keep this note with the binary.

## CLI

```
libsocks2tun.so \
  --ip 10.8.0.2 [--ip fd00::2]        # tunnel local address(es), REQUIRED, repeatable/comma list
  --dns 10.8.0.1 [--dns 1.1.1.1]      # DNS servers reachable THROUGH the tunnel
  --mtu 1400                           # default 1400
  --socks-port 10808                   # default; 0 = ephemeral, -1 = disable
  --http-port 10809                    # default; 0 = ephemeral, -1 = disable
  --control-sock <path>                # exactly one fd mode (see below)
  [--framing packet|len16]             # default packet
  [--dial-timeout 30s] [--verbose]
  [--exit-on-stdin-eof]                # recommended from Java (see lifecycle)
  [--version]
```

Listeners always bind **127.0.0.1 only** (no option to expose them).
No proxy authentication (localhost-only, same as the Xray proxy mode).

## Engine fd: three ways to hand it over (exactly one required)

The engine fd carries **raw IP packets, no link-layer header**.

1. `--control-sock <path>` (recommended for Android): bridge listens on a
   unix stream socket at `<path>` (in the app's private files/cache dir,
   keep the path short), prints `CONTROL_READY path=<path>` on stdout,
   accepts one connection, and expects the engine fd via **SCM_RIGHTS**
   attached to at least one payload byte. It replies `OK\n` on that
   connection once the fd is received, then closes it and unlinks the path.
   Java side:
   ```java
   LocalSocket s = new LocalSocket();
   s.connect(new LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM));
   s.setFileDescriptorsForSend(new FileDescriptor[]{ engineFd });
   s.getOutputStream().write('F');           // fd rides with this byte
   // read "OK\n" before closing your copy of engineFd
   ```
2. `--connect-sock <path>`: bridge connects to a unix socket Java is
   listening on (`LocalServerSocket`), then the same SCM_RIGHTS + `OK\n`
   exchange happens.
3. `--tun-fd <n>`: use an already-inherited fd number (host testing, or if
   Java dup2's the fd into the child before exec).

### Framing

- `--framing packet` (default): one IP packet per `read()`/`write()` on the
  engine fd. Use a **SOCK_DGRAM socketpair**: give one end to the engine
  (in place of the VpnService TUN fd) and pass the other end to the bridge.
  Also correct for a real TUN fd.
- `--framing len16`: each packet is prefixed with a 2-byte big-endian
  length. Use only if the engine side must be a stream fd; the Java/engine
  side must then frame/unframe identically. A plain stream socketpair with
  `packet` framing will corrupt packet boundaries — do not do that.

## Stdout protocol / lifecycle

Stdout is machine-readable, one line each; logs go to stderr.

- `CONTROL_READY path=<path>` — only in `--control-sock` mode, before the fd
  is received. Connect and send the fd after seeing this (or just retry
  connect until the socket exists).
- `READY socks=127.0.0.1:10808 http=127.0.0.1:10809 mtu=1400 ips=10.8.0.2 dns=10.8.0.1 framing=packet`
  — listeners are up (`socks=off`/`http=off` if disabled; actual port shown
  for ephemeral). Only report "proxy active" to the user after this line.

Exit codes: `0` SIGTERM/SIGINT, `2` bad args / fd handoff / listen failure,
`3` packet pump died (engine fd EOF/error, or stdin EOF with
`--exit-on-stdin-eof`).

**Lifecycle caveat:** if the engine peer of a SOCK_DGRAM socketpair closes,
the bridge cannot detect it while idle (no EOF/HUP on datagram sockets; it
would only notice on the next write). Java owns both processes, so Java must
destroy the bridge when the engine stops. `--exit-on-stdin-eof` gives a
lifeline: keep the bridge's stdin pipe open and close it (or let the app
process die) to make the bridge exit with code 3.

Ordering: start the engine with its socketpair end first or the bridge
first — either works, packets just queue/drop until both are up — but only
advertise the proxy ports after `READY`. The `--ip`/`--dns`/`--mtu` values
must be the ones the engine negotiated (tunnel local address, pushed DNS,
engine MTU); if the engine renegotiates them (reconnect, rekey with new
address), restart the bridge with the new values.

## Protocol support

- SOCKS5 (RFC 1928): no-auth only; CONNECT for IPv4/IPv6/domain;
  UDP ASSOCIATE (IPv4/IPv6/domain destinations, replies carry the real
  source; FRAG != 0 datagrams dropped; association ends when the TCP
  control connection closes; one client IP per association). BIND returns
  `0x07` command-not-supported. Refused/unreachable map to `0x05/0x03/0x04`.
- HTTP proxy: `CONNECT host:port` (domain or IP, IPv6 literal in brackets)
  and plain HTTP in absolute-form or origin-form+Host. Plain HTTP is one
  request per connection (`Connection: close` is forced upstream, proxy
  headers stripped); keep-alive/pipelining on plain HTTP is not supported.
- DNS: domain targets are resolved **only** via `--dns` servers through the
  tunnel (UDP, TCP fallback on truncation — netstack resolver). If `--dns`
  is empty, domain targets fail; IP-literal targets still work. Java should
  pass the engine's pushed DNS, or a public resolver (it is still reached
  through the tunnel) if the engine pushed none.
- IPv6: works if an IPv6 `--ip` is given (SOCKS/HTTP/UDP, AAAA via tunnel
  DNS). With only an IPv4 `--ip`, IPv6 destinations fail — pass both
  families when the engine negotiated both. Source address selection is by
  destination family.
- MTU: netstack TCP MSS follows `--mtu`; packets larger than the engine
  path MTU are the engine's problem exactly as with a real TUN — pass the
  real value.
- Limits: 512 concurrent proxy connections; UDP associations idle out
  after 120 s (per-destination upstream after 180 s); dial timeout 30 s
  default. ICMP is not proxied (SOCKS/HTTP have no way to ask for it).
  Dialing the tunnel's own local IP loops inside the netstack
  (HandleLocal) instead of going to the engine.

## Build / test

`./build.sh` cross-compiles `GOOS=android GOARCH=arm64 CGO_ENABLED=0`
(stripped, `-trimpath`) into `app/src/main/jniLibs/arm64-v8a/libsocks2tun.so`
and runs the host tests first. It looks for Go in
`~/workspace/vpnclientproplus/toolchain/go/bin` or on `PATH`.

Host tests (`go test ./...`) run two netstacks back-to-back over a datagram
socketpair — bridge on one side, TCP/UDP echo + fake DNS + HTTP server on
the far side — and cover SOCKS CONNECT (IPv4/domain/IPv6/refused),
UDP ASSOCIATE (IPv4 + domain), HTTP CONNECT + plain, SCM_RIGHTS handoff,
and len16 framing.
