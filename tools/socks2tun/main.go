// socks2tun: userspace SOCKS5/HTTP proxy -> IP-packet bridge.
//
// It owns a gVisor netstack (via golang.zx2c4.com/wireguard/tun/netstack)
// whose "wire" side is an engine fd carrying raw IP packets (one packet per
// read/write, e.g. one end of an AF_UNIX SOCK_DGRAM socketpair whose other
// end is handed to a VPN engine that expects a TUN fd, or a real TUN fd).
// Local apps talk SOCKS5/HTTP to 127.0.0.1; every outbound connection is
// dialed through the netstack, so all traffic (including DNS for domain
// targets) leaves as IP packets on the engine fd and nowhere else.
//
// See README.md for the exact CLI / fd-passing protocol for Java integration.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const version = "1.0.0"

type ipList []netip.Addr

func (l *ipList) String() string {
	parts := make([]string, len(*l))
	for i, a := range *l {
		parts[i] = a.String()
	}
	return strings.Join(parts, ",")
}

func (l *ipList) Set(s string) error {
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		a, err := netip.ParseAddr(p)
		if err != nil {
			return fmt.Errorf("bad IP %q: %w", p, err)
		}
		*l = append(*l, a.Unmap())
	}
	return nil
}

type config struct {
	socksPort      int
	httpPort       int
	ips            ipList
	dns            ipList
	mtu            int
	tunFD          int
	controlSock    string // listen here, receive fd via SCM_RIGHTS
	connectSock    string // connect here, receive fd via SCM_RIGHTS
	framing        string // "packet" | "len16"
	dialTimeout    time.Duration
	verbose        bool
	exitOnStdinEOF bool
}

type bridge struct {
	cfg   config
	dev   tun.Device
	tnet  *netstack.Net
	eng   *os.File // engine packet fd
	log   *log.Logger
	sem   chan struct{}
	stats struct {
		sync.Mutex
		engIn, engOut, dropped uint64
	}
}

func main() {
	var cfg config
	fs := flag.NewFlagSet("socks2tun", flag.ContinueOnError)
	fs.IntVar(&cfg.socksPort, "socks-port", 10808, "SOCKS5 port on 127.0.0.1 (0=ephemeral, -1=disable)")
	fs.IntVar(&cfg.httpPort, "http-port", 10809, "HTTP proxy port on 127.0.0.1 (0=ephemeral, -1=disable)")
	fs.Var(&cfg.ips, "ip", "tunnel local IP, repeatable/comma-separated (at least one required)")
	fs.Var(&cfg.dns, "dns", "DNS server IP reachable through the tunnel, repeatable/comma-separated")
	fs.IntVar(&cfg.mtu, "mtu", 1400, "tunnel MTU")
	fs.IntVar(&cfg.tunFD, "tun-fd", -1, "inherited engine packet fd number")
	fs.StringVar(&cfg.controlSock, "control-sock", "", "unix socket path to listen on; peer sends engine fd via SCM_RIGHTS")
	fs.StringVar(&cfg.connectSock, "connect-sock", "", "unix socket path to connect to; peer sends engine fd via SCM_RIGHTS")
	fs.StringVar(&cfg.framing, "framing", "packet", "engine fd framing: packet (1 packet/read+write) or len16 (2-byte BE length prefix, for stream fds)")
	fs.DurationVar(&cfg.dialTimeout, "dial-timeout", 30*time.Second, "outbound dial timeout")
	fs.BoolVar(&cfg.verbose, "verbose", false, "log every connection to stderr")
	fs.BoolVar(&cfg.exitOnStdinEOF, "exit-on-stdin-eof", false, "exit when stdin reaches EOF (supervisor lifeline: a SOCK_DGRAM engine peer closing is otherwise undetectable)")
	showVer := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if *showVer {
		fmt.Println("socks2tun", version)
		return
	}
	if err := validate(&cfg); err != nil {
		fmt.Fprintln(os.Stderr, "socks2tun:", err)
		fs.Usage()
		os.Exit(2)
	}

	eng, err := acquireEngineFD(&cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "socks2tun: engine fd:", err)
		os.Exit(2)
	}

	b, err := newBridge(cfg, eng)
	if err != nil {
		fmt.Fprintln(os.Stderr, "socks2tun:", err)
		os.Exit(2)
	}

	socksAddr, httpAddr, err := b.listen()
	if err != nil {
		fmt.Fprintln(os.Stderr, "socks2tun:", err)
		os.Exit(2)
	}
	// Machine-readable readiness line on stdout; logs go to stderr.
	fmt.Printf("READY socks=%s http=%s mtu=%d ips=%s dns=%s framing=%s\n",
		addrOrOff(socksAddr), addrOrOff(httpAddr), cfg.mtu, cfg.ips.String(), cfg.dns.String(), cfg.framing)

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	fatal := make(chan error, 2)
	go func() { fatal <- b.pumpEngineToStack() }()
	go func() { fatal <- b.pumpStackToEngine() }()
	if cfg.exitOnStdinEOF {
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			fatal <- errors.New("stdin EOF (supervisor gone)")
		}()
	}

	select {
	case s := <-sig:
		b.log.Printf("signal %v, shutting down", s)
		b.close()
	case err := <-fatal:
		// Engine fd EOF/error means the VPN engine died or closed the
		// tunnel: there is nothing useful left to proxy, exit nonzero so
		// the supervisor notices.
		fmt.Fprintf(os.Stderr, "socks2tun: FATAL packet pump: %v\n", err)
		b.close()
		os.Exit(3)
	}
}

func addrOrOff(a net.Addr) string {
	if a == nil {
		return "off"
	}
	return a.String()
}

func validate(cfg *config) error {
	if len(cfg.ips) == 0 {
		return errors.New("at least one --ip (tunnel local address) is required")
	}
	if cfg.mtu < 576 || cfg.mtu > 65535 {
		return fmt.Errorf("--mtu %d out of range 576..65535", cfg.mtu)
	}
	for _, p := range []int{cfg.socksPort, cfg.httpPort} {
		if p < -1 || p > 65535 {
			return fmt.Errorf("bad port %d", p)
		}
	}
	if cfg.socksPort < 0 && cfg.httpPort < 0 {
		return errors.New("both proxies disabled")
	}
	modes := 0
	if cfg.tunFD >= 0 {
		modes++
	}
	if cfg.controlSock != "" {
		modes++
	}
	if cfg.connectSock != "" {
		modes++
	}
	if modes != 1 {
		return errors.New("exactly one of --tun-fd, --control-sock, --connect-sock is required")
	}
	if cfg.framing != "packet" && cfg.framing != "len16" {
		return fmt.Errorf("bad --framing %q", cfg.framing)
	}
	return nil
}

// acquireEngineFD returns the packet fd, announcing CONTROL_READY on stdout
// first when the peer has to connect to us.
func acquireEngineFD(cfg *config) (*os.File, error) {
	switch {
	case cfg.tunFD >= 0:
		return os.NewFile(uintptr(cfg.tunFD), "engine"), nil
	case cfg.controlSock != "":
		_ = os.Remove(cfg.controlSock) // stale socket from a previous run
		ln, err := net.Listen("unix", cfg.controlSock)
		if err != nil {
			return nil, err
		}
		defer ln.Close()
		defer os.Remove(cfg.controlSock)
		fmt.Printf("CONTROL_READY path=%s\n", cfg.controlSock)
		conn, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return recvFD(conn)
	default: // connectSock
		conn, err := net.Dial("unix", cfg.connectSock)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return recvFD(conn)
	}
}

// recvFD reads one SCM_RIGHTS message. The sender must attach the fd to at
// least one payload byte (Android LocalSocket.sendFileDescriptorsForSend
// followed by write('F') does exactly this). We reply "OK\n" so the sender
// knows the fd landed before it closes its copy.
func recvFD(conn net.Conn) (*os.File, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, errors.New("control connection is not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var fd int = -1
	var recvErr error
	err = raw.Read(func(cfd uintptr) bool {
		buf := make([]byte, 64)
		oob := make([]byte, unix.CmsgSpace(4))
		_, oobn, _, _, e := unix.Recvmsg(int(cfd), buf, oob, 0)
		if e == unix.EAGAIN || e == unix.EWOULDBLOCK {
			return false // not ready yet; runtime poller will retry
		}
		if e != nil {
			recvErr = e
			return true
		}
		scms, e := unix.ParseSocketControlMessage(oob[:oobn])
		if e != nil || len(scms) == 0 {
			recvErr = fmt.Errorf("no SCM_RIGHTS in control message: %v", e)
			return true
		}
		fds, e := unix.ParseUnixRights(&scms[0])
		if e != nil || len(fds) == 0 {
			recvErr = fmt.Errorf("no fd in SCM_RIGHTS: %v", e)
			return true
		}
		fd = fds[0]
		for _, extra := range fds[1:] {
			unix.Close(extra)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if recvErr != nil {
		return nil, recvErr
	}
	if fd < 0 {
		return nil, errors.New("control peer closed without sending an fd")
	}
	_, _ = conn.Write([]byte("OK\n"))
	return os.NewFile(uintptr(fd), "engine"), nil
}

func newBridge(cfg config, eng *os.File) (*bridge, error) {
	dev, tnet, err := netstack.CreateNetTUN(cfg.ips, cfg.dns, cfg.mtu)
	if err != nil {
		return nil, err
	}
	return &bridge{
		cfg: cfg, dev: dev, tnet: tnet, eng: eng,
		log: log.New(os.Stderr, "socks2tun ", log.LstdFlags),
		sem: make(chan struct{}, 512),
	}, nil
}

func (b *bridge) close() {
	_ = b.eng.Close()
	_ = b.dev.Close()
}

func (b *bridge) listen() (socksAddr, httpAddr net.Addr, err error) {
	if b.cfg.socksPort >= 0 {
		ln, e := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(b.cfg.socksPort)))
		if e != nil {
			return nil, nil, fmt.Errorf("socks listen: %w", e)
		}
		socksAddr = ln.Addr()
		go b.acceptLoop(ln, b.handleSocks)
	}
	if b.cfg.httpPort >= 0 {
		ln, e := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(b.cfg.httpPort)))
		if e != nil {
			return nil, nil, fmt.Errorf("http listen: %w", e)
		}
		httpAddr = ln.Addr()
		go b.acceptLoop(ln, b.handleHTTP)
	}
	return socksAddr, httpAddr, nil
}

func (b *bridge) acceptLoop(ln net.Listener, h func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			b.log.Printf("accept: %v", err)
			return
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
		}
		select {
		case b.sem <- struct{}{}:
			go func() {
				defer func() { <-b.sem }()
				defer c.Close()
				h(c)
			}()
		default:
			b.log.Printf("connection limit reached, dropping %v", c.RemoteAddr())
			c.Close()
		}
	}
}

// ---- packet pumps ----

func (b *bridge) readPacket(buf []byte) ([]byte, error) {
	if b.cfg.framing == "len16" {
		var hdr [2]byte
		if _, err := io.ReadFull(b.eng, hdr[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n == 0 || n > len(buf) {
			return nil, fmt.Errorf("bad len16 packet length %d", n)
		}
		if _, err := io.ReadFull(b.eng, buf[:n]); err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	n, err := b.eng.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (b *bridge) writePacket(pkt []byte) error {
	if b.cfg.framing == "len16" {
		if len(pkt) > 65535 {
			return fmt.Errorf("packet too large for len16: %d", len(pkt))
		}
		frame := make([]byte, 2+len(pkt))
		binary.BigEndian.PutUint16(frame, uint16(len(pkt)))
		copy(frame[2:], pkt)
		_, err := b.eng.Write(frame)
		return err
	}
	_, err := b.eng.Write(pkt)
	return err
}

func validIPPacket(pkt []byte) bool {
	if len(pkt) < 1 {
		return false
	}
	switch pkt[0] >> 4 {
	case 4:
		return len(pkt) >= 20
	case 6:
		return len(pkt) >= 40
	}
	return false
}

func (b *bridge) pumpEngineToStack() error {
	buf := make([]byte, 65536)
	for {
		pkt, err := b.readPacket(buf)
		if err != nil {
			return fmt.Errorf("engine read: %w", err)
		}
		if !validIPPacket(pkt) {
			b.stats.Lock()
			b.stats.dropped++
			b.stats.Unlock()
			continue
		}
		// netstack copies the packet (MakeWithData), buf reuse is safe.
		if _, err := b.dev.Write([][]byte{pkt}, 0); err != nil {
			b.stats.Lock()
			b.stats.dropped++
			b.stats.Unlock()
			if b.cfg.verbose {
				b.log.Printf("stack write drop: %v", err)
			}
			continue
		}
		b.stats.Lock()
		b.stats.engIn++
		b.stats.Unlock()
	}
}

func (b *bridge) pumpStackToEngine() error {
	buf := make([]byte, 65536)
	bufs := [][]byte{buf}
	sizes := make([]int, 1)
	for {
		n, err := b.dev.Read(bufs, sizes, 0)
		if err != nil {
			return fmt.Errorf("stack read: %w", err)
		}
		for i := 0; i < n; i++ {
			pkt := bufs[i][:sizes[i]]
			if !validIPPacket(pkt) {
				continue
			}
			if err := b.writePacket(pkt); err != nil {
				return fmt.Errorf("engine write: %w", err)
			}
			b.stats.Lock()
			b.stats.engOut++
			b.stats.Unlock()
		}
	}
}

// ---- shared dialing / relay ----

func (b *bridge) dialTCP(host string, port int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), b.cfg.dialTimeout)
	defer cancel()
	// netstack DialContext resolves hostnames with the tunnel DNS servers
	// only; nothing is ever resolved or dialed on the host network.
	return b.tnet.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// relay copies both ways with half-close propagation.
func relay(a net.Conn, aSrc io.Reader, bConn net.Conn) {
	done := make(chan bool, 2) // true = client->upstream finished
	cp := func(dst net.Conn, src io.Reader, fromClient bool) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- fromClient
	}
	go cp(bConn, aSrc, true)
	go cp(a, bConn, false)
	if <-done {
		// Client half-closed: let the upstream response drain, bounded.
		_ = a.SetReadDeadline(time.Now().Add(60 * time.Second))
		_ = bConn.SetReadDeadline(time.Now().Add(60 * time.Second))
		<-done
	}
	// Upstream closed first (or drain finished): closing both gives the
	// client a prompt EOF instead of hanging on its upload side.
	_ = a.Close()
	_ = bConn.Close()
}

// ---- SOCKS5 (RFC 1928, no-auth, CONNECT + UDP ASSOCIATE) ----

const (
	socksOK          = 0x00
	socksGeneralFail = 0x01
	socksNotAllowed  = 0x02
	socksNetUnreach  = 0x03
	socksHostUnreach = 0x04
	socksConnRefused = 0x05
	socksCmdNotSupp  = 0x07
	socksAddrNotSupp = 0x08
)

func (b *bridge) handleSocks(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
		}
	}
	if !noAuth {
		_, _ = c.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	cmd, atyp := req[1], req[3]
	host, port, err := readSocksAddr(br, atyp)
	if err != nil {
		socksReply(c, socksAddrNotSupp, nil)
		return
	}
	switch cmd {
	case 0x01: // CONNECT
		up, err := b.dialTCP(host, port)
		if err != nil {
			if b.cfg.verbose {
				b.log.Printf("socks connect %s:%d: %v", host, port, err)
			}
			socksReply(c, socksErrCode(err), nil)
			return
		}
		defer up.Close()
		if err := socksReply(c, socksOK, up.LocalAddr()); err != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		relay(c, br, up)
	case 0x03: // UDP ASSOCIATE
		b.socksUDPAssociate(c, br)
	default:
		socksReply(c, socksCmdNotSupp, nil)
	}
}

func readSocksAddr(r io.Reader, atyp byte) (host string, port int, err error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err = io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4([4]byte(b)).String()
	case 0x04:
		b := make([]byte, 16)
		if _, err = io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16([16]byte(b)).String()
	case 0x03:
		var lb [1]byte
		if _, err = io.ReadFull(r, lb[:]); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(lb[0]))
		if _, err = io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	default:
		return "", 0, fmt.Errorf("bad atyp %d", atyp)
	}
	var pb [2]byte
	if _, err = io.ReadFull(r, pb[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pb[:])), nil
}

func socksReply(c net.Conn, code byte, bnd net.Addr) error {
	ip := netip.MustParseAddr("127.0.0.1")
	port := 0
	if ta, ok := bnd.(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			ip = a.Unmap()
		}
		port = ta.Port
	}
	if ua, ok := bnd.(*net.UDPAddr); ok {
		if a, ok := netip.AddrFromSlice(ua.IP); ok {
			ip = a.Unmap()
		}
		port = ua.Port
	}
	var buf []byte
	if ip.Is4() {
		buf = []byte{0x05, code, 0x00, 0x01}
		b4 := ip.As4()
		buf = append(buf, b4[:]...)
	} else {
		buf = []byte{0x05, code, 0x00, 0x04}
		b16 := ip.As16()
		buf = append(buf, b16[:]...)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(port))
	_, err := c.Write(buf)
	return err
}

func socksErrCode(err error) byte {
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused") || strings.Contains(s, "connection was refused"):
		return socksConnRefused
	case strings.Contains(s, "no route"), strings.Contains(s, "network is unreachable"):
		return socksNetUnreach
	case strings.Contains(s, "no such host"), strings.Contains(s, "DNS"), strings.Contains(s, "dns"):
		return socksHostUnreach
	default:
		return socksGeneralFail
	}
}

// socksUDPAssociate relays UDP datagrams until the TCP control conn closes.
func (b *bridge) socksUDPAssociate(c net.Conn, br *bufio.Reader) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		socksReply(c, socksGeneralFail, nil)
		return
	}
	defer udp.Close()
	if err := socksReply(c, socksOK, udp.LocalAddr()); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	// Association dies with the control connection (RFC 1928 §7).
	// mu guards udpConn because it is swapped for a connected socket
	// (same local address) once the client is known; replies then go
	// through Write on a connected socket and the kernel filters the
	// source for us.
	var connMu sync.Mutex
	udpConn := udp
	go func() {
		_, _ = io.Copy(io.Discard, br)
		connMu.Lock()
		udpConn.Close()
		connMu.Unlock()
	}()

	type upstream struct {
		conn     net.Conn // gonet UDP conn; Read/Write are datagram-wise
		lastUsed time.Time
	}
	var mu sync.Mutex
	ups := map[netip.AddrPort]*upstream{}
	defer func() {
		mu.Lock()
		for _, u := range ups {
			u.conn.Close()
		}
		mu.Unlock()
	}()

	buf := make([]byte, 65536)
	var client *net.UDPAddr
	for {
		connMu.Lock()
		cur := udpConn
		connMu.Unlock()
		_ = cur.SetReadDeadline(time.Now().Add(120 * time.Second))
		n, src, err := cur.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if client == nil {
			client = src
			// Swap the listening socket for one connected to the client,
			// keeping the same local address the client was told about.
			local := cur.LocalAddr().(*net.UDPAddr)
			_ = cur.Close()
			connected, err := net.DialUDP("udp", local, client)
			if err != nil {
				return
			}
			connMu.Lock()
			udpConn = connected
			connMu.Unlock()
			defer connected.Close()
		} else if !src.IP.Equal(client.IP) {
			continue // only the associating client may use this relay
		}
		// Header: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT, then payload.
		if n < 4 || buf[2] != 0 { // fragmented datagrams unsupported: drop
			continue
		}
		host, port, hdrLen, err := parseSocksUDPHeader(buf[:n])
		if err != nil {
			continue
		}
		dst, err := b.resolveUDP(host, port)
		if err != nil {
			if b.cfg.verbose {
				b.log.Printf("socks udp resolve %s:%d: %v", host, port, err)
			}
			continue
		}
		mu.Lock()
		u := ups[dst]
		if u == nil {
			uc, err := b.tnet.DialUDPAddrPort(netip.AddrPort{}, dst)
			if err != nil {
				mu.Unlock()
				continue
			}
			u = &upstream{conn: uc}
			ups[dst] = u
			go func(dst netip.AddrPort, uc net.Conn) {
				rbuf := make([]byte, 65536)
				for {
					_ = uc.SetReadDeadline(time.Now().Add(180 * time.Second))
					rn, err := uc.Read(rbuf)
					if err != nil {
						mu.Lock()
						delete(ups, dst)
						mu.Unlock()
						uc.Close()
						return
					}
					hdr := socksUDPHeader(dst)
					connMu.Lock()
					wc := udpConn
					connMu.Unlock()
					if _, err := wc.Write(append(hdr, rbuf[:rn]...)); err != nil && b.cfg.verbose {
						b.log.Printf("socks udp reply to %v: %v", client, err)
					} else if b.cfg.verbose {
						b.log.Printf("socks udp reply %v -> %v %d bytes", dst, client, rn)
					}
				}
			}(dst, uc)
		}
		u.lastUsed = time.Now()
		mu.Unlock()
		if _, err := u.conn.Write(buf[hdrLen:n]); err != nil && b.cfg.verbose {
			b.log.Printf("socks udp write %v: %v", dst, err)
		} else if b.cfg.verbose {
			b.log.Printf("socks udp %v -> %v %d bytes", src, dst, n-hdrLen)
		}
	}
}

func parseSocksUDPHeader(p []byte) (host string, port, hdrLen int, err error) {
	r := &sliceReader{b: p[4:]}
	host, port, err = readSocksAddr(r, p[3])
	if err != nil {
		return "", 0, 0, err
	}
	return host, port, 4 + r.off, nil
}

type sliceReader struct {
	b   []byte
	off int
}

func (s *sliceReader) Read(p []byte) (int, error) {
	if s.off+len(p) > len(s.b) {
		return 0, io.ErrUnexpectedEOF
	}
	copy(p, s.b[s.off:])
	s.off += len(p)
	return len(p), nil
}

func socksUDPHeader(dst netip.AddrPort) []byte {
	var buf []byte
	if dst.Addr().Is4() {
		buf = []byte{0, 0, 0, 0x01}
		b4 := dst.Addr().As4()
		buf = append(buf, b4[:]...)
	} else {
		buf = []byte{0, 0, 0, 0x04}
		b16 := dst.Addr().As16()
		buf = append(buf, b16[:]...)
	}
	return binary.BigEndian.AppendUint16(buf, dst.Port())
}

func (b *bridge) resolveUDP(host string, port int) (netip.AddrPort, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a.Unmap(), uint16(port)), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), b.cfg.dialTimeout)
	defer cancel()
	addrs, err := b.tnet.LookupContextHost(ctx, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	// Prefer a family we actually have a local address for.
	want6 := true
	for _, ip := range b.cfg.ips {
		if ip.Is4() {
			want6 = false
		}
	}
	var fallback netip.Addr
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.Is6() == want6 {
			return netip.AddrPortFrom(a, uint16(port)), nil
		}
		if !fallback.IsValid() {
			fallback = a
		}
	}
	if fallback.IsValid() {
		return netip.AddrPortFrom(fallback, uint16(port)), nil
	}
	return netip.AddrPort{}, fmt.Errorf("no addresses for %s", host)
}

// ---- HTTP proxy (CONNECT + plain absolute/origin form) ----

func (b *bridge) handleHTTP(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			httpError(c, http.StatusBadRequest)
			return
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			httpError(c, http.StatusBadRequest)
			return
		}
		up, err := b.dialTCP(host, port)
		if err != nil {
			if b.cfg.verbose {
				b.log.Printf("http connect %s: %v", req.Host, err)
			}
			httpError(c, http.StatusBadGateway)
			return
		}
		defer up.Close()
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		relay(c, br, up)
		return
	}

	// Plain HTTP: absolute-form (proxy style) or origin-form + Host.
	hostport := req.URL.Host
	if hostport == "" {
		hostport = req.Host
	}
	if hostport == "" {
		httpError(c, http.StatusBadRequest)
		return
	}
	host, port := hostport, 80
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = h
		port, _ = strconv.Atoi(p)
	} else {
		host = strings.Trim(hostport, "[]")
	}
	up, err := b.dialTCP(host, port)
	if err != nil {
		if b.cfg.verbose {
			b.log.Printf("http %s %s: %v", req.Method, hostport, err)
		}
		httpError(c, http.StatusBadGateway)
		return
	}
	defer up.Close()
	// Rewrite to origin-form, drop proxy headers, one request per conn.
	req.URL.Scheme, req.URL.Host = "", ""
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Close = true
	if err := req.Write(up); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	// Request (incl. any already-buffered body) is written; now relay the
	// response and any remaining client bytes raw.
	relay(c, br, up)
}

func httpError(c net.Conn, code int) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		code, http.StatusText(code))
}
