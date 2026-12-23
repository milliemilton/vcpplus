package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// setup builds: client --socks/http--> bridge netstack (10.9.0.1)
//
//	==packet fd (unix dgram socketpair)==> server netstack (10.9.0.2)
//
// with TCP/UDP echo, a fake DNS server and an HTTP server on the far side.
func setup(t *testing.T) (socksAddr, httpAddr string) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	engSide := os.NewFile(uintptr(fds[0]), "engine-side")
	srvSide := os.NewFile(uintptr(fds[1]), "server-side")

	srvDev, srvNet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("fd00::2")}, nil, 1400)
	if err != nil {
		t.Fatal(err)
	}
	// Pump server-side fd <-> server netstack (plays the VPN engine+peer).
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := srvSide.Read(buf)
			if err != nil {
				return
			}
			if validIPPacket(buf[:n]) {
				_, _ = srvDev.Write([][]byte{buf[:n]}, 0)
			}
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		sizes := make([]int, 1)
		for {
			n, err := srvDev.Read([][]byte{buf}, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				_, _ = srvSide.Write(buf[:sizes[i]])
			}
		}
	}()

	// Far-side services.
	echo := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}
	for _, a := range []string{"10.9.0.2:7001", "[fd00::2]:7001"} {
		ln, err := srvNet.ListenTCPAddrPort(netip.MustParseAddrPort(a))
		if err != nil {
			t.Fatal(err)
		}
		go echo(ln)
	}
	udpEcho, err := srvNet.ListenUDPAddrPort(netip.MustParseAddrPort("10.9.0.2:7002"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, src, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(append([]byte("udp:"), buf[:n]...), src)
		}
	}()
	dnsSrv, err := srvNet.ListenUDPAddrPort(netip.MustParseAddrPort("10.9.0.2:53"))
	if err != nil {
		t.Fatal(err)
	}
	go fakeDNS(dnsSrv)
	httpLn, err := srvNet.ListenTCPAddrPort(netip.MustParseAddrPort("10.9.0.2:7003"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = http.Serve(httpLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "hello %s", r.URL.Path)
		}))
	}()

	cfg := config{
		socksPort: 0, httpPort: 0, mtu: 1400, framing: "packet",
		ips:         ipList{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("fd00::1")},
		dns:         ipList{netip.MustParseAddr("10.9.0.2")},
		dialTimeout: 10 * time.Second, verbose: true,
	}
	b, err := newBridge(cfg, engSide)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = b.pumpEngineToStack() }()
	go func() { _ = b.pumpStackToEngine() }()
	sa, ha, err := b.listen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b.close()
		_ = srvSide.Close()
		_ = srvDev.Close()
	})
	return sa.String(), ha.String()
}

// fakeDNS answers A -> 10.9.0.2, AAAA -> fd00::2 for any name.
func fakeDNS(c interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
}) {
	buf := make([]byte, 2048)
	for {
		n, src, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		// Find end of QNAME.
		i := 12
		for i < n && buf[i] != 0 {
			i += int(buf[i]) + 1
		}
		qEnd := i + 5 // root label + qtype + qclass
		if qEnd > n {
			continue
		}
		qtype := binary.BigEndian.Uint16(buf[qEnd-4:])
		resp := make([]byte, 0, 512)
		resp = append(resp, buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
		resp = append(resp, buf[12:qEnd]...)
		resp = append(resp, 0xc0, 0x0c)
		resp = binary.BigEndian.AppendUint16(resp, qtype)
		resp = binary.BigEndian.AppendUint16(resp, 1)  // IN
		resp = binary.BigEndian.AppendUint32(resp, 60) // TTL
		if qtype == 28 {
			resp = binary.BigEndian.AppendUint16(resp, 16)
			a := netip.MustParseAddr("fd00::2").As16()
			resp = append(resp, a[:]...)
		} else {
			resp = binary.BigEndian.AppendUint16(resp, 4)
			resp = append(resp, 10, 9, 0, 2)
		}
		_, _ = c.WriteTo(resp, src)
	}
}

func socksDial(t *testing.T, socksAddr string, atyp byte, addr []byte, port int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0x00 {
		t.Fatalf("method reply %v %v", resp, err)
	}
	req := []byte{0x05, 0x01, 0x00, atyp}
	req = append(req, addr...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0x00 {
		t.Fatalf("socks reply code %#x", head[1])
	}
	skip := map[byte]int{0x01: 4, 0x04: 16}[head[3]]
	if head[3] == 0x03 {
		lb := make([]byte, 1)
		_, _ = io.ReadFull(c, lb)
		skip = int(lb[0])
	}
	if _, err := io.ReadFull(c, make([]byte, skip+2)); err != nil {
		t.Fatal(err)
	}
	return c
}

func echoRoundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

func TestSocksConnectIPv4DomainIPv6(t *testing.T) {
	socksAddr, _ := setup(t)
	c := socksDial(t, socksAddr, 0x01, []byte{10, 9, 0, 2}, 7001)
	echoRoundTrip(t, c, "ping-ipv4")
	c.Close()

	c = socksDial(t, socksAddr, 0x03, append([]byte{9}, "echo.test"...), 7001)
	echoRoundTrip(t, c, "ping-domain-via-tunnel-dns")
	c.Close()

	a6 := netip.MustParseAddr("fd00::2").As16()
	c = socksDial(t, socksAddr, 0x04, a6[:], 7001)
	echoRoundTrip(t, c, "ping-ipv6")
	c.Close()
}

func TestSocksConnectRefused(t *testing.T) {
	socksAddr, _ := setup(t)
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(c, make([]byte, 2))
	_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 10, 9, 0, 2, 0x1f, 0x3f}) // :7999
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] == 0x00 {
		t.Fatal("expected failure reply for closed port")
	}
	t.Logf("refused reply code %#x", head[1])
}

func TestSocksUDPAssociate(t *testing.T) {
	socksAddr, _ := setup(t)
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(c, make([]byte, 2))
	_, _ = c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil || head[1] != 0 {
		t.Fatalf("udp associate reply %v %v", head, err)
	}
	bnd := make([]byte, 6)
	if _, err := io.ReadFull(c, bnd); err != nil {
		t.Fatal(err)
	}
	relayAddr := &net.UDPAddr{IP: net.IP(bnd[:4]), Port: int(binary.BigEndian.Uint16(bnd[4:]))}
	udp, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(10 * time.Second))
	// IPv4 destination.
	pkt := append([]byte{0, 0, 0, 0x01, 10, 9, 0, 2}, binary.BigEndian.AppendUint16(nil, 7002)...)
	pkt = append(pkt, "hello-udp"...)
	if _, err := udp.Write(pkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(buf[:n]), "udp:hello-udp") {
		t.Fatalf("udp reply %q", buf[:n])
	}
	// Domain destination (resolved via tunnel DNS).
	pkt = []byte{0, 0, 0, 0x03, 9}
	pkt = append(pkt, "echo.test"...)
	pkt = binary.BigEndian.AppendUint16(pkt, 7002)
	pkt = append(pkt, "by-name"...)
	if _, err := udp.Write(pkt); err != nil {
		t.Fatal(err)
	}
	n, err = udp.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(buf[:n]), "udp:by-name") {
		t.Fatalf("udp domain reply %q", buf[:n])
	}
}

func TestHTTPConnectAndPlain(t *testing.T) {
	_, httpAddr := setup(t)
	c, err := net.DialTimeout("tcp", httpAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT 10.9.0.2:7001 HTTP/1.1\r\nHost: 10.9.0.2:7001\r\n\r\n")
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT status %q %v", line, err)
	}
	for { // drain headers
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(c, "via-connect"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("via-connect"))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "via-connect" {
		t.Fatalf("connect echo %q %v", got, err)
	}
	c.Close()

	// Plain absolute-form through tunnel DNS.
	c, err = net.DialTimeout("tcp", httpAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET http://echo.test:7003/world HTTP/1.1\r\nHost: echo.test:7003\r\nProxy-Connection: keep-alive\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "hello /world" {
		t.Fatalf("plain http %d %q", resp.StatusCode, body)
	}
}

func TestRecvFDViaSCMRights(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "s2t")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sockPath := dir + "/ctl.sock"
	cfg := config{controlSock: sockPath, tunFD: -1}
	type res struct {
		f   *os.File
		err error
	}
	ch := make(chan res, 1)
	go func() {
		f, err := acquireEngineFD(&cfg)
		ch <- res{f, err}
	}()
	// Wait for the listener, then send one end of a dgram socketpair.
	var conn net.Conn
	var dialErr error
	for i := 0; i < 100; i++ {
		select {
		case r := <-ch:
			t.Fatalf("acquireEngineFD returned early: %v", r.err)
		default:
		}
		conn, dialErr = net.Dial("unix", sockPath)
		if dialErr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("control socket never appeared: %v (path %s)", dialErr, sockPath)
	}
	defer conn.Close()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	uc := conn.(*net.UnixConn)
	raw, _ := uc.SyscallConn()
	_ = raw.Write(func(cfd uintptr) bool {
		err = unix.Sendmsg(int(cfd), []byte{'F'}, unix.UnixRights(pair[0]), nil, 0)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	ok := make([]byte, 3)
	if _, err := io.ReadFull(conn, ok); err != nil || string(ok) != "OK\n" {
		t.Fatalf("ack %q %v", ok, err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.f.Close()
	// The received fd must be the socketpair end: ping through it.
	other := os.NewFile(uintptr(pair[1]), "other")
	defer other.Close()
	if _, err := r.f.Write([]byte("fd-ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = other.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := other.Read(buf)
	if err != nil || string(buf[:n]) != "fd-ping" {
		t.Fatalf("through received fd: %q %v", buf[:n], err)
	}
}

func TestLen16Framing(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	a := &bridge{cfg: config{framing: "len16"}, eng: os.NewFile(uintptr(pair[0]), "a")}
	b := &bridge{cfg: config{framing: "len16"}, eng: os.NewFile(uintptr(pair[1]), "b")}
	defer a.eng.Close()
	defer b.eng.Close()
	pkt := []byte{0x45, 0, 0, 20, 1, 2, 3}
	go func() { _ = a.writePacket(pkt); _ = a.writePacket(pkt) }()
	buf := make([]byte, 65536)
	for i := 0; i < 2; i++ {
		got, err := b.readPacket(buf)
		if err != nil || string(got) != string(pkt) {
			t.Fatalf("len16 packet %d: %v %v", i, got, err)
		}
	}
}
