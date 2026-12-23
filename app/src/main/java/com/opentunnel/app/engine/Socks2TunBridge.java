package com.opentunnel.app.engine;

import android.content.Context;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.OsConstants;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Shared Java side of the socks2tun bridge (tools/socks2tun/README.md):
 * a Go PIE executable shipped as {@code libsocks2tun.so} in nativeLibraryDir.
 *
 * Proxy mode for TUN-only engines (OpenVPN, OpenConnect, IKEv2, SSTP,
 * AmneziaWG): a SOCK_DGRAM socketpair replaces the VpnService TUN. One end
 * goes to the engine (raw IP packets, one packet per read/write), the other
 * end is handed to the bridge over a unix control socket via SCM_RIGHTS.
 * The bridge owns a gVisor netstack and exposes SOCKS5/HTTP on 127.0.0.1
 * only; domain targets are resolved via the tunnel DNS, through the tunnel.
 *
 * No VpnService.Builder.establish() and no protect() are involved in proxy
 * mode: nothing is routed into a TUN, so engine sockets use the normal
 * network exactly like any other app socket.
 *
 * {@link #start} blocks until the bridge prints its READY line (listeners
 * up) or fails/times out, so callers can gate "connected" on the proxy
 * actually listening. {@link #stop} closes the stdin lifeline
 * (--exit-on-stdin-eof) and destroys the process; the bridge cannot detect
 * a datagram peer closing while idle, so the owner must always stop it.
 */
public final class Socks2TunBridge {

    public static final String BINARY_NAME = "libsocks2tun.so";
    public static final int DEFAULT_MTU = 1400;
    public static final String FALLBACK_DNS = "1.1.1.1";
    private static final long READY_TIMEOUT_MS = 15_000L;

    public interface Listener {
        void onLog(String line);

        /** Bridge process exited without {@link #stop()} being called. */
        default void onUnexpectedExit(int exitCode) {
        }
    }

    /** Parsed bridge READY line. Addresses are "127.0.0.1:port" or null when off. */
    public static final class Ready {
        public final String socksAddr;
        public final String httpAddr;
        public final int mtu;
        public final List<String> ips;
        public final List<String> dns;

        Ready(String socksAddr, String httpAddr, int mtu, List<String> ips, List<String> dns) {
            this.socksAddr = socksAddr;
            this.httpAddr = httpAddr;
            this.mtu = mtu;
            this.ips = ips;
            this.dns = dns;
        }

        public String socksUrl() {
            return socksAddr == null ? null : "socks5://" + socksAddr;
        }

        public String httpUrl() {
            return httpAddr == null ? null : "http://" + httpAddr;
        }
    }

    /** Bridge launch configuration (engine-negotiated IP/DNS/MTU + proxy ports). */
    public static final class Config {
        public final List<String> ips = new ArrayList<>();
        public final List<String> dns = new ArrayList<>();
        public int mtu = DEFAULT_MTU;
        public int socksPort = 10808;
        public int httpPort = 10809;
        public boolean localhostOnly = true;
        /** Short tag for log lines / control socket / status file names. */
        public String tag = "proxy";

        public Config addIps(Iterable<String> values) {
            if (values != null) for (String v : values) addIp(v);
            return this;
        }

        public Config addIp(String ip) {
            if (ip == null) return this;
            String t = ip.trim();
            // Strip a CIDR suffix if the caller passed one.
            int slash = t.indexOf('/');
            if (slash > 0) t = t.substring(0, slash);
            if (!t.isEmpty() && !ips.contains(t)) ips.add(t);
            return this;
        }

        public Config addDns(Iterable<String> values) {
            if (values != null) for (String v : values) addDns(v);
            return this;
        }

        public Config addDns(String server) {
            if (server == null) return this;
            String t = server.trim();
            if (!t.isEmpty() && isIpLiteral(t) && !dns.contains(t)) dns.add(t);
            return this;
        }
    }

    /**
     * Cross-process proxy-mode descriptor: written by the main process before
     * connecting IKEv2/SSTP (whose engines live in :ikev2 / :sstp processes)
     * and read by the bridge host in that process. A plain file in filesDir —
     * SharedPreferences are not safe to share across processes.
     */
    public static final class Descriptor {
        public boolean proxy;
        public int socksPort = 10808;
        public int httpPort = 10809;
        public boolean localhostOnly = true;

        public Descriptor() {
        }

        public Descriptor(boolean proxy, int socksPort, int httpPort, boolean localhostOnly) {
            this.proxy = proxy;
            this.socksPort = socksPort;
            this.httpPort = httpPort;
            this.localhostOnly = localhostOnly;
        }

        public String serialize() {
            return "proxy=" + (proxy ? "1" : "0") + "\n"
                    + "socksPort=" + socksPort + "\n"
                    + "httpPort=" + httpPort + "\n"
                    + "localhostOnly=" + (localhostOnly ? "1" : "0") + "\n";
        }

        /** Tolerant parse: unknown/garbled lines are ignored, missing file = VPN mode. */
        public static Descriptor parse(String text) {
            Descriptor d = new Descriptor();
            if (text == null) return d;
            for (String line : text.split("\n")) {
                int eq = line.indexOf('=');
                if (eq <= 0) continue;
                String key = line.substring(0, eq).trim();
                String value = line.substring(eq + 1).trim();
                try {
                    switch (key) {
                        case "proxy":
                            d.proxy = "1".equals(value) || "true".equalsIgnoreCase(value);
                            break;
                        case "socksPort":
                            d.socksPort = sanitizePort(Integer.parseInt(value), d.socksPort);
                            break;
                        case "httpPort":
                            d.httpPort = sanitizePort(Integer.parseInt(value), d.httpPort);
                            break;
                        case "localhostOnly":
                            d.localhostOnly = !"0".equals(value) && !"false".equalsIgnoreCase(value);
                            break;
                        default:
                            break;
                    }
                } catch (NumberFormatException ignored) {
                }
            }
            return d;
        }

        public void writeTo(File file) throws IOException {
            File tmp = new File(file.getParentFile(), file.getName() + ".tmp");
            try (FileOutputStream out = new FileOutputStream(tmp, false)) {
                out.write(serialize().getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
            if (!tmp.renameTo(file)) {
                // Rename can fail across filesystems; filesDir tmp is same-dir, so
                // this is only a fallback.
                try (FileOutputStream out = new FileOutputStream(file, false)) {
                    out.write(serialize().getBytes(StandardCharsets.UTF_8));
                    out.flush();
                }
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }

        public static Descriptor readFrom(File file) {
            try {
                if (file == null || !file.exists()) return new Descriptor();
                byte[] buf = new byte[(int) Math.min(file.length(), 4096)];
                try (FileInputStream in = new FileInputStream(file)) {
                    int n = in.read(buf);
                    if (n <= 0) return new Descriptor();
                    return parse(new String(buf, 0, n, StandardCharsets.UTF_8));
                }
            } catch (Throwable t) {
                return new Descriptor();
            }
        }

        public Config toConfig(String tag) {
            Config c = new Config();
            c.tag = tag;
            c.socksPort = socksPort;
            c.httpPort = httpPort;
            c.localhostOnly = localhostOnly;
            return c;
        }
    }

    // ------------------------------------------------------------------
    // Descriptor / status file locations (filesDir, shared across processes)
    // ------------------------------------------------------------------

    public static File descriptorFile(Context ctx, String tag) {
        return new File(ctx.getFilesDir(), "proxy_mode_" + sanitizeTag(tag) + ".txt");
    }

    public static File statusFile(Context ctx, String tag) {
        return new File(ctx.getFilesDir(), "proxy_bridge_status_" + sanitizeTag(tag) + ".txt");
    }

    /** Records READY addresses so the main process can show them (IKEv2/SSTP). */
    public static void writeStatus(Context ctx, String tag, Ready ready) {
        if (ready == null) return;
        try {
            String text = "socks=" + (ready.socksAddr == null ? "off" : ready.socksAddr) + "\n"
                    + "http=" + (ready.httpAddr == null ? "off" : ready.httpAddr) + "\n"
                    + "time=" + System.currentTimeMillis() + "\n";
            File f = statusFile(ctx, tag);
            try (FileOutputStream out = new FileOutputStream(f, false)) {
                out.write(text.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (Throwable ignored) {
        }
    }

    /** @return {socksAddr, httpAddr} (either may be null) or null when no status. */
    public static String[] readStatus(Context ctx, String tag) {
        try {
            File f = statusFile(ctx, tag);
            if (!f.exists()) return null;
            byte[] buf = new byte[(int) Math.min(f.length(), 4096)];
            String text;
            try (FileInputStream in = new FileInputStream(f)) {
                int n = in.read(buf);
                if (n <= 0) return null;
                text = new String(buf, 0, n, StandardCharsets.UTF_8);
            }
            String socks = null, http = null;
            for (String line : text.split("\n")) {
                if (line.startsWith("socks=")) socks = line.substring(6).trim();
                else if (line.startsWith("http=")) http = line.substring(5).trim();
            }
            if ("off".equals(socks)) socks = null;
            if ("off".equals(http)) http = null;
            if (socks == null && http == null) return null;
            return new String[]{socks, http};
        } catch (Throwable t) {
            return null;
        }
    }

    public static void clearStatus(Context ctx, String tag) {
        try {
            //noinspection ResultOfMethodCallIgnored
            statusFile(ctx, tag).delete();
        } catch (Throwable ignored) {
        }
    }

    // ------------------------------------------------------------------
    // Pure helpers (unit-tested)
    // ------------------------------------------------------------------

    public static String sanitizeTag(String tag) {
        if (tag == null) return "proxy";
        String t = tag.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_-]", "");
        return t.isEmpty() ? "proxy" : t;
    }

    public static int sanitizePort(int port, int fallback) {
        return port > 0 && port <= 65535 ? port : fallback;
    }

    public static int sanitizeMtu(int mtu) {
        if (mtu <= 0) return DEFAULT_MTU;
        if (mtu < 576) return 576;
        return Math.min(mtu, 9000);
    }

    public static boolean isIpLiteral(String s) {
        if (s == null) return false;
        String t = s.trim();
        if (t.isEmpty()) return false;
        if (t.contains(":")) return t.matches("[0-9a-fA-F:.]+");
        String[] parts = t.split("\\.");
        if (parts.length != 4) return false;
        for (String part : parts) {
            try {
                int v = Integer.parseInt(part);
                if (v < 0 || v > 255) return false;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    /**
     * Tunnel addresses usable as netstack local addresses. Link-local
     * addresses are dropped: SSTP negotiates fe80::/64 for IPv6, which a
     * userspace stack cannot use as a global source address (and gVisor
     * rejects/ignores it), while its IPv4 address works fine.
     */
    public static List<String> usableIps(List<String> ips) {
        List<String> out = new ArrayList<>();
        if (ips == null) return out;
        for (String ip : ips) {
            if (ip == null) continue;
            String t = ip.trim();
            int slash = t.indexOf('/');
            if (slash > 0) t = t.substring(0, slash);
            if (t.isEmpty() || !isIpLiteral(t) || isLinkLocal(t)) continue;
            if (!out.contains(t)) out.add(t);
        }
        return out;
    }

    public static boolean isLinkLocal(String ip) {
        if (ip == null) return false;
        String t = ip.trim().toLowerCase(Locale.ROOT);
        if (t.startsWith("169.254.")) return true;
        // fe80::/10
        if (t.contains(":")) {
            String first = t.split(":", -1)[0];
            try {
                int v = Integer.parseInt(first, 16);
                return (v & 0xffc0) == 0xfe80;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return false;
    }

    /** DNS list for the bridge: configured servers, or a public fallback reached through the tunnel. */
    public static List<String> effectiveDns(List<String> dns) {
        List<String> out = new ArrayList<>();
        if (dns != null) {
            for (String d : dns) {
                if (d != null && isIpLiteral(d.trim()) && !out.contains(d.trim())) out.add(d.trim());
            }
        }
        if (out.isEmpty()) out.add(FALLBACK_DNS);
        return out;
    }

    /** CLI arguments (without argv[0]) for the bridge process. */
    public static List<String> buildArgs(Config cfg, String controlSockPath) {
        List<String> args = new ArrayList<>();
        for (String ip : usableIps(cfg.ips)) {
            args.add("--ip");
            args.add(ip);
        }
        for (String dns : effectiveDns(cfg.dns)) {
            args.add("--dns");
            args.add(dns);
        }
        args.add("--mtu");
        args.add(String.valueOf(sanitizeMtu(cfg.mtu)));
        args.add("--socks-port");
        args.add(String.valueOf(sanitizePort(cfg.socksPort, 10808)));
        args.add("--http-port");
        args.add(String.valueOf(sanitizePort(cfg.httpPort, 10809)));
        args.add("--control-sock");
        args.add(controlSockPath);
        args.add("--exit-on-stdin-eof");
        return args;
    }

    /** Parses a bridge stdout READY line; null when the line is not READY. */
    public static Ready parseReady(String line) {
        if (line == null) return null;
        String t = line.trim();
        if (!t.startsWith("READY ")) return null;
        String socks = null, http = null;
        int mtu = 0;
        List<String> ips = new ArrayList<>();
        List<String> dns = new ArrayList<>();
        for (String token : t.substring(6).trim().split("\\s+")) {
            int eq = token.indexOf('=');
            if (eq <= 0) continue;
            String key = token.substring(0, eq);
            String value = token.substring(eq + 1);
            switch (key) {
                case "socks":
                    socks = "off".equals(value) ? null : value;
                    break;
                case "http":
                    http = "off".equals(value) ? null : value;
                    break;
                case "mtu":
                    try {
                        mtu = Integer.parseInt(value);
                    } catch (NumberFormatException ignored) {
                    }
                    break;
                case "ips":
                    for (String s : value.split(",")) if (!s.isEmpty()) ips.add(s);
                    break;
                case "dns":
                    for (String s : value.split(",")) if (!s.isEmpty()) dns.add(s);
                    break;
                default:
                    break;
            }
        }
        if (socks == null && http == null) return null;
        return new Ready(socks, http, mtu, ips, dns);
    }

    // ------------------------------------------------------------------
    // Socketpair
    // ------------------------------------------------------------------

    /**
     * Creates a SOCK_DGRAM socketpair: {engineEnd, stackEnd}. Datagram
     * framing preserves IP packet boundaries (one packet per read/write),
     * exactly like a TUN fd. The engine end is made non-blocking unless
     * {@code engineBlocking} (SSTP/AmneziaWG expect a blocking fd, matching
     * their VpnService.Builder.setBlocking(true)).
     */
    public static ParcelFileDescriptor[] createSocketPair(boolean engineBlocking) throws Exception {
        FileDescriptor[] fds = new FileDescriptor[]{new FileDescriptor(), new FileDescriptor()};
        Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, fds[0], fds[1]);
        // ParcelFileDescriptor(FileDescriptor) is hidden; dup() + close is
        // the public equivalent (the dup is the fd we keep).
        ParcelFileDescriptor engine = ParcelFileDescriptor.dup(fds[0]);
        ParcelFileDescriptor stack = ParcelFileDescriptor.dup(fds[1]);
        Os.close(fds[0]);
        Os.close(fds[1]);
        fds = new FileDescriptor[]{engine.getFileDescriptor(), stack.getFileDescriptor()};
        try {
            // Generous buffers: a stalled reader must not drop bursts of packets.
            for (FileDescriptor fd : fds) {
                try {
                    Os.setsockoptInt(fd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVBUF, 1024 * 1024);
                    Os.setsockoptInt(fd, OsConstants.SOL_SOCKET, OsConstants.SO_SNDBUF, 1024 * 1024);
                } catch (Throwable ignored) {
                }
            }
            if (!engineBlocking) setNonBlocking(fds[0]);
        } catch (Throwable t) {
            closeQuietly(engine);
            closeQuietly(stack);
            throw t;
        }
        return new ParcelFileDescriptor[]{engine, stack};
    }

    private static void setNonBlocking(FileDescriptor fd) throws Exception {
        int flags = Os.fcntlInt(fd, OsConstants.F_GETFL, 0);
        Os.fcntlInt(fd, OsConstants.F_SETFL, flags | OsConstants.O_NONBLOCK);
    }

    public static void closeQuietly(ParcelFileDescriptor pfd) {
        if (pfd != null) {
            try {
                pfd.close();
            } catch (Throwable ignored) {
            }
        }
    }

    // ------------------------------------------------------------------
    // Process lifecycle
    // ------------------------------------------------------------------

    private final Object lock = new Object();
    private Process process;
    private OutputStream stdin;
    private volatile Ready ready;
    private volatile boolean stopping;
    private String tag = "proxy";
    private Listener listener;

    public boolean isRunning() {
        synchronized (lock) {
            return process != null && process.isAlive();
        }
    }

    public Ready ready() {
        return ready;
    }

    /**
     * Starts the bridge and hands it {@code stackEnd} (which this method
     * takes ownership of and closes after the SCM_RIGHTS handoff). Blocks
     * until READY; returns the parsed Ready, or null on failure (the bridge
     * process is cleaned up and stackEnd closed in that case too).
     */
    public Ready start(Context ctx, Config cfg, ParcelFileDescriptor stackEnd, Listener l) {
        this.listener = l;
        this.tag = sanitizeTag(cfg.tag);
        stopping = false;
        ready = null;
        List<String> ips = usableIps(cfg.ips);
        if (ips.isEmpty()) {
            log("socks2tun: no usable tunnel IP address " + cfg.ips + " — cannot start proxy bridge");
            closeQuietly(stackEnd);
            return null;
        }
        if (!cfg.localhostOnly) {
            log("socks2tun: note — 'listen on 127.0.0.1 only' is off, but the "
                    + cfg.tag + " proxy bridge always binds 127.0.0.1 only (no LAN exposure)");
        }
        if (cfg.dns.isEmpty()) {
            log("socks2tun: no tunnel DNS pushed/configured — using " + FALLBACK_DNS
                    + " through the tunnel for proxy domain resolution");
        }
        File exe = new File(ctx.getApplicationInfo().nativeLibraryDir, BINARY_NAME);
        if (!exe.exists()) {
            log("socks2tun: " + BINARY_NAME + " is not installed in " + exe.getParent());
            closeQuietly(stackEnd);
            return null;
        }
        if (!exe.canExecute()) {
            //noinspection ResultOfMethodCallIgnored
            exe.setExecutable(true);
        }
        File controlSock = new File(ctx.getCacheDir(),
                "s2t-" + tag + "-" + android.os.Process.myPid() + ".sock");
        //noinspection ResultOfMethodCallIgnored
        controlSock.delete();

        List<String> cmd = new ArrayList<>();
        cmd.add(exe.getAbsolutePath());
        cmd.addAll(buildArgs(cfg, controlSock.getAbsolutePath()));
        log("socks2tun: starting bridge ip=" + ips + " dns=" + effectiveDns(cfg.dns)
                + " mtu=" + sanitizeMtu(cfg.mtu)
                + " socks=127.0.0.1:" + sanitizePort(cfg.socksPort, 10808)
                + " http=127.0.0.1:" + sanitizePort(cfg.httpPort, 10809));

        final CountDownLatch controlReady = new CountDownLatch(1);
        final CountDownLatch readyLatch = new CountDownLatch(1);
        final AtomicBoolean exited = new AtomicBoolean(false);
        Process proc;
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(false);
            proc = pb.start();
        } catch (Throwable t) {
            log("socks2tun: could not start bridge: " + t);
            closeQuietly(stackEnd);
            return null;
        }
        synchronized (lock) {
            process = proc;
            stdin = proc.getOutputStream();
        }

        Thread stdoutThread = new Thread(() -> {
            try (BufferedReader in = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = in.readLine()) != null) {
                    String t = line.trim();
                    if (t.startsWith("CONTROL_READY")) {
                        controlReady.countDown();
                    } else {
                        Ready r = parseReady(t);
                        if (r != null) {
                            ready = r;
                            readyLatch.countDown();
                            log("socks2tun: READY socks=" + r.socksAddr + " http=" + r.httpAddr
                                    + " mtu=" + r.mtu + " ips=" + r.ips + " dns=" + r.dns);
                        } else if (!t.isEmpty()) {
                            log("socks2tun: " + t);
                        }
                    }
                }
            } catch (IOException ignored) {
            }
        }, "socks2tun-stdout-" + tag);
        stdoutThread.setDaemon(true);
        stdoutThread.start();

        Thread stderrThread = new Thread(() -> {
            try (BufferedReader in = new BufferedReader(
                    new InputStreamReader(proc.getErrorStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = in.readLine()) != null) {
                    String t = line.trim();
                    if (!t.isEmpty()) log("socks2tun: " + t);
                }
            } catch (IOException ignored) {
            }
        }, "socks2tun-stderr-" + tag);
        stderrThread.setDaemon(true);
        stderrThread.start();

        Thread waiter = new Thread(() -> {
            int code = -1;
            try {
                code = proc.waitFor();
            } catch (InterruptedException ignored) {
            }
            exited.set(true);
            controlReady.countDown();
            readyLatch.countDown();
            if (!stopping) {
                log("socks2tun: bridge exited (code " + code + ")");
                Listener lis = listener;
                if (lis != null) {
                    try {
                        lis.onUnexpectedExit(code);
                    } catch (Throwable ignored) {
                    }
                }
            }
        }, "socks2tun-wait-" + tag);
        waiter.setDaemon(true);
        waiter.start();

        // Hand the stack end over via SCM_RIGHTS once the control socket is up.
        boolean handedOff = false;
        try {
            if (!controlReady.await(READY_TIMEOUT_MS, TimeUnit.MILLISECONDS) || exited.get()) {
                log("socks2tun: bridge control socket never came up");
            } else {
                handedOff = sendFd(controlSock.getAbsolutePath(), stackEnd);
                if (!handedOff) log("socks2tun: fd handoff to bridge failed");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log("socks2tun: interrupted during bridge startup");
        } finally {
            // The bridge owns its copy now (or startup failed); ours must close
            // either way so packet flow / EOF semantics stay correct.
            closeQuietly(stackEnd);
        }
        if (!handedOff) {
            stop();
            return null;
        }
        try {
            if (!readyLatch.await(READY_TIMEOUT_MS, TimeUnit.MILLISECONDS) || ready == null) {
                log("socks2tun: bridge did not report READY in time");
                stop();
                return null;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            stop();
            return null;
        }
        writeStatus(ctx, tag, ready);
        return ready;
    }

    /** SCM_RIGHTS handoff: one payload byte with the fd attached, expects "OK\n". */
    private boolean sendFd(String controlPath, ParcelFileDescriptor stackEnd) {
        LocalSocket socket = new LocalSocket();
        try {
            socket.connect(new LocalSocketAddress(controlPath, LocalSocketAddress.Namespace.FILESYSTEM));
            socket.setSoTimeout(5000);
            socket.setFileDescriptorsForSend(new FileDescriptor[]{stackEnd.getFileDescriptor()});
            OutputStream out = socket.getOutputStream();
            out.write('F');
            out.flush();
            try {
                socket.setFileDescriptorsForSend(null);
            } catch (Throwable ignored) {
            }
            // Read the OK reply before closing our copy of the fd.
            StringBuilder sb = new StringBuilder();
            int b;
            java.io.InputStream in = socket.getInputStream();
            while ((b = in.read()) != -1) {
                if (b == '\n') break;
                sb.append((char) b);
                if (sb.length() > 64) break;
            }
            return "OK".equals(sb.toString().trim());
        } catch (Throwable t) {
            log("socks2tun: control socket error: " + t);
            return false;
        } finally {
            try {
                socket.close();
            } catch (Throwable ignored) {
            }
        }
    }

    /** Stops the bridge: stdin EOF lifeline first, then destroy. Idempotent. */
    public void stop() {
        Process proc;
        OutputStream in;
        synchronized (lock) {
            stopping = true;
            proc = process;
            in = stdin;
            process = null;
            stdin = null;
            ready = null;
        }
        if (in != null) {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
        if (proc != null) {
            try {
                if (!proc.waitFor(1500, TimeUnit.MILLISECONDS)) {
                    proc.destroy();
                    if (!proc.waitFor(1000, TimeUnit.MILLISECONDS)) {
                        proc.destroyForcibly();
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                try {
                    proc.destroyForcibly();
                } catch (Throwable ignored) {
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private void log(String line) {
        Listener l = listener;
        if (l != null) {
            try {
                l.onLog(line);
            } catch (Throwable ignored) {
            }
        }
    }
}
