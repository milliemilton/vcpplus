package com.opentunnel.app.engine;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Tiny local TCP -> SOCKS5 pluggable-transport relay.
 *
 * OpenVPN's own {@code socks-proxy} cannot send the RFC 1929 username that carries the
 * obfs4 PT args ({@code cert=...;iat-mode=...}). So OpenVPN is pointed at
 * {@code remote 127.0.0.1 <relayPort> proto tcp-client}; for every connection from
 * OpenVPN this relay dials obfs4proxy's SOCKS5 listener, performs the SOCKS5 handshake
 * (RFC 1929 username/password for obfs4, no-auth for obfs3), issues CONNECT to the bridge
 * endpoint, and pipes bytes bidirectionally.
 */
public final class ObfsRelay {

    public interface Logger {
        void log(String message);
    }

    private final int socksPort;
    private final String targetHost;
    private final int targetPort;
    private final String transport;
    private final String ptUsername;
    private final Logger logger;

    private ServerSocket server;
    private volatile boolean closed = false;
    private Thread acceptThread;
    private final List<Socket> sockets = new ArrayList<>();

    public ObfsRelay(int socksPort, String targetHost, int targetPort, String transport,
                     String ptUsername, Logger logger) {
        this.socksPort = socksPort;
        this.targetHost = targetHost;
        this.targetPort = targetPort;
        this.transport = transport == null ? "" : transport;
        this.ptUsername = ptUsername == null ? "" : ptUsername;
        this.logger = logger;
    }

    /** Binds a local listener on 127.0.0.1:0 and returns its port. */
    public int start() throws IOException {
        if (targetHost == null || targetHost.isEmpty() || targetPort <= 0) {
            throw new IOException("obfs bridge endpoint is missing (host/port)");
        }
        if (socksPort <= 0) {
            throw new IOException("obfs4proxy SOCKS5 port is unknown");
        }
        server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0));
        acceptThread = new Thread(this::acceptLoop, "ObfsRelay-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        int port = server.getLocalPort();
        if (logger != null) {
            logger.log("obfs relay listening on 127.0.0.1:" + port + " -> SOCKS5 127.0.0.1:" + socksPort
                    + " -> " + targetHost + ":" + targetPort + " (" + transport + ")");
        }
        return port;
    }

    public int localPort() {
        return server == null ? -1 : server.getLocalPort();
    }

    private void acceptLoop() {
        while (!closed) {
            try {
                final Socket client = server.accept();
                track(client);
                Thread t = new Thread(() -> handle(client), "ObfsRelay-conn");
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                if (!closed && logger != null) logger.log("obfs relay accept: " + e.getMessage());
                if (closed) break;
            }
        }
    }

    private void handle(Socket client) {
        Socket upstream = null;
        try {
            upstream = new Socket();
            upstream.connect(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), socksPort), 10000);
            track(upstream);
            socksHandshake(upstream);
            // Bidirectional pipe: this thread copies client->upstream, a helper copies back.
            final Socket up = upstream;
            Thread back = new Thread(() -> pipe(up, client), "ObfsRelay-back");
            back.setDaemon(true);
            back.start();
            pipe(client, up);
        } catch (IOException e) {
            if (!closed && logger != null) logger.log("obfs relay connection failed: " + e.getMessage());
            closeQuietly(upstream);
            closeQuietly(client);
        }
    }

    private void pipe(Socket from, Socket to) {
        byte[] buf = new byte[16384];
        try {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n > 0) {
                    out.write(buf, 0, n);
                    out.flush();
                }
            }
        } catch (IOException ignored) {
        } finally {
            closeQuietly(from);
            closeQuietly(to);
        }
    }

    /** SOCKS5 negotiation + RFC 1929 auth (obfs4) + CONNECT to the bridge endpoint. */
    private void socksHandshake(Socket upstream) throws IOException {
        OutputStream out = upstream.getOutputStream();
        DataInputStream in = new DataInputStream(upstream.getInputStream());

        boolean useAuth = !ptUsername.isEmpty();
        if (useAuth) {
            out.write(new byte[]{0x05, 0x02, 0x00, 0x02});
            out.flush();
            int ver = in.readUnsignedByte();
            int method = in.readUnsignedByte();
            if (ver != 0x05) throw new IOException("bad SOCKS5 version " + ver);
            if (method == 0x02) {
                byte[] user = ptUsername.getBytes(StandardCharsets.UTF_8);
                if (user.length > 255) throw new IOException("PT args too long for RFC 1929 (" + user.length + ")");
                out.write(0x01); // RFC 1929 sub-version
                out.write(user.length);
                out.write(user);
                out.write(0x01); // password length
                out.write(0x00); // single NUL = no password (goptlib convention)
                out.flush();
                int av = in.readUnsignedByte();
                int status = in.readUnsignedByte();
                if (av != 0x01 || status != 0x00) {
                    throw new IOException("SOCKS5 username/password auth rejected (" + av + "/" + status + ")");
                }
            } else if (method != 0x00) {
                throw new IOException("SOCKS5 no acceptable auth method (0x" + Integer.toHexString(method) + ")");
            }
        } else {
            out.write(new byte[]{0x05, 0x01, 0x00});
            out.flush();
            int ver = in.readUnsignedByte();
            int method = in.readUnsignedByte();
            if (ver != 0x05 || method != 0x00) {
                throw new IOException("SOCKS5 no-auth negotiation failed (" + ver + "/" + method + ")");
            }
        }

        // CONNECT <targetHost>:<targetPort>
        ByteArrayOutputStream req = new ByteArrayOutputStream();
        req.write(0x05);
        req.write(0x01); // CONNECT
        req.write(0x00);
        if (NetUtils.isIpv4Literal(targetHost)) {
            req.write(0x01);
            for (String part : targetHost.split("\\.")) req.write(Integer.parseInt(part) & 0xff);
        } else if (NetUtils.isIpv6Literal(targetHost)) {
            req.write(0x04);
            byte[] raw = InetAddress.getByName(targetHost).getAddress();
            if (raw.length != 16) throw new IOException("bad IPv6 bridge address: " + targetHost);
            req.write(raw, 0, raw.length);
        } else {
            byte[] host = targetHost.getBytes(StandardCharsets.UTF_8);
            if (host.length > 255) throw new IOException("bridge hostname too long");
            req.write(0x03);
            req.write(host.length);
            req.write(host, 0, host.length);
        }
        req.write((targetPort >> 8) & 0xff);
        req.write(targetPort & 0xff);
        out.write(req.toByteArray());
        out.flush();

        int rver = in.readUnsignedByte();
        int rep = in.readUnsignedByte();
        in.readUnsignedByte(); // RSV
        int atyp = in.readUnsignedByte();
        if (rver != 0x05 || rep != 0x00) {
            throw new IOException("SOCKS5 CONNECT to " + targetHost + ":" + targetPort + " failed (rep=" + rep + ")");
        }
        int skip;
        switch (atyp) {
            case 0x01:
                skip = 4;
                break;
            case 0x04:
                skip = 16;
                break;
            case 0x03:
                skip = in.readUnsignedByte();
                break;
            default:
                throw new IOException("SOCKS5 reply with unknown address type " + atyp);
        }
        in.readFully(new byte[skip + 2]);
    }

    private synchronized void track(Socket s) {
        if (closed) {
            closeQuietly(s);
            return;
        }
        sockets.add(s);
        if (sockets.size() > 64) sockets.removeIf(sock -> sock.isClosed());
    }

    public void stop() {
        closed = true;
        ServerSocket ss = server;
        server = null;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
            }
        }
        List<Socket> snapshot;
        synchronized (this) {
            snapshot = new ArrayList<>(sockets);
            sockets.clear();
        }
        for (Socket s : snapshot) closeQuietly(s);
        if (acceptThread != null) {
            acceptThread.interrupt();
            acceptThread = null;
        }
    }

    private static void closeQuietly(Closeable c) {
        if (c == null) return;
        try {
            c.close();
        } catch (IOException ignored) {
        }
    }

    private static void closeQuietly(Socket s) {
        if (s == null) return;
        try {
            s.close();
        } catch (IOException ignored) {
        }
    }
}
