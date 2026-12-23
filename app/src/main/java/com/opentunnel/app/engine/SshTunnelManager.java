package com.opentunnel.app.engine;

import com.jcraft.jsch.ChannelDirectTCPIP;
import com.jcraft.jsch.HostKey;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.ProxyHTTP;
import com.jcraft.jsch.ProxySOCKS5;
import com.jcraft.jsch.Session;
import com.opentunnel.app.model.Profile;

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
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Real SSH tunnel engine (com.github.mwiede:jsch 0.2.25, pure Java, zero native libs).
 *
 * Connects an SSH session (password or private key + optional passphrase), logs the server
 * host key fingerprint honestly, keeps the session alive with serverAliveInterval and opens
 * a LOCAL dynamic SOCKS5 forwarder on 127.0.0.1:&lt;port&gt; (ephemeral when the configured
 * port is 0). Every SOCKS5 CONNECT is carried by an SSH "direct-tcpip" channel — no remote
 * shell is needed.
 *
 *   - Proxy mode: the SOCKS5 listener itself is the local proxy (socks5://127.0.0.1:port).
 *   - VPN mode: XrayVpnService chains Xray's tun inbound to this SOCKS5 listener
 *     (see XrayConfigBuilder.buildSshVpn).
 */
public final class SshTunnelManager {

    public interface Listener {
        void onLog(String line);
    }

    private final Profile profile;
    private final int requestedPort;
    private final Listener listener;

    private JSch jsch;
    private Session session;
    private ServerSocket serverSocket;
    private Thread acceptThread;
    private volatile boolean running = false;
    private volatile int localPort = -1;
    private final List<Socket> clients = new CopyOnWriteArrayList<>();
    private final List<ChannelDirectTCPIP> channels = new CopyOnWriteArrayList<>();
    private volatile String hostKeyFingerprint = "";

    public SshTunnelManager(Profile p, Listener listener) {
        this(p, parseSocksPort(p == null ? null : p.sshSocksPort), listener);
    }

    public SshTunnelManager(Profile p, int requestedPort, Listener listener) {
        this.profile = p;
        this.requestedPort = requestedPort < 0 || requestedPort > 65535 ? 0 : requestedPort;
        this.listener = listener;
    }

    // ------------------------------------------------------------------
    // Pure helpers (unit-testable on the JVM)
    // ------------------------------------------------------------------

    /** Parses the configured local SOCKS5 port; 0 / empty / invalid means ephemeral. */
    public static int parseSocksPort(String raw) {
        if (raw == null || raw.trim().isEmpty()) return 0;
        try {
            int p = Integer.parseInt(raw.trim());
            return p >= 0 && p <= 65535 ? p : 0;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** Keepalive interval in seconds (0 disables). */
    public static int keepaliveSeconds(Profile p) {
        if (p == null || p.sshKeepalive == null || p.sshKeepalive.trim().isEmpty()) return 30;
        try {
            int v = Integer.parseInt(p.sshKeepalive.trim());
            return Math.max(0, Math.min(3600, v));
        } catch (NumberFormatException e) {
            return 30;
        }
    }

    public static boolean usesPrivateKey(Profile p) {
        return p != null && p.sshPrivateKey != null && !p.sshPrivateKey.trim().isEmpty();
    }

    public static int sshPort(Profile p) {
        int port = p == null ? 0 : p.portOrZero();
        return port > 0 && port <= 65535 ? port : 22;
    }

    public static String sshHost(Profile p) {
        return p == null ? "" : p.host();
    }

    /** True when the profile's "Use proxy" chain (HTTP/SOCKS) is valid for the SSH session. */
    public static boolean proxyChainEnabled(Profile p) {
        if (p == null || p.proxyMode == null || p.proxyAddress == null || p.proxyAddress.trim().isEmpty()) return false;
        String m = p.proxyMode.trim().toUpperCase(java.util.Locale.ROOT);
        if (!"HTTP".equals(m) && !"SOCKS".equals(m)) return false;
        int port = 0;
        try {
            port = Integer.parseInt(p.proxyPort == null ? "" : p.proxyPort.trim());
        } catch (NumberFormatException ignored) {
        }
        return port > 0 && port <= 65535;
    }

    public static String proxyUrl(int port) {
        return "socks5://127.0.0.1:" + port;
    }

    /** JSch compression algorithm list requested when profile.sshCompression is enabled. */
    public static final String COMPRESSION_ALGORITHMS = "zlib,none";

    public static boolean compressionEnabled(Profile p) {
        return p != null && p.sshCompression;
    }

    /**
     * Applies the profile's advanced SSH settings to a JSch session config (pure, testable).
     */
    public static Properties applyAdvancedSessionConfig(Profile p, Properties cfg) {
        Properties out = cfg == null ? new Properties() : cfg;
        if (compressionEnabled(p)) {
            out.put("compression.s2c", COMPRESSION_ALGORITHMS);
            out.put("compression.c2s", COMPRESSION_ALGORITHMS);
        }
        return out;
    }

    /** Lowercase hex SHA-256 of the decoded SSH host key blob (HostKey.getKey() base64). */
    public static String hostKeySha256Hex(String base64HostKey) {
        if (base64HostKey == null || base64HostKey.trim().isEmpty()) return "";
        try {
            byte[] raw = decodeBase64(base64HostKey.trim());
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(raw);
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xFF));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * Verifies a host key against the profile's optional SHA-256 pin. Accepts a 64-char hex
     * fingerprint (colons optional) or the OpenSSH base64 SHA-256 fingerprint (trailing '='
     * optional, optional "SHA256:" prefix). Returns true when no pin is configured.
     */
    public static boolean hostKeyMatchesPin(String pin, String base64HostKey) {
        String p = pin == null ? "" : pin.trim();
        if (p.isEmpty()) return true;
        if (p.regionMatches(true, 0, "SHA256:", 0, 7)) p = p.substring(7);
        String hex = hostKeySha256Hex(base64HostKey);
        if (hex.isEmpty()) return false;
        String compact = p.replace(":", "").replace(" ", "").toLowerCase(java.util.Locale.ROOT);
        if (compact.matches("[0-9a-f]{64}")) return compact.equals(hex);
        try {
            byte[] d = new byte[32];
            for (int i = 0; i < 32; i++) d[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            String b64 = encodeBase64(d).replace("=", "");
            return b64.equals(p.replace("=", ""));
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] decodeBase64(String s) {
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        int buffer = 0, bits = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '=') break;
            int v = chars.indexOf(c);
            if (v < 0) continue;
            buffer = (buffer << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                bos.write((buffer >> bits) & 0xFF);
            }
        }
        return bos.toByteArray();
    }

    private static String encodeBase64(byte[] data) {
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        StringBuilder sb = new StringBuilder();
        int i = 0;
        while (i + 2 < data.length) {
            int n = ((data[i] & 0xFF) << 16) | ((data[i + 1] & 0xFF) << 8) | (data[i + 2] & 0xFF);
            sb.append(chars.charAt((n >> 18) & 63)).append(chars.charAt((n >> 12) & 63))
                    .append(chars.charAt((n >> 6) & 63)).append(chars.charAt(n & 63));
            i += 3;
        }
        int rem = data.length - i;
        if (rem == 1) {
            int n = (data[i] & 0xFF) << 16;
            sb.append(chars.charAt((n >> 18) & 63)).append(chars.charAt((n >> 12) & 63)).append("==");
        } else if (rem == 2) {
            int n = ((data[i] & 0xFF) << 16) | ((data[i + 1] & 0xFF) << 8);
            sb.append(chars.charAt((n >> 18) & 63)).append(chars.charAt((n >> 12) & 63))
                    .append(chars.charAt((n >> 6) & 63)).append('=');
        }
        return sb.toString();
    }

    public static String describe(Profile p) {
        if (p == null) return "SSH";
        String auth = usesPrivateKey(p) ? (p.password != null && !p.password.isEmpty() ? "key + password fallback" : "private key")
                : "password";
        return "SSH " + p.username + "@" + sshHost(p) + ":" + sshPort(p) + " (" + auth + ")";
    }

    public int getLocalPort() {
        return localPort;
    }

    public String getHostKeyFingerprint() {
        return hostKeyFingerprint;
    }

    public boolean isRunning() {
        return running;
    }

    private void log(String line) {
        if (listener != null) listener.onLog(line);
    }

    // ------------------------------------------------------------------
    // Start / stop
    // ------------------------------------------------------------------

    /**
     * Connects the SSH session and starts the local SOCKS5 forwarder. Blocking — call on a
     * worker thread. Returns the local SOCKS5 port. Throws on authentication/network failure.
     */
    public synchronized int start() throws Exception {
        if (running) return localPort;
        String host = sshHost(profile);
        int port = sshPort(profile);
        String user = profile.username == null ? "" : profile.username.trim();
        if (host.isEmpty() || user.isEmpty()) throw new IllegalArgumentException("SSH host and username are required");

        log("SSH connecting to " + user + "@" + host + ":" + port + " (" + describe(profile) + ")");
        jsch = new JSch();
        byte[] keyBytes = null;
        byte[] passBytes = null;
        if (usesPrivateKey(profile)) {
            keyBytes = profile.sshPrivateKey.trim().getBytes(StandardCharsets.UTF_8);
            if (profile.sshKeyPassphrase != null && !profile.sshKeyPassphrase.isEmpty()) {
                passBytes = profile.sshKeyPassphrase.getBytes(StandardCharsets.UTF_8);
            }
            jsch.addIdentity("opentunnel-ssh-key", keyBytes, null, passBytes);
        }
        session = jsch.getSession(user, host, port);
        if (profile.password != null && !profile.password.isEmpty()) {
            session.setPassword(profile.password);
        }
        Properties cfg = new Properties();
        // The server host key fingerprint is logged on every connect instead of keeping a
        // known_hosts database (mobile SSH clients typically cannot prompt on first connect).
        cfg.put("StrictHostKeyChecking", "no");
        cfg.put("HashKnownHosts", "no");
        cfg.put("PreferredAuthentications", usesPrivateKey(profile)
                ? "publickey,password,keyboard-interactive" : "password,keyboard-interactive,publickey");
        applyAdvancedSessionConfig(profile, cfg);
        if (compressionEnabled(profile)) {
            log("SSH compression requested (" + COMPRESSION_ALGORITHMS + ")");
        }
        session.setConfig(cfg);
        if (proxyChainEnabled(profile)) {
            int proxyPort = Integer.parseInt(profile.proxyPort.trim());
            if ("SOCKS".equalsIgnoreCase(profile.proxyMode.trim())) {
                session.setProxy(new ProxySOCKS5(profile.proxyAddress.trim(), proxyPort));
            } else {
                session.setProxy(new ProxyHTTP(profile.proxyAddress.trim(), proxyPort));
            }
            log("SSH connecting through " + profile.proxyMode.trim().toLowerCase(java.util.Locale.ROOT)
                    + " proxy " + profile.proxyAddress.trim() + ":" + proxyPort);
        }
        int ka = keepaliveSeconds(profile);
        if (ka > 0) {
            session.setServerAliveInterval(ka * 1000);
            session.setServerAliveCountMax(3);
        }
        session.connect(15000);

        HostKey hk = session.getHostKey();
        if (hk != null) {
            try {
                hostKeyFingerprint = hk.getType() + " " + hk.getFingerPrint(jsch);
            } catch (Throwable t) {
                hostKeyFingerprint = hk.getType();
            }
            String pin = profile.sshHostKeyPin == null ? "" : profile.sshHostKeyPin.trim();
            if (!pin.isEmpty()) {
                String keyB64 = hk.getKey();
                boolean match = hostKeyMatchesPin(pin, keyB64);
                log("SSH server host key " + hk.getType() + " SHA-256 " + hostKeySha256Hex(keyB64)
                        + (match ? " — matches the configured pin" : " — does NOT match the configured pin, aborting"));
                if (!match) {
                    try {
                        session.disconnect();
                    } catch (Exception ignored) {
                    }
                    session = null;
                    throw new IllegalStateException("SSH host key does not match the configured SHA-256 pin");
                }
            } else {
                log("SSH server host key (" + hk.getHost() + "): " + hostKeyFingerprint
                        + " — StrictHostKeyChecking=no, verify this fingerprint matches your server");
            }
        }

        serverSocket = new ServerSocket();
        serverSocket.setReuseAddress(true);
        serverSocket.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), requestedPort), 50);
        localPort = serverSocket.getLocalPort();
        running = true;
        acceptThread = new Thread(this::acceptLoop, "ssh-socks5-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        log("SSH tunnel up — local SOCKS5 listening on " + proxyUrl(localPort));
        return localPort;
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket client = serverSocket.accept();
                clients.add(client);
                Thread t = new Thread(() -> handleClient(client), "ssh-socks5-client");
                t.setDaemon(true);
                t.start();
            } catch (Exception e) {
                if (running) log("SSH SOCKS5 accept error: " + e.getMessage());
                if (!running || serverSocket == null || serverSocket.isClosed()) break;
            }
        }
    }

    private void handleClient(Socket client) {
        ChannelDirectTCPIP channel = null;
        try {
            client.setSoTimeout(20000);
            DataInputStream in = new DataInputStream(client.getInputStream());
            OutputStream out = client.getOutputStream();

            // ---- SOCKS5 greeting ----
            int ver = in.readUnsignedByte();
            if (ver != 0x05) {
                log("SSH SOCKS5: non-SOCKS5 client (version " + ver + ") rejected");
                return;
            }
            int nmethods = in.readUnsignedByte();
            for (int i = 0; i < nmethods; i++) in.readUnsignedByte();
            out.write(new byte[]{0x05, 0x00}); // no auth
            out.flush();

            // ---- SOCKS5 request ----
            int rver = in.readUnsignedByte();
            int cmd = in.readUnsignedByte();
            in.readUnsignedByte(); // RSV
            int atyp = in.readUnsignedByte();
            if (rver != 0x05) return;
            String destHost;
            if (atyp == 0x01) {
                byte[] a = new byte[4];
                in.readFully(a);
                destHost = (a[0] & 0xFF) + "." + (a[1] & 0xFF) + "." + (a[2] & 0xFF) + "." + (a[3] & 0xFF);
            } else if (atyp == 0x03) {
                int len = in.readUnsignedByte();
                byte[] a = new byte[len];
                in.readFully(a);
                destHost = new String(a, StandardCharsets.UTF_8);
            } else if (atyp == 0x04) {
                byte[] a = new byte[16];
                in.readFully(a);
                destHost = InetAddress.getByAddress(a).getHostAddress();
            } else {
                writeReply(out, 0x08); // address type not supported
                return;
            }
            int destPort = in.readUnsignedShort();

            if (cmd != 0x01) {
                writeReply(out, 0x07); // command not supported (CONNECT only)
                return;
            }
            client.setSoTimeout(0);

            channel = (ChannelDirectTCPIP) session.openChannel("direct-tcpip");
            channel.setHost(destHost);
            channel.setPort(destPort);
            channel.setInputStream(in);
            channel.setOutputStream(out);
            channel.connect(10000);
            channels.add(channel);
            writeReply(out, 0x00);

            // Keep the client socket open until either side closes the channel.
            while (running && channel.isConnected()) {
                Thread.sleep(150);
            }
        } catch (Exception e) {
            if (running) {
                try {
                    writeReply(client.getOutputStream(), 0x05);
                } catch (Exception ignored) {
                }
            }
        } finally {
            if (channel != null) {
                try {
                    channel.disconnect();
                } catch (Exception ignored) {
                }
                channels.remove(channel);
            }
            try {
                client.close();
            } catch (Exception ignored) {
            }
            clients.remove(client);
        }
    }

    private static void writeReply(OutputStream out, int rep) throws IOException {
        out.write(new byte[]{0x05, (byte) rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
        out.flush();
    }

    public synchronized void stop() {
        running = false;
        try {
            if (serverSocket != null) serverSocket.close();
        } catch (Exception ignored) {
        }
        serverSocket = null;
        for (ChannelDirectTCPIP c : new ArrayList<>(channels)) {
            try {
                c.disconnect();
            } catch (Exception ignored) {
            }
        }
        channels.clear();
        for (Socket s : new ArrayList<>(clients)) {
            try {
                s.close();
            } catch (Exception ignored) {
            }
        }
        clients.clear();
        if (session != null) {
            try {
                session.disconnect();
            } catch (Exception ignored) {
            }
        }
        session = null;
        if (acceptThread != null) {
            acceptThread.interrupt();
            acceptThread = null;
        }
        if (localPort != -1) log("SSH tunnel stopped");
        localPort = -1;
    }
}
