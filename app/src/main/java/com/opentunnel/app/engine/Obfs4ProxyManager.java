package com.opentunnel.app.engine;

import android.content.Context;

import com.opentunnel.app.model.Profile;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Manages the bundled Tor pluggable-transport client {@code libobfs4proxy.so}
 * (static Go PIE, run as a child process from the app's nativeLibraryDir).
 *
 * goptlib managed-proxy protocol:
 *   env  TOR_PT_MANAGED_TRANSPORT_VER=1
 *        TOR_PT_CLIENT_TRANSPORTS=obfs3,obfs4
 *        TOR_PT_STATE_LOCATION=<cacheDir>/obfs4
 *        TOR_PT_EXIT_ON_STDIN_CLOSE=1
 *   out  CMETHOD obfs4 socks5 127.0.0.1:<port>
 *        CMETHODS DONE
 */
public final class Obfs4ProxyManager {

    public interface Logger {
        void log(String message);
    }

    public static final String KEY_CMETHOD = "CMETHOD ";
    public static final String KEY_CMETHODS_DONE = "CMETHODS DONE";

    /** One parsed CMETHOD announcement. */
    public static final class Cmethod {
        public final String transport;
        public final String protocol;
        public final String host;
        public final int port;

        Cmethod(String transport, String protocol, String host, int port) {
            this.transport = transport;
            this.protocol = protocol;
            this.host = host;
            this.port = port;
        }

        @Override
        public String toString() {
            return "CMETHOD " + transport + " " + protocol + " " + host + ":" + port;
        }
    }

    private final Context appContext;
    private final Profile profile;
    private final Logger logger;
    private Process process;
    private Thread drainThread;
    private volatile boolean running = false;
    private final Map<String, Cmethod> methods = new HashMap<>();
    private final StringBuilder startupLog = new StringBuilder();

    public Obfs4ProxyManager(Context context, Profile profile, Logger logger) {
        this.appContext = context.getApplicationContext();
        this.profile = profile;
        this.logger = logger;
    }

    /**
     * Parses a goptlib "CMETHOD <method> socks5 <host>:<port>" line. Returns null for any
     * other line (including "CMETHODS DONE").
     */
    public static Cmethod parseCmethod(String line) {
        if (line == null) return null;
        String s = line.trim();
        if (!s.startsWith(KEY_CMETHOD)) return null;
        String[] parts = s.split("\\s+");
        if (parts.length < 4) return null;
        String transport = parts[1];
        String protocol = parts[2];
        String addr = parts[3];
        String[] hp = NetUtils.splitHostPort(addr);
        int port = NetUtils.parsePort(hp[1], -1);
        if (transport.isEmpty() || port <= 0) return null;
        return new Cmethod(transport, protocol, hp[0], port);
    }

    public static boolean isCmethodsDone(String line) {
        return line != null && line.trim().equals(KEY_CMETHODS_DONE);
    }

    /**
     * RFC 1929 SOCKS username carrying the obfs4 PT args:
     *   cert=<cert>[;iat-mode=<0|1>]
     * with backslash, semicolon and equals escaped by a backslash (goptlib spec).
     * Returns "" for transports that take no args (obfs3).
     */
    public static String buildPtUsername(Profile p) {
        if (p == null) return "";
        String mode = OpenVpnObfs.mode(p);
        if (!OpenVpnObfs.MODE_OBFS4.equals(mode)) return "";
        String cert = p.ovpnObfsCert == null ? "" : p.ovpnObfsCert.trim();
        String iat = p.ovpnObfsIatMode == null ? "" : p.ovpnObfsIatMode.trim();
        if (iat.isEmpty()) iat = "0";
        StringBuilder sb = new StringBuilder();
        if (!cert.isEmpty()) {
            sb.append("cert=").append(escapePtValue(cert));
        }
        if (sb.length() > 0) sb.append(';');
        sb.append("iat-mode=").append(escapePtValue(iat));
        return sb.toString();
    }

    /** Escapes backslash, '=' and ';' in a PT argument value per the goptlib spec. */
    public static String escapePtValue(String v) {
        if (v == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c == '\\' || c == ';' || c == '=') sb.append('\\');
            sb.append(c);
        }
        return sb.toString();
    }

    /** Transport name for the profile's obfuscation mode: "obfs3" / "obfs4", or null. */
    public static String transportFor(Profile p) {
        String mode = OpenVpnObfs.mode(p);
        if (OpenVpnObfs.MODE_OBFS3.equals(mode)) return "obfs3";
        if (OpenVpnObfs.MODE_OBFS4.equals(mode)) return "obfs4";
        return null;
    }

    /** Starts obfs4proxy and waits for CMETHODS DONE (blocking, call from worker thread). */
    public void start() throws IOException {
        if (running) return;
        String nativeDir = appContext.getApplicationInfo().nativeLibraryDir;
        File exe = new File(nativeDir, "libobfs4proxy.so");
        if (!exe.exists()) {
            throw new IOException("libobfs4proxy.so is not installed in " + nativeDir);
        }
        if (!exe.canExecute()) {
            // Extracted native libs are normally executable; try to fix up the permission.
            //noinspection ResultOfMethodCallIgnored
            exe.setExecutable(true);
            if (!exe.canExecute()) throw new IOException("libobfs4proxy.so is not executable: " + exe);
        }
        File stateDir = new File(appContext.getCacheDir(), "obfs4");
        if (!stateDir.exists() && !stateDir.mkdirs()) {
            throw new IOException("Cannot create obfs4 state dir: " + stateDir);
        }

        ProcessBuilder pb = new ProcessBuilder(exe.getAbsolutePath());
        pb.redirectErrorStream(true);
        Map<String, String> env = pb.environment();
        env.put("TOR_PT_MANAGED_TRANSPORT_VER", "1");
        env.put("TOR_PT_CLIENT_TRANSPORTS", "obfs3,obfs4");
        env.put("TOR_PT_STATE_LOCATION", stateDir.getAbsolutePath());
        env.put("TOR_PT_EXIT_ON_STDIN_CLOSE", "1");
        env.put("TMPDIR", appContext.getCacheDir().getAbsolutePath());

        process = pb.start();
        final Process proc = process;
        methods.clear();
        startupLog.setLength(0);

        final BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        final java.util.concurrent.BlockingQueue<String> lines = new java.util.concurrent.LinkedBlockingQueue<>();
        final Thread readerThread = new Thread(() -> {
            try {
                String l;
                while ((l = reader.readLine()) != null) lines.offer(l);
            } catch (IOException ignored) {
            }
        }, "obfs4proxy-stdout");
        readerThread.setDaemon(true);
        readerThread.start();

        long deadline = System.currentTimeMillis() + 15000L;
        boolean done = false;
        while (!done) {
            long remaining = deadline - System.currentTimeMillis();
            if (remaining <= 0) break;
            String line;
            try {
                line = lines.poll(remaining, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (line == null) {
                if (!proc.isAlive()) break;
                continue;
            }
            appendStartup(line);
            if (isCmethodsDone(line)) {
                done = true;
                break;
            }
            Cmethod cm = parseCmethod(line);
            if (cm != null) {
                methods.put(cm.transport, cm);
            } else if (line.startsWith("ENV-ERROR") || line.startsWith("VERSION-ERROR")
                    || line.startsWith("CMETHOD-ERROR")) {
                stop();
                throw new IOException("obfs4proxy error: " + line);
            }
        }
        if (!done) {
            String msg = "obfs4proxy did not announce CMETHODS DONE"
                    + (startupLog.length() > 0 ? " (" + startupLog.toString().trim() + ")" : "");
            stop();
            throw new IOException(msg);
        }
        running = true;
        // Keep draining stdout so the child never blocks on a full pipe.
        drainThread = new Thread(() -> {
            try {
                while (true) {
                    String l = lines.poll(1, java.util.concurrent.TimeUnit.SECONDS);
                    if (l == null && !proc.isAlive()) break;
                }
            } catch (InterruptedException ignored) {
            }
        }, "obfs4proxy-drain");
        drainThread.setDaemon(true);
        drainThread.start();
        if (logger != null) {
            logger.log("obfs4proxy ready: " + methods.values());
        }
    }

    private void appendStartup(String line) {
        if (startupLog.length() > 0) startupLog.append(" | ");
        if (startupLog.length() < 2000) startupLog.append(line);
    }

    public boolean isRunning() {
        return running && process != null && process.isAlive();
    }

    /** SOCKS5 port announced for the transport ("obfs3"/"obfs4"), or -1 when absent. */
    public int portFor(String transport) {
        if (transport == null) return -1;
        Cmethod cm = methods.get(transport.toLowerCase(Locale.ROOT));
        return cm == null ? -1 : cm.port;
    }

    public String startupLog() {
        return startupLog.toString();
    }

    /** Stops the child process (closes stdin -> EXIT_ON_STDIN_CLOSE, then destroys it). */
    public void stop() {
        running = false;
        Process p = process;
        process = null;
        if (p != null) {
            try {
                OutputStream os = p.getOutputStream();
                if (os != null) os.close();
            } catch (Exception ignored) {
            }
            try {
                p.destroy();
                if (p.isAlive()) {
                    Thread.sleep(300);
                    if (p.isAlive()) p.destroyForcibly();
                }
            } catch (Exception ignored) {
                try {
                    p.destroyForcibly();
                } catch (Exception ignored2) {
                }
            }
        }
        if (drainThread != null) {
            drainThread.interrupt();
            drainThread = null;
        }
    }
}
