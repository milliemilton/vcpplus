package com.opentunnel.app.engine;

import android.content.Context;

import com.opentunnel.app.model.Profile;
import com.wireguard.android.backend.BackendException;
import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Statistics;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;

import java.util.ArrayList;
import java.util.List;

/**
 * Live WireGuard engine wrapping the official WireGuard Android tunnel library
 * (com.wireguard.android:tunnel, Go userspace backend / wg-go).
 *
 * Note: only real WireGuard is handled here. AmneziaWG profiles need AmneziaWG's
 * modified protocol (junk packets / header obfuscation) and are intentionally not
 * routed through this engine.
 */
public final class WireGuardEngine {

    public static final String TUNNEL_NAME = "opentunnel-mod"; // max 15 chars for WireGuard names

    public interface Callback {
        void onConnected();

        void onDisconnected();

        void onError(String message);
    }

    private final Context appContext;
    private final String selfPackage;
    private GoBackend backend;
    private Tunnel tunnel;
    private volatile Tunnel.State state = Tunnel.State.DOWN;
    private Callback callback;
    private volatile boolean wantUp = false;

    public WireGuardEngine(Context context) {
        this.appContext = context.getApplicationContext();
        this.selfPackage = this.appContext.getPackageName();
        this.backend = new GoBackend(this.appContext);
    }

    /** Builds the wg-quick config text using the saved global DNS and split-tunnel settings. */
    public String buildConfigText(Profile p) throws IllegalArgumentException {
        String globalDns = PrefsProvider.effectiveDnsOverride(appContext);
        return buildConfigText(p, selfPackage, globalDns, PrefsProvider.getSettings(appContext));
    }

    /**
     * Pure static builder (unit-testable): globalDnsOverride (comma separated, may be null/empty)
     * replaces the profile's own DNS when set.
     */
    public static String buildConfigText(Profile p, String selfPackage, String globalDnsOverride) throws IllegalArgumentException {
        return buildConfigText(p, selfPackage, globalDnsOverride, null);
    }

    /** Pure static builder including the global split-tunnel override (GlobalSettings). */
    public static String buildConfigText(Profile p, String selfPackage, String globalDnsOverride,
                                         com.opentunnel.app.model.GlobalSettings settings) throws IllegalArgumentException {
        StringBuilder sb = new StringBuilder();
        sb.append("[Interface]\n");
        sb.append("PrivateKey = ").append(safe(p.privateKey)).append('\n');
        sb.append("Address = ").append(safe(p.address)).append('\n');
        String dns;
        if (globalDnsOverride != null && !globalDnsOverride.trim().isEmpty()) {
            dns = globalDnsOverride.trim().replace(" ", "");
        } else {
            dns = safe(p.dnsOverride).replace(" ", "");
        }
        if (dns.isEmpty()) dns = "1.1.1.1";
        // WireGuard's config expects comma separated DNS servers without spaces
        sb.append("DNS = ").append(dns).append('\n');
        sb.append("MTU = ").append(p.effectiveMtu()).append('\n');
        if (!safe(p.listenPort).trim().isEmpty()) sb.append("ListenPort = ").append(p.listenPort.trim()).append('\n');

        // Per-app split tunneling: the VPN app's own package must stay outside the tunnel
        // so wg-go's encrypted UDP socket to the endpoint is not routed back into itself.
        String mode = com.opentunnel.app.model.GlobalSettings.effectiveSplitMode(p, settings);
        List<String> apps = new ArrayList<>(com.opentunnel.app.model.GlobalSettings.effectiveSplitApps(p, settings));
        if ("ALLOW".equals(mode)) {
            apps.remove(selfPackage);
            if (!apps.isEmpty()) {
                sb.append("IncludedApplications = ").append(joinApps(apps)).append('\n');
            } else {
                sb.append("ExcludedApplications = ").append(selfPackage).append('\n');
            }
        } else if ("DISALLOW".equals(mode)) {
            apps.remove(selfPackage);
            apps.add(0, selfPackage);
            sb.append("ExcludedApplications = ").append(joinApps(apps)).append('\n');
        } else {
            sb.append("ExcludedApplications = ").append(selfPackage).append('\n');
        }

        sb.append('\n').append("[Peer]\n");
        sb.append("PublicKey = ").append(safe(p.publicKey)).append('\n');
        if (!safe(p.presharedKey).trim().isEmpty()) sb.append("PresharedKey = ").append(p.presharedKey.trim()).append('\n');
        String allowed = safe(p.allowedIps).trim();
        if (allowed.isEmpty()) allowed = "0.0.0.0/0, ::/0";
        sb.append("AllowedIPs = ").append(allowed).append('\n');
        String ep = safe(p.endpoint).trim();
        if (ep.isEmpty()) ep = p.host() + ":" + p.portOrZero();
        sb.append("Endpoint = ").append(ep).append('\n');
        String ka = safe(p.keepalive).trim();
        if (!ka.isEmpty() && !"0".equals(ka)) sb.append("PersistentKeepalive = ").append(ka).append('\n');
        return sb.toString();
    }

    /** Tiny indirection so the static builder does not import Android classes. */
    private static final class PrefsProvider {
        static String effectiveDnsOverride(Context c) {
            return com.opentunnel.app.util.Prefs.effectiveDnsOverride(c);
        }

        static com.opentunnel.app.model.GlobalSettings getSettings(Context c) {
            return com.opentunnel.app.util.Prefs.getSettings(c);
        }
    }

    private static String joinApps(List<String> apps) {
        StringBuilder sb = new StringBuilder();
        for (String a : apps) {
            if (a == null || a.trim().isEmpty()) continue;
            if (sb.length() > 0) sb.append(", ");
            sb.append(a.trim());
        }
        return sb.toString();
    }

    private static String safe(String s) {
        return s == null ? "" : s.trim();
    }

    /** Blocking connect; call from a worker thread. */
    public void connect(Profile profile, Callback cb) throws Exception {
        this.callback = cb;
        String configText = buildConfigText(profile);
        Config config = Config.parse(new java.io.BufferedReader(new java.io.StringReader(configText)));
        tunnel = new Tunnel() {
            @Override
            public String getName() {
                return TUNNEL_NAME;
            }

            @Override
            public void onStateChange(Tunnel.State newState) {
                state = newState;
                Callback c = callback;
                if (c == null) return;
                if (newState == Tunnel.State.UP) {
                    c.onConnected();
                } else if (newState == Tunnel.State.DOWN && wantUp) {
                    // unexpected tear-down (e.g. another VPN replaced ours or system revoked)
                    c.onDisconnected();
                }
            }
        };
        wantUp = true;
        Tunnel.State result = backend.setState(tunnel, Tunnel.State.UP, config);
        state = result;
        if (result != Tunnel.State.UP) {
            wantUp = false;
            throw new IllegalStateException("WireGuard tunnel did not come up (state " + result + ")");
        }
        Callback c = this.callback;
        if (c != null) c.onConnected();
    }

    /** Blocking disconnect; call from a worker thread. */
    public void disconnect() throws Exception {
        wantUp = false;
        if (backend != null) {
            backend.setState(tunnel, Tunnel.State.DOWN, null);
        }
        state = Tunnel.State.DOWN;
        Callback c = callback;
        if (c != null) c.onDisconnected();
    }

    public boolean isUp() {
        return state == Tunnel.State.UP;
    }

    /** Returns {rxBytes, txBytes} since tunnel start, or null when unavailable. */
    public long[] trafficTotals() {
        try {
            if (backend == null || tunnel == null) return null;
            Statistics stats = backend.getStatistics(tunnel);
            if (stats == null) return null;
            return new long[]{stats.totalRx(), stats.totalTx()};
        } catch (Throwable t) {
            return null;
        }
    }

    public static String describeError(Exception e) {
        if (e instanceof BackendException) {
            BackendException.Reason r = ((BackendException) e).getReason();
            if (r == BackendException.Reason.VPN_NOT_AUTHORIZED) {
                return "VPN permission not granted";
            }
            return "WireGuard backend error: " + r + (e.getMessage() != null ? " (" + e.getMessage() + ")" : "");
        }
        String msg = e.getMessage();
        return msg == null || msg.isEmpty() ? e.getClass().getSimpleName() : msg;
    }
}
