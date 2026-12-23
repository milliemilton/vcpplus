package com.opentunnel.app.engine;

import android.net.IpPrefix;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import org.infradead.libopenconnect.LibOpenConnect;

import java.net.InetAddress;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * OpenConnect engine: subclasses the JNI wrapper {@code org.infradead.libopenconnect.
 * LibOpenConnect} (openconnect-wrapper.jar) and drives the native library
 * (libopenconnect.so + libstoken.so, both arm64-v8a).
 *
 * Flow (same as ics-openconnect): parseURL -> obtainCookie (onProcessAuthForm fills the
 * stored username/password + authgroup) -> makeCSTPConnection -> getIPInfo -> VpnService.
 * Builder.establish() -> setupTunFD(fd) -> mainloop(). Socket protection, live stats and
 * TUN setup are delivered through the LibOpenConnect callbacks.
 */
public class OpenConnectEngine extends LibOpenConnect {

    /** Callbacks into the hosting VpnService. All methods are called on the engine thread. */
    public interface Host {
        VpnService.Builder newBuilder();

        boolean protectSocket(int fd);

        void log(String message);

        void onConnected();

        void onDisconnected(String message);

        void onError(String message);

        /** Proxy mode: socks2tun bridge READY (local SOCKS5/HTTP listening). */
        default void onProxyReady(String socksUrl, String httpUrl) {
        }

        /** Android context for starting the socks2tun bridge (proxy mode). */
        default android.content.Context bridgeContext() {
            return null;
        }
    }

    private final Host host;
    private final Profile profile;
    private final String globalDnsOverride;
    private final String selfPackage;
    private final String filesDir;
    private final String cacheDir;
    private final GlobalSettings globalSettings;
    // Proxy mode (0.6.1): null descriptor = VPN mode (VpnService TUN).
    private final Socks2TunBridge.Descriptor proxyDescriptor;
    private Socks2TunBridge bridge;

    private final Object tunLock = new Object();
    private final Object statsLock = new Object();
    private ParcelFileDescriptor tunPfd;
    private volatile boolean stopRequested = false;
    private volatile boolean connected = false;
    private long rxBytes = 0;
    private long txBytes = 0;

    public OpenConnectEngine(Host host, Profile profile, String globalDnsOverride,
                             String selfPackage, String filesDir, String cacheDir) {
        this(host, profile, globalDnsOverride, selfPackage, filesDir, cacheDir, null);
    }

    public OpenConnectEngine(Host host, Profile profile, String globalDnsOverride,
                             String selfPackage, String filesDir, String cacheDir,
                             GlobalSettings globalSettings) {
        this(host, profile, globalDnsOverride, selfPackage, filesDir, cacheDir, globalSettings, null);
    }

    public OpenConnectEngine(Host host, Profile profile, String globalDnsOverride,
                             String selfPackage, String filesDir, String cacheDir,
                             GlobalSettings globalSettings,
                             Socks2TunBridge.Descriptor proxyDescriptor) {
        super("VPN Client Pro+ 0.5.5");
        this.host = host;
        this.profile = profile;
        this.globalDnsOverride = globalDnsOverride;
        this.selfPackage = selfPackage;
        this.filesDir = filesDir;
        this.cacheDir = cacheDir;
        this.globalSettings = globalSettings;
        this.proxyDescriptor = proxyDescriptor != null && proxyDescriptor.proxy ? proxyDescriptor : null;
    }

    public boolean isProxyMode() {
        return proxyDescriptor != null;
    }

    // ------------------------------------------------------------------
    // LibOpenConnect callbacks
    // ------------------------------------------------------------------

    @Override
    public int onProcessAuthForm(AuthForm authForm) {
        if (authForm.error != null && !authForm.error.isEmpty()) host.log("AUTH: error: " + authForm.error);
        if (authForm.message != null && !authForm.message.isEmpty()) host.log("AUTH: " + authForm.message);
        int r = OpenConnectConfig.fillAuthForm(authForm, profile);
        if (r == OC_FORM_RESULT_OK) {
            host.log("AUTH: submitted stored credentials" + (profile.username == null || profile.username.isEmpty() ? " (no username)" : " for " + profile.username));
        } else if (r == OC_FORM_RESULT_NEWGROUP) {
            host.log("AUTH: selecting authgroup '" + profile.group + "'");
        } else {
            host.log("AUTH: server form needs a credential the profile does not have (returned " + r + ")");
        }
        return r;
    }

    @Override
    public void onProgress(int level, String message) {
        if (message == null) return;
        String m = message.trim();
        if (m.isEmpty()) return;
        if (level <= PRG_ERR) host.log("LIB: ERROR: " + m);
        else host.log("LIB: " + m);
    }

    @Override
    public int onValidatePeerCert(String reason) {
        String sha256 = "";
        try {
            byte[] der = getPeerCertDER();
            if (der != null) sha256 = sha256Hex(der);
        } catch (Throwable ignored) {
        }
        String pin = profile == null || profile.ocCertPin == null ? "" : profile.ocCertPin.trim();
        if (!pin.isEmpty()) {
            boolean match = OpenConnectConfig.certPinMatches(pin, sha256);
            host.log("Certificate check: " + (reason == null ? "untrusted" : reason)
                    + (sha256.isEmpty() ? " (no peer certificate hash)" : " (SHA-256 " + sha256 + ")")
                    + (match ? " — matches the profile's SHA-256 pin, continuing"
                    : " — does NOT match the profile's SHA-256 pin, rejected"));
            return match ? 0 : -1;
        }
        boolean allow = profile != null && profile.sstpIgnoreCert;
        host.log("Certificate check: " + (reason == null ? "untrusted" : reason)
                + (sha256.isEmpty() ? "" : " (SHA-256 " + sha256 + ")")
                + (allow ? " — profile allows ignoring certificate errors, continuing" : " — rejected (enable 'Ignore certificate errors' to allow)"));
        return allow ? 0 : -1;
    }

    @Override
    public void onProtectSocket(int fd) {
        if (isProxyMode()) {
            // No TUN is established, so libopenconnect's sockets already use
            // the normal network — protect() is unnecessary (and would fail
            // without VPN consent).
            host.log("Proxy mode: socket fd " + fd + " needs no protect() (no TUN)");
            return;
        }
        if (!host.protectSocket(fd)) host.log("Could not protect OpenConnect socket fd " + fd);
    }

    @Override
    public void onStatsUpdate(VPNStats stats) {
        if (stats == null) return;
        synchronized (statsLock) {
            rxBytes = stats.rxBytes;
            txBytes = stats.txBytes;
        }
    }

    @Override
    public void onSetupTun() {
        // Invoked from the native mainloop when the tunnel device is not up yet (e.g. after
        // a reconnect). Establish our VpnService TUN (or, in proxy mode, a fresh
        // socketpair + restarted socks2tun bridge) and hand the fd to libopenconnect.
        if (!stopRequested) establishTun();
    }

    @Override
    public void onReconnected() {
        host.log("Session reconnected");
    }

    // ------------------------------------------------------------------
    // Engine run loop
    // ------------------------------------------------------------------

    /** Blocking connect + mainloop; call on a worker thread. */
    public void run() {
        String url = OpenConnectConfig.buildServerUrl(profile);
        host.log("OpenConnect libopenconnect " + LibOpenConnect.getVersion() + " — " + url);
        try {
            setLogLevel(LibOpenConnect.PRG_DEBUG);
            boolean xmlPost = profile == null || profile.ocXmlPost;
            setXMLPost(xmlPost);
            host.log("OpenConnect form mode: " + (xmlPost ? "XML POST" : "legacy HTTP POST"));
            setReportedOS("android");
            setMobileInfo("1.0", "android", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            disableDTLS();
            String flavor = OpenConnectConfig.normalizeProtocolFlavor(profile == null ? null : profile.ocProtocol);
            int protoRet = setProtocol(flavor);
            host.log("OpenConnect protocol flavor: " + flavor + (protoRet == 0 ? " (accepted)" : " (setProtocol=" + protoRet + ", not supported by libopenconnect)"));
            if (profile != null && profile.ocUserAgent != null && !profile.ocUserAgent.trim().isEmpty()) {
                setUseragent(profile.ocUserAgent.trim());
                host.log("OpenConnect User-Agent: " + profile.ocUserAgent.trim());
            }
            if (profile != null) setReqMTU(profile.effectiveMtu());
            OpenConnectConfig.LegacyTlsPlan legacyTls = OpenConnectConfig.legacyTlsPlan(profile);
            if (legacyTls.allowInsecureCrypto) {
                host.log(legacyTls.logLine);
                int allowRet = setAllowInsecureCrypto(true);
                if (allowRet == 0) {
                    host.log("Legacy TLS: setAllowInsecureCrypto(true) accepted by libopenconnect (TLS 1.0-1.1 / older ciphers allowed)");
                } else {
                    host.log("Legacy TLS: setAllowInsecureCrypto(true) returned " + allowRet + " — the server may still reject legacy TLS");
                }
                if (legacyTls.disablePfs) {
                    setPFS(false);
                    host.log("Legacy TLS: PFS disabled (setPFS(false)) for older server compatibility");
                }
                host.log("Note: the bundled JNI wrapper exposes setAllowInsecureCrypto/setPFS only (no direct GnuTLS priority-string setter); legacy version support comes from libopenconnect's allow_insecure_crypto implementation");
            }
            if (!OpenConnectConfig.extractCurl(filesDir)) {
                host.log("Note: could not extract curl helper (only needed for OIDC/SAML forms)");
            }

            int ret = parseURL(url);
            if (ret != 0) {
                host.onError("Invalid OpenConnect server address: " + url + " (parseURL=" + ret + ")");
                return;
            }
            ret = obtainCookie();
            if (ret < 0) {
                host.onError(stopRequested ? "Disconnected" : "OpenConnect authentication/handshake failed (obtainCookie=" + ret + ")");
                return;
            }
            if (ret > 0) {
                host.onError("OpenConnect authentication incomplete — the server requested interactive input not stored in this profile (or was cancelled)");
                return;
            }
            host.log("AUTH OK — establishing CSTP connection");
            ret = makeCSTPConnection();
            if (ret != 0) {
                host.onError("OpenConnect CSTP connection failed (makeCSTPConnection=" + ret + ")");
                return;
            }
            if (stopRequested) return;
            if (!establishTun()) {
                host.onError(isProxyMode() ? "Could not establish the OpenConnect proxy bridge (socks2tun)" : "Could not establish the Android TUN device for OpenConnect");
                return;
            }
            connected = true;
            host.onConnected();
            host.log("Entering OpenConnect mainloop");
            while (!stopRequested) {
                int r = mainloop(300, LibOpenConnect.RECONNECT_INTERVAL_MIN);
                if (r < 0) break;
            }
            host.onDisconnected(stopRequested ? "Disconnected" : "OpenConnect session ended");
        } catch (Throwable t) {
            String m = t.getMessage();
            host.onError("OpenConnect error: " + (m == null || m.isEmpty() ? t.getClass().getSimpleName() : m));
        } finally {
            closeTun();
        }
    }

    private void closeTun() {
        synchronized (tunLock) {
            if (bridge != null) {
                bridge.stop();
                bridge = null;
                android.content.Context ctx = host.bridgeContext();
                if (ctx != null) Socks2TunBridge.clearStatus(ctx, "openconnect");
            }
            if (tunPfd != null) {
                try {
                    tunPfd.close();
                } catch (Exception ignored) {
                }
                tunPfd = null;
            }
        }
    }

    /**
     * Proxy mode TUN: SOCK_DGRAM socketpair instead of VpnService.Builder.
     * Engine end goes to libopenconnect via setupTunFD, stack end to a fresh
     * socks2tun bridge with the IPInfo address/DNS/MTU. Called again from
     * onSetupTun after a reconnect: the old pair/bridge are torn down and a
     * fresh pair is handed off. Returns true only once the bridge reports
     * READY, so "connected" is gated on the local proxy listening.
     * Caller holds tunLock.
     */
    private boolean establishProxyTun(IPInfo ip) {
        // Tear down any previous pair/bridge (reconnect re-handoff).
        if (bridge != null) {
            bridge.stop();
            bridge = null;
        }
        if (tunPfd != null) {
            try {
                tunPfd.close();
            } catch (Exception ignored) {
            }
            tunPfd = null;
        }
        android.content.Context ctx = host.bridgeContext();
        if (ctx == null) {
            host.log("Proxy mode: no context available to start socks2tun bridge");
            return false;
        }
        Socks2TunBridge.Config cfg = proxyDescriptor.toConfig("openconnect");
        if (ip.addr != null) cfg.addIp(ip.addr);
        if (ip.netmask6 != null && !ip.netmask6.trim().isEmpty()) {
            cfg.addIp(NetUtils.splitCidr(ip.netmask6)[0]);
        }
        // DNS: global / per-profile override wins, otherwise server-pushed DNS
        // (same resolution order as the VPN-mode Builder path).
        List<String> override = new ArrayList<>();
        if (globalDnsOverride != null && !globalDnsOverride.trim().isEmpty()) {
            override.addAll(GlobalSettings.parseDnsList(globalDnsOverride));
        } else if (profile.dnsOverride != null && !profile.dnsOverride.trim().isEmpty()) {
            override.addAll(GlobalSettings.parseDnsList(profile.dnsOverride));
        }
        if (!override.isEmpty()) cfg.addDns(override);
        if (cfg.dns.isEmpty() && ip.DNS != null) {
            for (String d : ip.DNS) if (d != null) cfg.addDns(d.trim());
        }
        int mtu = ip.MTU > 0 ? ip.MTU : profile.effectiveMtu();
        if (profile.mtuOverride != null && !profile.mtuOverride.trim().isEmpty()) mtu = profile.effectiveMtu();
        cfg.mtu = mtu;
        if (cfg.ips.isEmpty()) {
            host.log("Proxy mode: server pushed no tunnel IP address — cannot start bridge");
            return false;
        }
        ParcelFileDescriptor[] pair;
        try {
            pair = Socks2TunBridge.createSocketPair(false);
        } catch (Throwable t) {
            host.log("Proxy mode socketpair failed: " + t);
            return false;
        }
        Socks2TunBridge b = new Socks2TunBridge();
        Socks2TunBridge.Ready ready = b.start(ctx, cfg, pair[1], host::log);
        if (ready == null) {
            Socks2TunBridge.closeQuietly(pair[0]);
            host.log("Proxy bridge did not come up — OpenConnect proxy mode aborted");
            return false;
        }
        int r = setupTunFD(pair[0].getFd());
        if (r != 0) {
            host.log("setupTunFD (proxy socketpair) failed: " + r);
            b.stop();
            Socks2TunBridge.closeQuietly(pair[0]);
            Socks2TunBridge.clearStatus(ctx, "openconnect");
            return false;
        }
        bridge = b;
        tunPfd = pair[0];
        host.log("Proxy TUN established (socketpair): ips=" + cfg.ips + ", mtu=" + mtu
                + ", dns=" + cfg.dns + " — local SOCKS5/HTTP via socks2tun, no Android TUN");
        host.onProxyReady(ready.socksUrl(), ready.httpUrl());
        return true;
    }

    /** Requests cancellation of a running {@link #run()} from another thread. */
    public void stop() {
        stopRequested = true;
        try {
            cancel();
        } catch (Throwable ignored) {
        }
        // Close the TUN immediately (once, synchronized) so Android clears the VPN key icon
        // even if libopenconnect's mainloop takes a moment to unwind after cancel().
        closeTun();
    }

    public boolean isConnected() {
        return connected;
    }

    /** {rxBytes, txBytes} from onStatsUpdate, or null when unavailable. */
    public long[] trafficTotals() {
        synchronized (statsLock) {
            if (rxBytes == 0 && txBytes == 0) return new long[]{0, 0};
            return new long[]{rxBytes, txBytes};
        }
    }

    /** Bytes totals from the last stats callback was requested by the service at 1 Hz. */
    public void requestStatsNow() {
        try {
            if (connected && !stopRequested) requestStats();
        } catch (Throwable ignored) {
        }
    }

    // ------------------------------------------------------------------
    // TUN setup via VpnService.Builder
    // ------------------------------------------------------------------

    private boolean establishTun() {
        synchronized (tunLock) {
            if (tunPfd != null && !isProxyMode()) return true;
            IPInfo ip = getIPInfo();
            if (ip == null) {
                host.log("getIPInfo() returned null");
                return false;
            }
            if (isProxyMode()) {
                return establishProxyTun(ip);
            }
            try {
                VpnService.Builder b = host.newBuilder();
                int minMtu = 576;

                if (ip.addr != null && ip.netmask != null) {
                    int prefix = NetUtils.ipv4PrefixFromMask(ip.netmask);
                    if (prefix < 0) {
                        host.log("IPv4 netmask is not contiguous: " + ip.netmask + " — using /32");
                        prefix = 32;
                    }
                    b.addAddress(ip.addr, prefix);
                    host.log("IPv4: " + ip.addr + "/" + prefix);
                }
                if (ip.netmask6 != null && !ip.netmask6.trim().isEmpty()) {
                    // libopenconnect reports netmask6 as "addr/prefix"
                    String[] ss = NetUtils.splitCidr(ip.netmask6);
                    int prefix = 64;
                    try {
                        prefix = Integer.parseInt(ss[1]);
                    } catch (Exception ignored) {
                    }
                    b.addAddress(ss[0], prefix);
                    host.log("IPv6: " + ss[0] + "/" + prefix);
                    minMtu = 1280;
                }
                int mtu = ip.MTU > 0 ? ip.MTU : profile.effectiveMtu();
                if (profile.mtuOverride != null && !profile.mtuOverride.trim().isEmpty()) mtu = profile.effectiveMtu();
                if (mtu < minMtu) mtu = minMtu;
                b.setMtu(mtu);

                // Routes: default route(s) unless the server pushed split-includes.
                List<String> subnets = new ArrayList<>();
                if (ip.splitIncludes != null) {
                    for (String s : ip.splitIncludes) if (s != null && !s.trim().isEmpty()) subnets.add(s.trim());
                }
                if (subnets.isEmpty()) {
                    if (ip.addr != null) {
                        b.addRoute("0.0.0.0", 0);
                        host.log("ROUTE: 0.0.0.0/0");
                    }
                    if (ip.netmask6 != null && !ip.netmask6.trim().isEmpty()) {
                        b.addRoute("::", 0);
                        host.log("ROUTE: ::/0");
                    }
                }
                for (String s : subnets) {
                    addRouteCidr(b, s, host, true);
                }
                // Split excludes (API 33+ excludeRoute; ignored on older Android, logged).
                if (ip.splitExcludes != null && !ip.splitExcludes.isEmpty()) {
                    for (String s : ip.splitExcludes) {
                        if (s == null || s.trim().isEmpty()) continue;
                        if (Build.VERSION.SDK_INT >= 33) {
                            addExcludeCidr(b, s.trim());
                        } else {
                            host.log("ROUTE exclude not supported before Android 13, skipped: " + s);
                        }
                    }
                }
                // Profile Routing tab include/exclude routes.
                if (profile.includeRoutes != null) {
                    for (String s : profile.includeRoutes) {
                        if (s != null && !s.trim().isEmpty()) addRouteCidr(b, s.trim(), host, false);
                    }
                }
                if (profile.excludeRoutes != null && Build.VERSION.SDK_INT >= 33) {
                    for (String s : profile.excludeRoutes) {
                        if (s != null && !s.trim().isEmpty()) addExcludeCidr(b, s.trim());
                    }
                }

                // DNS: global / per-profile override wins, otherwise server-pushed DNS.
                List<String> dns = new ArrayList<>();
                List<String> override = new ArrayList<>();
                if (globalDnsOverride != null && !globalDnsOverride.trim().isEmpty()) {
                    override.addAll(GlobalSettings.parseDnsList(globalDnsOverride));
                } else if (profile.dnsOverride != null && !profile.dnsOverride.trim().isEmpty()) {
                    override.addAll(GlobalSettings.parseDnsList(profile.dnsOverride));
                }
                if (!override.isEmpty()) {
                    for (String s : override) if (GlobalSettings.isIpLiteral(s)) dns.add(s);
                }
                if (dns.isEmpty() && ip.DNS != null) {
                    for (String s : ip.DNS) if (s != null && GlobalSettings.isIpLiteral(s.trim())) dns.add(s.trim());
                }
                for (String d : dns) {
                    try {
                        b.addDnsServer(d);
                        b.addRoute(d, d.contains(":") ? 128 : 32);
                        host.log("DNS: " + d);
                    } catch (Exception e) {
                        host.log("DNS skipped: " + d + " (" + e.getMessage() + ")");
                    }
                }
                if (ip.domain != null && !ip.domain.trim().isEmpty()) {
                    try {
                        b.addSearchDomain(ip.domain.trim());
                    } catch (Exception ignored) {
                    }
                }

                b.setSession("VPN Client Pro+");
                configurePerApp(b, profile, host, selfPackage, globalSettings);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false);

                ParcelFileDescriptor pfd = b.establish();
                if (pfd == null) {
                    host.log("VpnService.Builder.establish() returned null (VPN permission not granted?)");
                    return false;
                }
                int r = setupTunFD(pfd.getFd());
                if (r != 0) {
                    host.log("setupTunFD failed: " + r);
                    try {
                        pfd.close();
                    } catch (Exception ignored) {
                    }
                    return false;
                }
                tunPfd = pfd;
                host.log("TUN established: mtu=" + mtu + ", dns=" + dns);
                return true;
            } catch (Exception e) {
                host.log("TUN setup error: " + e.getMessage());
                return false;
            }
        }
    }

    private static void addRouteCidr(VpnService.Builder b, String cidr, Host host, boolean log) {
        String s = cidr.trim();
        String[] parts = NetUtils.splitCidr(s);
        int prefix;
        try {
            prefix = parts[1].isEmpty() ? (parts[0].contains(":") ? 128 : 32) : Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            host.log("ROUTE: skipping invalid route '" + s + "'");
            return;
        }
        try {
            b.addRoute(parts[0], prefix);
            if (log) host.log("ROUTE: " + parts[0] + "/" + prefix);
        } catch (Exception e) {
            host.log("ROUTE: skipping invalid route '" + s + "' (" + e.getMessage() + ")");
        }
    }

    private static void addExcludeCidr(VpnService.Builder b, String cidr) {
        String[] parts = NetUtils.splitCidr(cidr.trim());
        int prefix;
        try {
            prefix = parts[1].isEmpty() ? (parts[0].contains(":") ? 128 : 32) : Integer.parseInt(parts[1]);
            b.excludeRoute(new IpPrefix(InetAddress.getByName(parts[0]), prefix));
        } catch (Exception ignored) {
        }
    }

    private static void configurePerApp(VpnService.Builder b, Profile p, Host host, String self, GlobalSettings settings) {
        String mode = GlobalSettings.effectiveSplitMode(p, settings);
        List<String> apps = new ArrayList<>(GlobalSettings.effectiveSplitApps(p, settings));
        apps.remove(self);
        if (settings != null && settings.isGlobalSplitActive()) {
            host.log("Global split tunneling active: " + mode + " (" + apps.size() + " app(s))");
        }
        if ("ALLOW".equals(mode) && !apps.isEmpty()) {
            int added = 0;
            for (String pkg : apps) {
                if (pkg == null || pkg.trim().isEmpty()) continue;
                try {
                    b.addAllowedApplication(pkg.trim());
                    added++;
                } catch (Exception e) {
                    host.log("Split tunnel: app not installed, skipped: " + pkg);
                }
            }
            if (added == 0) addDisallowedSafe(b, self);
        } else {
            addDisallowedSafe(b, self);
            if ("DISALLOW".equals(mode)) {
                for (String pkg : apps) {
                    if (pkg == null || pkg.trim().isEmpty()) continue;
                    try {
                        b.addDisallowedApplication(pkg.trim());
                    } catch (Exception e) {
                        host.log("Split tunnel: app not installed, skipped: " + pkg);
                    }
                }
            }
        }
    }

    private static void addDisallowedSafe(VpnService.Builder b, String pkg) {
        try {
            b.addDisallowedApplication(pkg);
        } catch (Exception ignored) {
        }
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(data);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < d.length; i++) {
                sb.append(String.format(Locale.ROOT, "%02x", d[i]));
                if (i < d.length - 1) sb.append(':');
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
