package com.opentunnel.app.engine;

import android.content.pm.PackageManager;
import android.net.IpPrefix;
import android.net.ProxyInfo;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Capturing {@link VpnService.Builder} subclass used by the bytecode-patched
 * SSTP library (see tools/sstp-patch/README.md): SharedBridge.&lt;init&gt; in
 * the vendored vpnprotocols-sstp AAR instantiates this class instead of a
 * plain Builder, so every addAddress/addRoute/addDnsServer/setMtu/
 * setBlocking call from IPTerminal is captured.
 *
 * In VPN mode (descriptor file absent / proxy=0) every call delegates to the
 * real Builder unchanged — behaviour is identical to the stock library.
 *
 * In proxy mode establish() never touches the real Builder: it creates a
 * SOCK_DGRAM socketpair, starts the socks2tun bridge in this (:sstp)
 * process with the captured tunnel address/DNS/MTU, and returns the engine
 * end as the "TUN" ParcelFileDescriptor. IPTerminal then reads/writes raw
 * IP packets on it exactly as it would on a TUN fd. No VPN consent is
 * needed and the SSLTerminal protect(Socket) call becomes a harmless no-op
 * in effect (the socket already uses the normal network; protect() on an
 * unprepared VpnService simply returns false and SSTP ignores the result).
 *
 * The returned ParcelFileDescriptor is a subclass whose close() also stops
 * the bridge (IPTerminal.close() calls fd.close() on disconnect). A static
 * holder additionally stops any previous bridge when a new establish()
 * happens (reconnect), so bridges never stack up.
 */
public class SstpCapturingBuilder extends VpnService.Builder {

    private static final String TAG = "SstpCapturingBuilder";

    private static final Object BRIDGE_LOCK = new Object();
    private static Socks2TunBridge activeBridge;

    private final VpnService service;
    private final List<String> addresses = new ArrayList<>();
    private final List<String> dnsServers = new ArrayList<>();
    private final List<String> routes = new ArrayList<>();
    private int mtu = 0;
    private boolean blocking = false;

    public SstpCapturingBuilder(VpnService service) {
        service.super(); // Builder is a non-static inner class of VpnService
        this.service = service;
    }

    private Socks2TunBridge.Descriptor descriptor() {
        return Socks2TunBridge.Descriptor.readFrom(
                Socks2TunBridge.descriptorFile(service, "sstp"));
    }

    private boolean proxyMode() {
        return descriptor().proxy;
    }

    // ------------------------------------------------------------------
    // Captured Builder calls (delegate in VPN mode, capture-only in proxy)
    // ------------------------------------------------------------------

    @Override
    public VpnService.Builder addAddress(String address, int prefixLength) {
        if (address != null && !addresses.contains(address)) addresses.add(address);
        return proxyMode() ? this : super.addAddress(address, prefixLength);
    }

    @Override
    public VpnService.Builder addAddress(InetAddress address, int prefixLength) {
        if (address != null) {
            String host = address.getHostAddress();
            if (host != null && !addresses.contains(host)) addresses.add(host);
        }
        return proxyMode() ? this : super.addAddress(address, prefixLength);
    }

    @Override
    public VpnService.Builder addRoute(String address, int prefixLength) {
        routes.add(address + "/" + prefixLength);
        return proxyMode() ? this : super.addRoute(address, prefixLength);
    }

    @Override
    public VpnService.Builder addRoute(InetAddress address, int prefixLength) {
        routes.add((address == null ? "?" : address.getHostAddress()) + "/" + prefixLength);
        return proxyMode() ? this : super.addRoute(address, prefixLength);
    }

    @Override
    public VpnService.Builder addDnsServer(String address) {
        if (address != null && !dnsServers.contains(address.trim())) {
            dnsServers.add(address.trim());
        }
        return proxyMode() ? this : super.addDnsServer(address);
    }

    @Override
    public VpnService.Builder addDnsServer(InetAddress address) {
        if (address != null) {
            String host = address.getHostAddress();
            if (host != null && !dnsServers.contains(host)) dnsServers.add(host);
        }
        return proxyMode() ? this : super.addDnsServer(address);
    }

    @Override
    public VpnService.Builder setMtu(int mtu) {
        this.mtu = mtu;
        return proxyMode() ? this : super.setMtu(mtu);
    }

    @Override
    public VpnService.Builder setBlocking(boolean blocking) {
        this.blocking = blocking;
        return proxyMode() ? this : super.setBlocking(blocking);
    }

    // The remaining Builder configuration is meaningless without a TUN
    // (per-app rules, session, search domains, families, HTTP proxy):
    // capture-and-ignore in proxy mode, delegate in VPN mode.

    @Override
    public VpnService.Builder addAllowedApplication(String packageName)
            throws PackageManager.NameNotFoundException {
        return proxyMode() ? this : super.addAllowedApplication(packageName);
    }

    @Override
    public VpnService.Builder addDisallowedApplication(String packageName)
            throws PackageManager.NameNotFoundException {
        return proxyMode() ? this : super.addDisallowedApplication(packageName);
    }

    @Override
    public VpnService.Builder addSearchDomain(String domain) {
        return proxyMode() ? this : super.addSearchDomain(domain);
    }

    @Override
    public VpnService.Builder allowFamily(int family) {
        return proxyMode() ? this : super.allowFamily(family);
    }

    @Override
    public VpnService.Builder allowBypass() {
        return proxyMode() ? this : super.allowBypass();
    }

    @Override
    public VpnService.Builder setSession(String session) {
        return proxyMode() ? this : super.setSession(session);
    }

    @Override
    public VpnService.Builder setMetered(boolean isMetered) {
        return proxyMode() ? this : super.setMetered(isMetered);
    }

    @Override
    public VpnService.Builder setHttpProxy(ProxyInfo proxyInfo) {
        return proxyMode() ? this : super.setHttpProxy(proxyInfo);
    }

    @Override
    public VpnService.Builder excludeRoute(IpPrefix prefix) {
        return proxyMode() ? this : super.excludeRoute(prefix);
    }

    // ------------------------------------------------------------------
    // establish()
    // ------------------------------------------------------------------

    @Override
    public ParcelFileDescriptor establish() {
        Socks2TunBridge.Descriptor descriptor = descriptor();
        if (!descriptor.proxy) {
            return super.establish();
        }
        stopActiveBridge();
        Socks2TunBridge.Config cfg = descriptor.toConfig("sstp");
        cfg.addIps(addresses);
        cfg.addDns(dnsServers);
        cfg.mtu = mtu > 0 ? mtu : Socks2TunBridge.DEFAULT_MTU;
        if (Socks2TunBridge.usableIps(cfg.ips).isEmpty()) {
            Log.e(TAG, "SSTP proxy mode: no usable tunnel address captured " + addresses
                    + " — establish() returning null");
            return null;
        }
        ParcelFileDescriptor[] pair;
        try {
            // IPTerminal setBlocking(true) and reads via FileInputStream:
            // keep the engine end blocking, like the TUN it replaces.
            pair = Socks2TunBridge.createSocketPair(true);
        } catch (Throwable t) {
            Log.e(TAG, "SSTP proxy mode socketpair failed", t);
            return null;
        }
        Socks2TunBridge bridge = new Socks2TunBridge();
        Socks2TunBridge.Ready ready = bridge.start(service, cfg, pair[1],
                line -> Log.i(TAG, line));
        if (ready == null) {
            Socks2TunBridge.closeQuietly(pair[0]);
            Log.e(TAG, "SSTP proxy bridge did not come up — establish() returning null");
            return null;
        }
        synchronized (BRIDGE_LOCK) {
            activeBridge = bridge;
        }
        Log.i(TAG, "SSTP proxy TUN established (socketpair): ips=" + cfg.ips
                + " dns=" + cfg.dns + " mtu=" + cfg.mtu + " routes=" + routes
                + " blocking=" + blocking
                + " socks=" + ready.socksAddr + " http=" + ready.httpAddr);
        return new BridgeParcelFileDescriptor(pair[0], bridge);
    }

    /** Stops the bridge from a previous establish() (reconnect / teardown). */
    public static void stopActiveBridge() {
        Socks2TunBridge bridge;
        synchronized (BRIDGE_LOCK) {
            bridge = activeBridge;
            activeBridge = null;
        }
        if (bridge != null) bridge.stop();
    }

    /**
     * Engine-end fd handed to IPTerminal; close() (called by
     * IPTerminal.close() on disconnect) also stops the bridge, since the
     * bridge cannot detect a datagram peer closing while idle.
     */
    static final class BridgeParcelFileDescriptor extends ParcelFileDescriptor {
        private final ParcelFileDescriptor delegate;
        private final Socks2TunBridge bridge;
        private boolean closed;

        BridgeParcelFileDescriptor(ParcelFileDescriptor delegate, Socks2TunBridge bridge) {
            // Copy constructor shares the delegate's FileDescriptor; close()
            // closes the delegate only (never super.close(), which would
            // double-close the same fd).
            super(delegate);
            this.delegate = delegate;
            this.bridge = bridge;
        }

        @Override
        public synchronized void close() {
            if (closed) return;
            closed = true;
            try {
                delegate.close();
            } catch (Throwable ignored) {
            }
            synchronized (BRIDGE_LOCK) {
                if (activeBridge == bridge) activeBridge = null;
            }
            bridge.stop();
        }
    }
}
