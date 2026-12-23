package com.opentunnel.app.engine;

import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * Builds the Xray-core JSON configuration for a profile.
 *
 * VPN (TUN) mode config always contains:
 *   - a "tun" inbound (Xray's Android TUN inbound reads the fd from xray.tun.fd,
 *     which libv2ray sets from the second argument of startLoop)
 *   - a proxy outbound ("proxy") generated from the profile fields (or the raw JSON config)
 *   - "direct" (freedom) and "block" (blackhole) outbounds
 *   - "dns-out" outbound + port 53 routing rule + dns section
 *   - stats enabled (needed for live traffic graphs)
 *
 * Proxy mode config (no Android VpnService/TUN):
 *   - "socks" + "http" inbounds on 127.0.0.1:<socksPort>/<httpPort> (or 0.0.0.0 when
 *     localhostOnly is false) and NO "tun" inbound
 *   - the same proxy/direct/block/dns-out outbounds, optional proxy-chain dialer and routing
 *
 * Xray-core v26.12.22 shapes: proxy outbounds are FLAT (settings.address/port beside
 * id/password/method/user/pass) — the nested settings.vnext[] / settings.servers[]
 * lists are refused by the core. Multiplex is settings.multiplex{maxInnerConns,
 * xudpMaxInnerConns} for VLESS/VMess only (old settings.mux / outbound mux ignored).
 * Raw user JSON is migrated to the flat form on adapt. dns.servers is the DNS module
 * (not an outbound) and stays a list. The h2 transport was removed upstream and is
 * emitted as xhttp.
 *
 * Pure Java (org.json only) and unit-testable on the JVM.
 */
public final class XrayConfigBuilder {

    public static final String TUN_TAG = "tun-in";
    public static final String SOCKS_TAG = "socks-in";
    public static final String HTTP_TAG = "http-in";
    public static final String PROXY_TAG = "proxy";
    public static final String DIRECT_TAG = "direct";
    public static final String BLOCK_TAG = "block";
    public static final String DNS_OUT_TAG = "dns-out";
    public static final String DIALER_TAG = "dialer-proxy";
    public static final String FRAGMENT_TAG = "fragment-out";
    public static final String DEFAULT_DOH_DNS = "https://1.1.1.1/dns-query";

    private XrayConfigBuilder() {
    }

    public static String build(Profile p) throws Exception {
        return build(p, null);
    }

    /**
     * @param globalDnsOverride optional comma separated global DNS override (from GlobalSettings);
     *                          null/empty means use the profile's own DNS.
     */
    public static String build(Profile p, String globalDnsOverride) throws Exception {
        if (p.useRawJson()) {
            String raw = p.xrayJson.trim();
            JSONObject root = new JSONObject(raw);
            if (!root.has("outbounds")) {
                throw new IllegalArgumentException("Raw Xray JSON has no \"outbounds\" array");
            }
            return adaptRawConfig(root, p, globalDnsOverride).toString();
        }
        return buildFromFields(p, globalDnsOverride).toString();
    }

    // ------------------------------------------------------------------
    // Raw JSON handling: keep the user's config, ensure tun inbound + stats
    // ------------------------------------------------------------------

    private static JSONObject adaptRawConfig(JSONObject root, Profile p, String globalDnsOverride) throws Exception {
        ensureLog(root);
        ensureStats(root);
        migrateOutboundsToFlat(root);

        if (hasGlobalDns(globalDnsOverride)) applyGlobalDnsToRoot(root, globalDnsOverride);

        JSONArray inbounds = root.optJSONArray("inbounds");
        if (inbounds == null) {
            inbounds = new JSONArray();
            root.put("inbounds", inbounds);
        }
        JSONObject tunInbound = null;
        for (int i = 0; i < inbounds.length(); i++) {
            JSONObject in = inbounds.optJSONObject(i);
            if (in != null && "tun".equalsIgnoreCase(in.optString("protocol", ""))) {
                tunInbound = in;
                break;
            }
        }
        if (tunInbound == null) {
            tunInbound = newTunInbound(p.effectiveMtu());
            inbounds.put(tunInbound);
        } else {
            JSONObject s = tunInbound.optJSONObject("settings");
            if (s == null) {
                s = new JSONObject();
                tunInbound.put("settings", s);
            }
            if (!s.has("mtu")) s.put("mtu", p.effectiveMtu());
        }
        String tunTag = tunInbound.optString("tag", "");

        // If the raw config defines DNS servers, make sure DNS queries entering the tunnel are sent
        // to the DNS module instead of leaking as plain UDP to the proxy outbound.
        if (root.has("dns")) {
            ensureDnsOutAndRule(root, tunTag);
        }
        return root;
    }

    private static JSONObject adaptRawConfigProxy(JSONObject root, Profile p, int socksPort, int httpPort,
                                                  boolean localhostOnly, String globalDnsOverride) throws Exception {
        ensureLog(root);
        ensureStats(root);
        migrateOutboundsToFlat(root);

        if (hasGlobalDns(globalDnsOverride)) applyGlobalDnsToRoot(root, globalDnsOverride);

        // Proxy mode never uses a TUN: replace inbounds with SOCKS5 + HTTP listeners.
        JSONArray inbounds = new JSONArray();
        inbounds.put(newSocksInbound(socksPort, localhostOnly));
        inbounds.put(newHttpInbound(httpPort, localhostOnly));
        root.put("inbounds", inbounds);

        if (root.has("dns")) {
            ensureDnsOutAndRule(root, SOCKS_TAG, HTTP_TAG);
        }
        return root;
    }

    /**
     * Migrates raw-config outbounds to the Xray-core v26.12.22 flat form:
     * settings.vnext[0]/servers[0] fields move directly under settings (first entry
     * wins for multi-entry lists), users[0] fields (id/flow/encryption/alterId/
     * security) flatten too, settings.mux / outbound-level mux becomes
     * settings.multiplex for vless/vmess (dropped for other protocols, which no
     * longer multiplex), and the removed h2 transport becomes xhttp.
     */
    static void migrateOutboundsToFlat(JSONObject root) throws Exception {
        JSONArray outbounds = root.optJSONArray("outbounds");
        if (outbounds == null) return;
        for (int i = 0; i < outbounds.length(); i++) {
            JSONObject out = outbounds.optJSONObject(i);
            if (out == null) continue;
            String protocol = out.optString("protocol", "").toLowerCase(java.util.Locale.ROOT);
            JSONObject settings = out.optJSONObject("settings");
            if (settings != null) {
                for (String nestedKey : new String[]{"vnext", "servers"}) {
                    JSONArray nested = settings.optJSONArray(nestedKey);
                    if (nested != null && nested.length() > 0) {
                        JSONObject first = nested.optJSONObject(0);
                        if (first != null) {
                            java.util.Iterator<String> keys = first.keys();
                            while (keys.hasNext()) {
                                String k = keys.next();
                                if ("users".equals(k)) continue;
                                if (!settings.has(k)) settings.put(k, first.opt(k));
                            }
                            JSONArray users = first.optJSONArray("users");
                            if (users != null && users.length() > 0) {
                                JSONObject user = users.optJSONObject(0);
                                if (user != null) {
                                    java.util.Iterator<String> ukeys = user.keys();
                                    while (ukeys.hasNext()) {
                                        String k = ukeys.next();
                                        if (!settings.has(k)) settings.put(k, user.opt(k));
                                    }
                                }
                            }
                        }
                        settings.remove(nestedKey);
                    }
                }
                // mux -> multiplex (vless/vmess only)
                JSONObject mux = settings.optJSONObject("mux");
                if (mux == null) mux = out.optJSONObject("mux");
                settings.remove("mux");
                out.remove("mux");
                if (mux != null && ("vless".equals(protocol) || "vmess".equals(protocol))
                        && mux.optBoolean("enabled", true) && !settings.has("multiplex")) {
                    int concurrency = mux.optInt("concurrency",
                            mux.optInt("maxInnerConns", 8));
                    if (concurrency < 1) concurrency = 1;
                    if (concurrency > 16) concurrency = 16;
                    JSONObject multiplex = new JSONObject();
                    multiplex.put("maxInnerConns", concurrency);
                    multiplex.put("xudpMaxInnerConns", concurrency);
                    settings.put("multiplex", multiplex);
                }
            }
            JSONObject stream = out.optJSONObject("streamSettings");
            if (stream != null && "h2".equalsIgnoreCase(stream.optString("network", ""))) {
                JSONObject h2 = stream.optJSONObject("h2Settings");
                stream.put("network", "xhttp");
                stream.remove("h2Settings");
                if (!stream.has("xhttpSettings")) {
                    JSONObject xhttp = new JSONObject();
                    xhttp.put("path", h2 == null ? "/" : h2.optString("path", "/"));
                    JSONArray hosts = h2 == null ? null : h2.optJSONArray("host");
                    if (hosts != null && hosts.length() > 0) xhttp.put("host", hosts.optString(0));
                    xhttp.put("mode", "auto");
                    stream.put("xhttpSettings", xhttp);
                }
            }
        }
    }

    private static void ensureDnsOutAndRule(JSONObject root, String... inboundTags) throws Exception {
        JSONArray outbounds = root.optJSONArray("outbounds");
        boolean hasDnsOut = false;
        if (outbounds != null) {
            for (int i = 0; i < outbounds.length(); i++) {
                JSONObject o = outbounds.optJSONObject(i);
                if (o != null && ("dns".equalsIgnoreCase(o.optString("protocol", "")))) {
                    hasDnsOut = true;
                    break;
                }
            }
        }
        if (!hasDnsOut) {
            JSONObject dnsOut = new JSONObject();
            dnsOut.put("tag", DNS_OUT_TAG);
            dnsOut.put("protocol", "dns");
            if (outbounds == null) {
                outbounds = new JSONArray();
                root.put("outbounds", outbounds);
            }
            outbounds.put(dnsOut);
        }
        List<String> tags = new ArrayList<>();
        for (String t : inboundTags) {
            if (t != null && !t.isEmpty()) tags.add(t);
        }
        if (tags.isEmpty()) return;
        JSONObject routing = root.optJSONObject("routing");
        if (routing == null) {
            routing = new JSONObject();
            root.put("routing", routing);
        }
        JSONArray rules = routing.optJSONArray("rules");
        if (rules == null) {
            rules = new JSONArray();
            routing.put("rules", rules);
        }
        boolean exists = false;
        for (int i = 0; i < rules.length(); i++) {
            JSONObject r = rules.optJSONObject(i);
            if (r != null && "dns-out".equals(r.optString("outboundTag", ""))
                    && r.optJSONArray("inboundTag") != null) {
                JSONArray it = r.optJSONArray("inboundTag");
                boolean all = true;
                for (String tag : tags) {
                    boolean found = false;
                    for (int j = 0; j < it.length(); j++) {
                        if (tag.equals(it.optString(j))) found = true;
                    }
                    if (!found) all = false;
                }
                if (all) exists = true;
            }
        }
        if (!exists) {
            JSONObject rule = new JSONObject();
            rule.put("type", "field");
            JSONArray it = new JSONArray();
            for (String tag : tags) it.put(tag);
            rule.put("inboundTag", it);
            rule.put("port", "53");
            rule.put("outboundTag", DNS_OUT_TAG);
            JSONArray newRules = new JSONArray();
            newRules.put(rule);
            for (int i = 0; i < rules.length(); i++) newRules.put(rules.opt(i));
            routing.put("rules", newRules);
        }
    }

    private static boolean hasGlobalDns(String globalDnsOverride) {
        return globalDnsOverride != null && !globalDnsOverride.trim().isEmpty();
    }

    private static void applyGlobalDnsToRoot(JSONObject root, String globalDnsOverride) throws Exception {
        JSONObject dns = root.optJSONObject("dns");
        if (dns == null) {
            dns = new JSONObject();
            root.put("dns", dns);
        }
        dns.put("servers", toJsonArray(GlobalSettings.parseDnsList(globalDnsOverride)));
        if (!dns.has("queryStrategy")) dns.put("queryStrategy", "UseIPv4");
    }

    // ------------------------------------------------------------------
    // Field-driven config (VPN / TUN mode)
    // ------------------------------------------------------------------

    private static JSONObject buildFromFields(Profile p, String globalDnsOverride) throws Exception {
        JSONObject root = new JSONObject();
        ensureLog(root);
        ensureStats(root);

        // --- inbounds ---
        JSONArray inbounds = new JSONArray();
        inbounds.put(newTunInbound(p.effectiveMtu()));
        root.put("inbounds", inbounds);

        // --- outbounds ---
        root.put("outbounds", buildOutbounds(p));

        // --- dns ---
        root.put("dns", buildDnsSection(p, globalDnsOverride));

        // --- routing ---
        JSONObject routing = new JSONObject();
        routing.put("domainStrategy", "AsIs");
        JSONArray rules = new JSONArray();

        // 1) DNS queries entering the tunnel go to the dns module
        JSONObject dnsRule = new JSONObject();
        dnsRule.put("type", "field");
        dnsRule.put("inboundTag", new JSONArray().put(TUN_TAG));
        dnsRule.put("port", "53");
        dnsRule.put("outboundTag", DNS_OUT_TAG);
        rules.put(dnsRule);

        // 2) Excluded CIDRs (+ LAN if bypassLan) go direct
        JSONObject directRule = buildDirectRule(p);
        if (directRule != null) rules.put(directRule);
        routing.put("rules", rules);
        root.put("routing", routing);
        return root;
    }

    // ------------------------------------------------------------------
    // Field-driven config (Proxy mode: local SOCKS5 + HTTP, no TUN)
    // ------------------------------------------------------------------

    public static String buildProxyMode(Profile p, int socksPort, int httpPort, boolean localhostOnly) throws Exception {
        return buildProxyMode(p, socksPort, httpPort, localhostOnly, null);
    }

    /**
     * Builds an Xray config for Proxy mode (no Android VpnService / TUN):
     * SOCKS5 inbound on socksPort and HTTP inbound on httpPort, both bound to 127.0.0.1
     * (or 0.0.0.0 when localhostOnly is false). Dialer / routing rules stay intact.
     */
    public static String buildProxyMode(Profile p, int socksPort, int httpPort, boolean localhostOnly,
                                        String globalDnsOverride) throws Exception {
        if (socksPort <= 0 || socksPort > 65535) throw new IllegalArgumentException("Invalid local SOCKS5 port: " + socksPort);
        if (httpPort <= 0 || httpPort > 65535) throw new IllegalArgumentException("Invalid local HTTP port: " + httpPort);
        if (socksPort == httpPort) throw new IllegalArgumentException("Local SOCKS5 and HTTP ports must differ");

        if (p.protocol == Profile.Protocol.WIREGUARD) {
            return buildWireGuardProxyMode(p, socksPort, httpPort, localhostOnly, globalDnsOverride).toString();
        }

        if (p.useRawJson()) {
            String raw = p.xrayJson.trim();
            JSONObject root = new JSONObject(raw);
            if (!root.has("outbounds")) {
                throw new IllegalArgumentException("Raw Xray JSON has no \"outbounds\" array");
            }
            return adaptRawConfigProxy(root, p, socksPort, httpPort, localhostOnly, globalDnsOverride).toString();
        }

        JSONObject root = new JSONObject();
        ensureLog(root);
        ensureStats(root);

        // --- inbounds: SOCKS5 + HTTP on localhost, no TUN ---
        JSONArray inbounds = new JSONArray();
        inbounds.put(newSocksInbound(socksPort, localhostOnly));
        inbounds.put(newHttpInbound(httpPort, localhostOnly));
        root.put("inbounds", inbounds);

        // --- outbounds: proxy/direct/block/dns-out + optional proxy-chain dialer ---
        root.put("outbounds", buildOutbounds(p));

        // --- dns ---
        root.put("dns", buildDnsSection(p, globalDnsOverride));

        // --- routing: DNS for local proxy inbounds -> dns module, excludes/LAN -> direct ---
        JSONObject routing = new JSONObject();
        routing.put("domainStrategy", "AsIs");
        JSONArray rules = new JSONArray();

        JSONObject dnsRule = new JSONObject();
        dnsRule.put("type", "field");
        dnsRule.put("inboundTag", new JSONArray().put(SOCKS_TAG).put(HTTP_TAG));
        dnsRule.put("port", "53");
        dnsRule.put("outboundTag", DNS_OUT_TAG);
        rules.put(dnsRule);

        JSONObject directRule = buildDirectRule(p);
        if (directRule != null) rules.put(directRule);
        routing.put("rules", rules);
        root.put("routing", routing);
        return root.toString();
    }

    // ------------------------------------------------------------------
    // WireGuard via Xray-core's built-in userspace wireguard outbound (Proxy mode)
    // ------------------------------------------------------------------

    /**
     * Builds a Proxy-mode Xray config for a WireGuard profile: local SOCKS5 + HTTP inbounds
     * (no TUN / no Android VpnService) and a real Xray-core v26.x "wireguard" outbound
     * built from the profile (secretKey / address / peers[publicKey, preSharedKey,
     * endpoint, keepAlive, allowedIPs] / mtu / reserved / noKernelTun).
     */
    public static JSONObject buildWireGuardProxyMode(Profile p, int socksPort, int httpPort, boolean localhostOnly,
                                                     String globalDnsOverride) throws Exception {
        if (socksPort <= 0 || socksPort > 65535) throw new IllegalArgumentException("Invalid local SOCKS5 port: " + socksPort);
        if (httpPort <= 0 || httpPort > 65535) throw new IllegalArgumentException("Invalid local HTTP port: " + httpPort);
        if (socksPort == httpPort) throw new IllegalArgumentException("Local SOCKS5 and HTTP ports must differ");

        JSONObject root = new JSONObject();
        ensureLog(root);
        ensureStats(root);

        // --- inbounds: SOCKS5 + HTTP on localhost, no TUN ---
        JSONArray inbounds = new JSONArray();
        inbounds.put(newSocksInbound(socksPort, localhostOnly));
        inbounds.put(newHttpInbound(httpPort, localhostOnly));
        root.put("inbounds", inbounds);

        // --- outbounds: wireguard + direct + block + dns-out ---
        JSONArray outbounds = new JSONArray();
        outbounds.put(buildWireGuardOutbound(p, globalDnsOverride));
        outbounds.put(new JSONObject().put("tag", DIRECT_TAG).put("protocol", "freedom"));
        outbounds.put(new JSONObject().put("tag", BLOCK_TAG).put("protocol", "blackhole"));
        outbounds.put(new JSONObject().put("tag", DNS_OUT_TAG).put("protocol", "dns"));
        root.put("outbounds", outbounds);

        root.put("dns", buildDnsSection(p, globalDnsOverride));

        JSONObject routing = new JSONObject();
        routing.put("domainStrategy", "AsIs");
        JSONArray rules = new JSONArray();

        // 1) DNS queries entering via the local proxy listeners go to the dns module
        JSONObject dnsRule = new JSONObject();
        dnsRule.put("type", "field");
        dnsRule.put("inboundTag", new JSONArray().put(SOCKS_TAG).put(HTTP_TAG));
        dnsRule.put("port", "53");
        dnsRule.put("outboundTag", DNS_OUT_TAG);
        rules.put(dnsRule);

        // 2) The dns module's own upstream queries must reach the DNS servers before the
        //    WireGuard tunnel is up (the peer endpoint hostname is resolved with Xray's DNS
        //    module), so route those DNS server IPs direct to avoid a bootstrap deadlock.
        List<String> dnsServerIps = dnsServerIpLiterals(p, globalDnsOverride);
        if (!dnsServerIps.isEmpty()) {
            JSONObject dnsDirect = new JSONObject();
            dnsDirect.put("type", "field");
            dnsDirect.put("ip", toJsonArray(dnsServerIps));
            dnsDirect.put("outboundTag", DIRECT_TAG);
            rules.put(dnsDirect);
        }

        // 3) Excluded CIDRs (+ LAN if bypassLan) go direct
        JSONObject directRule = buildDirectRule(p);
        if (directRule != null) rules.put(directRule);
        routing.put("rules", rules);
        root.put("routing", routing);
        return root;
    }

    public static JSONObject buildWireGuardOutbound(Profile p) throws Exception {
        return buildWireGuardOutbound(p, null);
    }

    /**
     * Xray-core v26.x wireguard outbound (verified against the bundled libv2ray/libgojni
     * struct tags): settings.secretKey, settings.address[], settings.peers[] with
     * publicKey / preSharedKey / endpoint / keepAlive / allowedIPs, settings.mtu,
     * settings.noKernelTun (true on Android — no CAP_NET_ADMIN) and optional
     * settings.reserved (exactly 3 bytes) / settings.remoteDNS (IP literals only).
     */
    public static JSONObject buildWireGuardOutbound(Profile p, String globalDnsOverride) throws Exception {
        if (p == null) throw new IllegalArgumentException("Profile is required");
        String secretKey = trimOrEmpty(p.privateKey);
        if (secretKey.isEmpty()) throw new IllegalArgumentException("WireGuard PrivateKey is required");
        String peerPublicKey = trimOrEmpty(p.publicKey);
        if (peerPublicKey.isEmpty()) throw new IllegalArgumentException("WireGuard Peer PublicKey is required");
        String endpoint = resolveWireGuardEndpoint(p);
        if (endpoint.isEmpty()) throw new IllegalArgumentException("WireGuard Endpoint is required");
        List<String> addresses = splitList(p.address);
        if (addresses.isEmpty()) throw new IllegalArgumentException("WireGuard Address is required");

        JSONObject out = new JSONObject();
        out.put("tag", PROXY_TAG);
        out.put("protocol", "wireguard");

        JSONObject settings = new JSONObject();
        settings.put("secretKey", secretKey);
        settings.put("address", toJsonArray(addresses));
        settings.put("mtu", p.effectiveMtu());
        settings.put("noKernelTun", true);

        JSONObject peer = new JSONObject();
        peer.put("publicKey", peerPublicKey);
        String psk = trimOrEmpty(p.presharedKey);
        if (!psk.isEmpty()) peer.put("preSharedKey", psk);
        peer.put("endpoint", endpoint);
        int keepAlive = parseIntSafe(p.keepalive, 0);
        if (keepAlive > 0) peer.put("keepAlive", keepAlive);
        List<String> allowedIps = splitList(p.allowedIps);
        if (allowedIps.isEmpty()) {
            allowedIps.add("0.0.0.0/0");
            allowedIps.add("::/0");
        }
        peer.put("allowedIPs", toJsonArray(allowedIps));
        settings.put("peers", new JSONArray().put(peer));

        int[] reserved = parseWireGuardReserved(p.wgReserved);
        if (reserved != null) {
            JSONArray arr = new JSONArray();
            for (int b : reserved) arr.put(b);
            settings.put("reserved", arr);
        }

        // remoteDNS resolves proxied target hostnames INSIDE the WireGuard tunnel; Xray
        // aborts on non-IP entries, so only IP literals are passed and an empty list is omitted.
        List<String> remoteDns = dnsServerIpLiterals(p, globalDnsOverride);
        if (!remoteDns.isEmpty()) settings.put("remoteDNS", toJsonArray(remoteDns));

        out.put("settings", settings);
        return out;
    }

    /**
     * Resolves the WireGuard peer endpoint "host:port". Uses profile.endpoint when present,
     * otherwise builds it from server + port (default 51820). Bare IPv6 literals are bracketed.
     */
    public static String resolveWireGuardEndpoint(Profile p) {
        String ep = trimOrEmpty(p.endpoint);
        int defaultPort = p.port > 0 && p.port <= 65535 ? p.port : 51820;
        if (ep.isEmpty()) {
            String host = trimOrEmpty(p.server);
            if (host.isEmpty()) host = trimOrEmpty(p.host());
            if (host.isEmpty()) return "";
            if (host.startsWith("[")) {
                if (host.contains("]:")) return host;
                return host + ":" + defaultPort;
            }
            if (host.contains(":")) return "[" + host + "]:" + defaultPort;
            return host + ":" + defaultPort;
        }
        if (ep.startsWith("[")) {
            int close = ep.indexOf(']');
            if (close < 0) return ep;
            String rest = ep.substring(close + 1).trim();
            if (rest.startsWith(":") && rest.length() > 1) return ep;
            return ep + ":" + defaultPort;
        }
        int firstColon = ep.indexOf(':');
        if (firstColon < 0) return ep + ":" + defaultPort;
        int lastColon = ep.lastIndexOf(':');
        if (firstColon != lastColon) {
            // bare IPv6 literal without brackets
            return "[" + ep + "]:" + defaultPort;
        }
        if (lastColon == ep.length() - 1) return ep + defaultPort;
        return ep;
    }

    /**
     * Parses an optional 3-byte WireGuard reserved field ("1,2,3", "[1, 2, 3]" or "1 2 3").
     * Returns null when empty; throws IllegalArgumentException unless exactly 3 bytes 0..255.
     */
    public static int[] parseWireGuardReserved(String raw) {
        String s = trimOrEmpty(raw);
        if (s.isEmpty()) return null;
        if (s.startsWith("[") && s.endsWith("]")) s = s.substring(1, s.length() - 1).trim();
        if (s.isEmpty()) return null;
        String[] parts = s.split("[\\s,]+");
        if (parts.length != 3) {
            throw new IllegalArgumentException("WireGuard Reserved must be 3 comma-separated bytes (0-255)");
        }
        int[] out = new int[3];
        for (int i = 0; i < 3; i++) {
            int v;
            try {
                v = Integer.parseInt(parts[i].trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("WireGuard Reserved must be 3 comma-separated bytes (0-255)");
            }
            if (v < 0 || v > 255) {
                throw new IllegalArgumentException("WireGuard Reserved bytes must be between 0 and 255");
            }
            out[i] = v;
        }
        return out;
    }

    private static List<String> dnsServerIpLiterals(Profile p, String globalDnsOverride) {
        List<String> out = new ArrayList<>();
        for (String s : dnsServers(p, globalDnsOverride)) {
            String ip = hostOf(s);
            if (isIpLiteral(ip) && !out.contains(ip)) out.add(ip);
        }
        return out;
    }

    /** Extracts the host from a DNS server entry ("1.1.1.1", "https://1.1.1.1/dns-query", "tcp://[::1]:53"). */
    private static String hostOf(String server) {
        if (server == null) return "";
        String s = server.trim();
        int scheme = s.indexOf("://");
        if (scheme >= 0) s = s.substring(scheme + 3);
        int slash = s.indexOf('/');
        if (slash >= 0) s = s.substring(0, slash);
        int at = s.lastIndexOf('@');
        if (at >= 0) s = s.substring(at + 1);
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            return close > 0 ? s.substring(1, close) : s;
        }
        int colon = s.indexOf(':');
        if (colon >= 0 && s.indexOf(':', colon + 1) < 0) s = s.substring(0, colon);
        return s;
    }

    private static List<String> splitList(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null) return out;
        for (String part : raw.split("[,\\s]+")) {
            String s = part.trim();
            if (!s.isEmpty() && !out.contains(s)) out.add(s);
        }
        return out;
    }

    private static String trimOrEmpty(String s) {
        return s == null ? "" : s.trim();
    }

    private static int parseIntSafe(String s, int def) {
        try {
            return Integer.parseInt(trimOrEmpty(s));
        } catch (Exception e) {
            return def;
        }
    }

    // ------------------------------------------------------------------
    // SSH tunnel mode: Xray TUN inbound -> local SOCKS5 served by SshTunnelManager
    // ------------------------------------------------------------------

    /**
     * Builds an Xray VPN (TUN) config for an SSH profile: the tun inbound routes all device
     * traffic to the "proxy" outbound, a SOCKS outbound dialing the local SOCKS5 listener
     * (127.0.0.1:<socksPort>) that SshTunnelManager exposes over the SSH direct-tcpip channels.
     * The SSH server itself (and excluded CIDRs / LAN) is routed direct so the tunnel's own
     * transport never loops back into Xray.
     */
    public static String buildSshVpn(Profile p, int socksPort, String globalDnsOverride) throws Exception {
        if (p == null) throw new IllegalArgumentException("Profile is required");
        if (socksPort <= 0 || socksPort > 65535) throw new IllegalArgumentException("Invalid SSH local SOCKS5 port: " + socksPort);

        JSONObject root = new JSONObject();
        ensureLog(root);
        ensureStats(root);

        JSONArray inbounds = new JSONArray();
        inbounds.put(newTunInbound(p.effectiveMtu()));
        root.put("inbounds", inbounds);

        JSONArray outbounds = new JSONArray();
        outbounds.put(buildSshSocksOutbound(socksPort));
        outbounds.put(new JSONObject().put("tag", DIRECT_TAG).put("protocol", "freedom"));
        outbounds.put(new JSONObject().put("tag", BLOCK_TAG).put("protocol", "blackhole"));
        outbounds.put(new JSONObject().put("tag", DNS_OUT_TAG).put("protocol", "dns"));
        root.put("outbounds", outbounds);

        root.put("dns", buildDnsSection(p, globalDnsOverride));

        JSONObject routing = new JSONObject();
        routing.put("domainStrategy", "AsIs");
        JSONArray rules = new JSONArray();

        JSONObject dnsRule = new JSONObject();
        dnsRule.put("type", "field");
        dnsRule.put("inboundTag", new JSONArray().put(TUN_TAG));
        dnsRule.put("port", "53");
        dnsRule.put("outboundTag", DNS_OUT_TAG);
        rules.put(dnsRule);

        JSONObject directRule = buildDirectRule(p);
        List<String> directIps = new ArrayList<>();
        if (directRule != null) {
            JSONArray arr = directRule.optJSONArray("ip");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) directIps.add(arr.getString(i));
            }
        }
        String sshHost = p.host();
        boolean sshHostIsIp = isIpLiteral(sshHost);
        if (sshHostIsIp && !directIps.contains(sshHost)) directIps.add(sshHost);

        JSONObject sshDirect = new JSONObject();
        sshDirect.put("type", "field");
        if (sshHostIsIp) {
            sshDirect.put("ip", toJsonArray(directIps));
        } else {
            if (!directIps.isEmpty()) sshDirect.put("ip", toJsonArray(directIps));
            if (!sshHost.isEmpty()) sshDirect.put("domain", new JSONArray().put(sshHost));
        }
        sshDirect.put("outboundTag", DIRECT_TAG);
        if (sshHostIsIp || !sshHost.isEmpty() || !directIps.isEmpty()) rules.put(sshDirect);

        routing.put("rules", rules);
        root.put("routing", routing);
        return root.toString();
    }

    /** SOCKS outbound pointing at the local SSH SOCKS5 forwarder. */
    public static JSONObject buildSshSocksOutbound(int socksPort) throws Exception {
        JSONObject out = new JSONObject();
        out.put("tag", PROXY_TAG);
        out.put("protocol", "socks");
        JSONObject settings = new JSONObject();
        settings.put("address", "127.0.0.1");
        settings.put("port", socksPort);
        out.put("settings", settings);
        return out;
    }

    // ------------------------------------------------------------------
    // Shared pieces
    // ------------------------------------------------------------------

    private static JSONArray buildOutbounds(Profile p) throws Exception {
        JSONArray outbounds = new JSONArray();
        JSONObject proxy = buildProxyOutbound(p);
        outbounds.put(proxy);
        outbounds.put(new JSONObject().put("tag", DIRECT_TAG).put("protocol", "freedom"));
        outbounds.put(new JSONObject().put("tag", BLOCK_TAG).put("protocol", "blackhole"));
        outbounds.put(new JSONObject().put("tag", DNS_OUT_TAG).put("protocol", "dns"));

        // Optional upstream proxy chain (Use proxy: Http / Socks)
        if (isProxyChainEnabled(p)) {
            JSONObject dialer = new JSONObject();
            dialer.put("tag", DIALER_TAG);
            dialer.put("protocol", "SOCKS".equalsIgnoreCase(p.proxyMode) ? "socks" : "http");
            JSONObject settings = new JSONObject();
            settings.put("address", p.proxyAddress.trim());
            settings.put("port", parsePort(p.proxyPort));
            dialer.put("settings", settings);
            outbounds.put(dialer);

            JSONObject stream = proxy.optJSONObject("streamSettings");
            if (stream == null) {
                stream = new JSONObject();
                proxy.put("streamSettings", stream);
            }
            JSONObject sockopt = stream.optJSONObject("sockopt");
            if (sockopt == null) {
                sockopt = new JSONObject();
                stream.put("sockopt", sockopt);
            }
            sockopt.put("dialerProxy", DIALER_TAG);
        }

        // Optional TLS ClientHello fragmentation: a freedom outbound carrying
        // settings.fragment is chained via streamSettings.sockopt.dialerProxy on the proxy
        // outbound (and it dials through the upstream proxy chain when one is configured).
        if (p != null && p.xrayFragment) {
            JSONObject fragmentOut = new JSONObject();
            fragmentOut.put("tag", FRAGMENT_TAG);
            fragmentOut.put("protocol", "freedom");
            JSONObject fragment = new JSONObject();
            fragment.put("packets", notEmptyOrDefault(p.xrayFragmentPackets, "tlshello"));
            fragment.put("length", notEmptyOrDefault(p.xrayFragmentLength, "100-200"));
            fragment.put("interval", notEmptyOrDefault(p.xrayFragmentInterval, "10-20"));
            JSONObject fSettings = new JSONObject();
            fSettings.put("fragment", fragment);
            fragmentOut.put("settings", fSettings);
            if (isProxyChainEnabled(p)) {
                JSONObject fStream = new JSONObject();
                JSONObject fSockopt = new JSONObject();
                fSockopt.put("dialerProxy", DIALER_TAG);
                fStream.put("sockopt", fSockopt);
                fragmentOut.put("streamSettings", fStream);
            }
            outbounds.put(fragmentOut);

            JSONObject stream = proxy.optJSONObject("streamSettings");
            if (stream == null) {
                stream = new JSONObject();
                proxy.put("streamSettings", stream);
            }
            JSONObject sockopt = stream.optJSONObject("sockopt");
            if (sockopt == null) {
                sockopt = new JSONObject();
                stream.put("sockopt", sockopt);
            }
            sockopt.put("dialerProxy", FRAGMENT_TAG);
        }
        return outbounds;
    }

    private static JSONObject buildDnsSection(Profile p, String globalDnsOverride) throws Exception {
        JSONObject dns = new JSONObject();
        dns.put("servers", toJsonArray(dnsServers(p, globalDnsOverride)));
        dns.put("queryStrategy", "UseIPv4");
        return dns;
    }

    private static JSONObject buildDirectRule(Profile p) throws Exception {
        List<String> directIps = new ArrayList<>();
        if (p.excludeRoutes != null) {
            for (String cidr : p.excludeRoutes) {
                String c = cidr == null ? "" : cidr.trim();
                if (isValidCidr(c)) directIps.add(c);
            }
        }
        if (p.bypassLan) directIps.add("geoip:private");
        if (directIps.isEmpty()) return null;
        JSONObject directRule = new JSONObject();
        directRule.put("type", "field");
        directRule.put("ip", toJsonArray(directIps));
        directRule.put("outboundTag", DIRECT_TAG);
        return directRule;
    }

    private static JSONObject newTunInbound(int mtu) throws Exception {
        JSONObject tun = new JSONObject();
        tun.put("tag", TUN_TAG);
        tun.put("protocol", "tun");
        JSONObject settings = new JSONObject();
        settings.put("name", "xray0");
        settings.put("mtu", mtu);
        settings.put("userLevel", 0);
        tun.put("settings", settings);
        JSONObject sniffing = new JSONObject();
        sniffing.put("enabled", true);
        sniffing.put("destOverride", new JSONArray().put("http").put("tls").put("quic"));
        tun.put("sniffing", sniffing);
        return tun;
    }

    private static String listenAddress(boolean localhostOnly) {
        return localhostOnly ? "127.0.0.1" : "0.0.0.0";
    }

    private static JSONObject newSocksInbound(int port, boolean localhostOnly) throws Exception {
        JSONObject in = new JSONObject();
        in.put("tag", SOCKS_TAG);
        in.put("listen", listenAddress(localhostOnly));
        in.put("port", port);
        in.put("protocol", "socks");
        JSONObject settings = new JSONObject();
        settings.put("auth", "noauth");
        settings.put("udp", true);
        in.put("settings", settings);
        JSONObject sniffing = new JSONObject();
        sniffing.put("enabled", true);
        sniffing.put("destOverride", new JSONArray().put("http").put("tls").put("quic"));
        in.put("sniffing", sniffing);
        return in;
    }

    private static JSONObject newHttpInbound(int port, boolean localhostOnly) throws Exception {
        JSONObject in = new JSONObject();
        in.put("tag", HTTP_TAG);
        in.put("listen", listenAddress(localhostOnly));
        in.put("port", port);
        in.put("protocol", "http");
        JSONObject settings = new JSONObject();
        settings.put("timeout", 0);
        settings.put("allowTransparent", false);
        in.put("settings", settings);
        JSONObject sniffing = new JSONObject();
        sniffing.put("enabled", true);
        sniffing.put("destOverride", new JSONArray().put("http").put("tls").put("quic"));
        in.put("sniffing", sniffing);
        return in;
    }

    private static void ensureLog(JSONObject root) throws Exception {
        if (!root.has("log")) {
            root.put("log", new JSONObject().put("loglevel", "warning"));
        }
    }

    private static void ensureStats(JSONObject root) throws Exception {
        if (!root.has("stats")) root.put("stats", new JSONObject());
        JSONObject policy = root.optJSONObject("policy");
        if (policy == null) {
            policy = new JSONObject();
            root.put("policy", policy);
        }
        JSONObject system = policy.optJSONObject("system");
        if (system == null) {
            system = new JSONObject();
            policy.put("system", system);
        }
        if (!system.has("statsOutboundUplink")) system.put("statsOutboundUplink", true);
        if (!system.has("statsOutboundDownlink")) system.put("statsOutboundDownlink", true);
    }

    // ------------------------------------------------------------------
    // Proxy outbound
    // ------------------------------------------------------------------

    static JSONObject buildProxyOutbound(Profile p) throws Exception {
        String type = p.xrayType == null ? "vless" : p.xrayType.toLowerCase();
        // Dedicated Shadowsocks profiles always emit the Xray shadowsocks outbound.
        if (p.protocol == Profile.Protocol.SHADOWSOCKS) type = "ss";
        JSONObject out = new JSONObject();
        out.put("tag", PROXY_TAG);

        JSONObject settings = new JSONObject();
        String address = p.host();
        int port = p.portOrZero();
        if (address.isEmpty()) throw new IllegalArgumentException("Server address is required");
        if (port <= 0) throw new IllegalArgumentException("Port is required");

        // Flat settings (Xray-core v26.12.22 refuses settings.vnext[]/servers[]).
        settings.put("address", address);
        settings.put("port", port);
        switch (type) {
            case "vmess": {
                out.put("protocol", "vmess");
                settings.put("id", p.uuid == null ? "" : p.uuid.trim());
                settings.put("alterId", parseInt(p.alterId, 0));
                settings.put("security", "auto");
                break;
            }
            case "trojan": {
                out.put("protocol", "trojan");
                settings.put("password", p.password == null ? "" : p.password);
                break;
            }
            case "ss": {
                out.put("protocol", "shadowsocks");
                settings.put("method", p.method == null || p.method.trim().isEmpty() ? "aes-256-gcm" : p.method.trim());
                settings.put("password", p.password == null ? "" : p.password);
                break;
            }
            case "vless":
            default: {
                out.put("protocol", "vless");
                settings.put("id", p.uuid == null ? "" : p.uuid.trim());
                settings.put("encryption", "none");
                if (p.flow != null && !p.flow.trim().isEmpty()) settings.put("flow", p.flow.trim());
                break;
            }
        }
        // Optional multiplex (Xray-core v26.12.22: settings.multiplex, VLESS/VMess
        // only; old settings.mux is ignored and Trojan/SS/SOCKS/HTTP no longer
        // multiplex). VLESS with flow (xtls-rprx-vision) cannot be multiplexed.
        boolean flowVision = "vless".equals(type) && p.flow != null && !p.flow.trim().isEmpty();
        boolean multiplexable = "vless".equals(type) || "vmess".equals(type);
        if (p.xrayMux && multiplexable && !flowVision) {
            int concurrency = parseInt(p.xrayMuxConcurrency, 8);
            if (concurrency < 1) concurrency = 1;
            if (concurrency > 16) concurrency = 16;
            JSONObject multiplex = new JSONObject();
            multiplex.put("maxInnerConns", concurrency);
            multiplex.put("xudpMaxInnerConns", concurrency);
            settings.put("multiplex", multiplex);
        }
        out.put("settings", settings);
        out.put("streamSettings", buildStreamSettings(p));
        return out;
    }

    static JSONObject buildStreamSettings(Profile p) throws Exception {
        JSONObject stream = new JSONObject();
        String network = p.network == null || p.network.trim().isEmpty() ? "tcp" : p.network.trim().toLowerCase();
        if ("raw".equals(network)) network = "tcp";
        // The h2 (HTTP/2) transport was removed from Xray-core; xhttp is its successor.
        if ("h2".equals(network) || "http".equals(network)) network = "xhttp";
        String security = p.security == null || p.security.trim().isEmpty() ? "none" : p.security.trim().toLowerCase();
        if ("xtls".equals(security)) security = "tls";

        stream.put("network", network);
        stream.put("security", security);

        String serverName = firstNonEmpty(p.sni, p.wsHost, p.host());

        if ("tls".equals(security)) {
            JSONObject tls = new JSONObject();
            tls.put("serverName", serverName);
            tls.put("allowInsecure", p.xrayAllowInsecure);
            if (p.fingerprint != null && !p.fingerprint.trim().isEmpty()) {
                tls.put("fingerprint", p.fingerprint.trim());
            }
            if (p.alpn != null && !p.alpn.trim().isEmpty()) {
                JSONArray arr = new JSONArray();
                for (String a : p.alpn.split(",")) {
                    if (!a.trim().isEmpty()) arr.put(a.trim());
                }
                if (arr.length() > 0) tls.put("alpn", arr);
            }
            stream.put("tlsSettings", tls);
        } else if ("reality".equals(security)) {
            JSONObject reality = new JSONObject();
            reality.put("serverName", serverName);
            reality.put("fingerprint", p.fingerprint == null || p.fingerprint.trim().isEmpty() ? "chrome" : p.fingerprint.trim());
            reality.put("publicKey", p.realityPublicKey == null ? "" : p.realityPublicKey.trim());
            reality.put("shortId", p.realityShortId == null ? "" : p.realityShortId.trim());
            reality.put("spiderX", p.spiderX == null || p.spiderX.trim().isEmpty() ? "/" : p.spiderX.trim());
            stream.put("realitySettings", reality);
        }

        String hostHeader = firstNonEmpty(p.wsHost, p.sni, p.host());
        switch (network) {
            case "ws": {
                JSONObject ws = new JSONObject();
                ws.put("path", p.wsPath == null || p.wsPath.trim().isEmpty() ? "/" : p.wsPath.trim());
                JSONObject headers = new JSONObject();
                headers.put("Host", hostHeader);
                ws.put("headers", headers);
                stream.put("wsSettings", ws);
                break;
            }
            case "grpc": {
                JSONObject grpc = new JSONObject();
                grpc.put("serviceName", p.grpcServiceName == null ? "" : p.grpcServiceName.trim());
                grpc.put("multiMode", false);
                stream.put("grpcSettings", grpc);
                break;
            }
            case "xhttp": {
                JSONObject xhttp = new JSONObject();
                xhttp.put("path", p.wsPath == null || p.wsPath.trim().isEmpty() ? "/" : p.wsPath.trim());
                xhttp.put("host", hostHeader);
                xhttp.put("mode", p.xhttpMode == null || p.xhttpMode.trim().isEmpty() ? "auto" : p.xhttpMode.trim());
                stream.put("xhttpSettings", xhttp);
                break;
            }
            case "h2": {
                // Unreachable (mapped to xhttp above); kept as a safety net.
                JSONObject xhttp = new JSONObject();
                xhttp.put("path", p.wsPath == null || p.wsPath.trim().isEmpty() ? "/" : p.wsPath.trim());
                xhttp.put("host", hostHeader);
                xhttp.put("mode", "auto");
                stream.put("xhttpSettings", xhttp);
                break;
            }
            case "kcp": {
                JSONObject kcp = new JSONObject();
                JSONObject header = new JSONObject();
                header.put("type", p.headerType == null || p.headerType.trim().isEmpty() ? "none" : p.headerType.trim());
                kcp.put("header", header);
                stream.put("kcpSettings", kcp);
                break;
            }
            case "tcp":
            default: {
                if (p.headerType != null && "http".equalsIgnoreCase(p.headerType.trim())) {
                    JSONObject tcp = new JSONObject();
                    JSONObject header = new JSONObject();
                    header.put("type", "http");
                    JSONObject request = new JSONObject();
                    JSONArray path = new JSONArray();
                    path.put(p.wsPath == null || p.wsPath.trim().isEmpty() ? "/" : p.wsPath.trim());
                    request.put("path", path);
                    JSONObject headers = new JSONObject();
                    headers.put("Host", new JSONArray().put(hostHeader));
                    request.put("headers", headers);
                    header.put("request", request);
                    tcp.put("header", header);
                    stream.put("tcpSettings", tcp);
                }
                break;
            }
        }
        return stream;
    }

    // ------------------------------------------------------------------
    // DNS / helpers
    // ------------------------------------------------------------------

    static List<String> dnsServers(Profile p) {
        return dnsServers(p, null);
    }

    static List<String> dnsServers(Profile p, String globalDnsOverride) {
        List<String> out = new ArrayList<>();
        if (globalDnsOverride != null && !globalDnsOverride.trim().isEmpty()) {
            out.addAll(GlobalSettings.parseDnsList(globalDnsOverride));
        }
        if (out.isEmpty()) {
            String raw = p.dnsOverride == null ? "" : p.dnsOverride.trim();
            if (!raw.isEmpty()) {
                for (String part : raw.split("[,;\\s]+")) {
                    String s = part.trim();
                    if (s.isEmpty()) continue;
                    // Plain IPs use Xray's default UDP scheme; full URLs (https://, tcp://, ...) pass through.
                    out.add(s);
                }
            }
        }
        if (out.isEmpty()) out.add(DEFAULT_DOH_DNS);
        return out;
    }

    private static JSONArray toJsonArray(List<String> list) {
        JSONArray arr = new JSONArray();
        for (String s : list) arr.put(s);
        return arr;
    }

    public static boolean isProxyChainEnabled(Profile p) {
        if (p.proxyMode == null || "NONE".equalsIgnoreCase(p.proxyMode.trim())) return false;
        if (p.proxyAddress == null || p.proxyAddress.trim().isEmpty()) return false;
        return parsePort(p.proxyPort) > 0;
    }

    public static int parsePort(String s) {
        try {
            int port = Integer.parseInt(s == null ? "" : s.trim());
            return port > 0 && port <= 65535 ? port : 0;
        } catch (Exception e) {
            return 0;
        }
    }

    private static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s == null ? "" : s.trim());
        } catch (Exception e) {
            return def;
        }
    }

    private static String firstNonEmpty(String a, String b, String c) {
        if (a != null && !a.trim().isEmpty()) return a.trim();
        if (b != null && !b.trim().isEmpty()) return b.trim();
        return c == null ? "" : c.trim();
    }

    private static String notEmptyOrDefault(String v, String def) {
        return v == null || v.trim().isEmpty() ? def : v.trim();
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

    /** Validates IPv4 a.b.c.d/n or IPv6 x:x::/n CIDR notation. */
    public static boolean isValidCidr(String s) {
        if (s == null) return false;
        String t = s.trim();
        int slash = t.indexOf('/');
        if (slash <= 0 || slash == t.length() - 1) return false;
        String ip = t.substring(0, slash);
        String prefixStr = t.substring(slash + 1);
        int prefix;
        try {
            prefix = Integer.parseInt(prefixStr);
        } catch (NumberFormatException e) {
            return false;
        }
        if (ip.contains(":")) {
            return prefix >= 0 && prefix <= 128 && ip.matches("[0-9a-fA-F:]+");
        }
        if (!isIpLiteral(ip)) return false;
        return prefix >= 0 && prefix <= 32;
    }
}
