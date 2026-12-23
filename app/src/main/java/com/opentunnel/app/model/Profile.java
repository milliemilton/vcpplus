package com.opentunnel.app.model;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Plain data model for one VPN profile. Serialised as JSON in app-private storage.
 * Pure Java (org.json only) so it can be unit tested on the JVM.
 */
public class Profile {

    public enum Protocol {
        XRAY("Xray / V2Ray", "Xray/V2Ray", "TCP"),
        AMNEZIAWG("AmneziaWG", "AmneziaWG", "UDP"),
        WIREGUARD("WireGuard", "WireGuard", "UDP"),
        OPENVPN("OpenVPN", "OpenVPN", "TCP"),
        OPENCONNECT("OpenConnect", "OpenConnect", "TCP"),
        IKEV2("IKEv2", "IKEv2", "UDP"),
        SSTP("SSTP", "SSTP", "TCP"),
        SSH("SSH", "SSH", "TCP"),
        SHADOWSOCKS("Shadowsocks", "Shadowsocks", "TCP");

        public final String title;
        public final String shortName;
        public final String transport;

        Protocol(String title, String shortName, String transport) {
            this.title = title;
            this.shortName = shortName;
            this.transport = transport;
        }

        public static Protocol fromKey(String key) {
            if (key == null) return XRAY;
            if ("ss".equalsIgnoreCase(key) || "shadowsocks".equalsIgnoreCase(key)) return SHADOWSOCKS;
            for (Protocol p : values()) {
                if (p.name().equalsIgnoreCase(key)) return p;
            }
            return XRAY;
        }
    }

    public String id = UUID.randomUUID().toString();
    public String name = "";
    public String group = "";
    public Protocol protocol = Protocol.XRAY;
    public boolean favorite = false;

    // Common server info
    public String server = "";
    public int port = 0;

    // ---- Xray / V2Ray ----
    public String xrayUri = "";          // original vless://, vmess://, trojan://, ss:// URI
    public String xrayJson = "";         // optional raw Xray config JSON (outbounds ...)
    public String xrayType = "vless";    // vless | vmess | trojan | ss
    public String uuid = "";
    public String password = "";
    public String method = "aes-256-gcm"; // shadowsocks cipher
    public String ssPlugin = "";          // optional SIP003 plugin name (stored; Xray ignores it)
    public String ssPluginOpts = "";      // optional SIP003 plugin options (stored; Xray ignores it)
    public String alterId = "0";
    public String flow = "";
    public String network = "tcp";       // tcp | ws | grpc | xhttp | kcp
    public String security = "none";     // none | tls | reality
    public String sni = "";
    public String wsHost = "";
    public String wsPath = "";
    public String grpcServiceName = "";
    public String xhttpMode = "auto";
    public String fingerprint = "";
    public String realityPublicKey = "";
    public String realityShortId = "";
    public String spiderX = "";
    public String alpn = "";
    public String headerType = "none";

    // ---- WireGuard / AmneziaWG ----
    public String privateKey = "";
    public String publicKey = "";
    public String presharedKey = "";
    public String address = "";
    public String endpoint = "";
    public String allowedIps = "0.0.0.0/0, ::/0";
    public String keepalive = "0";
    public String wgMtu = "1420";
    public String wgReserved = ""; // optional 3 reserved bytes, e.g. "1,2,3" (Xray wireguard outbound)
    public String listenPort = "";
    // AmneziaWG obfuscation parameters
    public String jc = "";
    public String jmin = "";
    public String jmax = "";
    public String s1 = "";
    public String s2 = "";
    public String h1 = "";
    public String h2 = "";
    public String h3 = "";
    public String h4 = "";
    public String rawConfig = "";       // raw .conf text for WG / AmneziaWG / OpenVPN / OpenConnect / IKEv2

    // ---- OpenVPN / OpenConnect / IKEv2 / SSTP (Phase 2 engines) ----
    public String username = "";
    // SSTP options (PPP / TLS)
    public boolean sstpIgnoreCert = true;
    public String sstpCa = "";
    public String sstpPpp = "mschapv2";
    public String sstpTls = "tls1_2";

    // ---- IKEv2 certificate auth ----
    public String ikev2AuthMode = "EAP";  // EAP | CERT (Certificate / EAP-TLS)
    public String ikev2CaCert = "";      // CA certificate PEM text
    public String ikev2ClientCert = "";  // PKCS#12 (.p12/.pfx) bytes as base64
    public String ikev2ClientCertPass = "";
    public String ikev2ClientCertAlias = ""; // Android KeyChain alias of the installed client cert

    // ---- OpenConnect legacy TLS ----
    public boolean openConnectLegacyTls = false; // allow TLS 1.0-1.1 / older ciphers for old servers

    // ---- SSH tunnel (com.jcraft.jsch) ----
    public String sshPrivateKey = "";      // optional private key PEM text
    public String sshKeyPassphrase = "";   // optional passphrase for the private key
    public String sshKeepalive = "30";     // server alive interval in seconds (0 = off)
    public String sshSocksPort = "0";      // local SOCKS5 port (0 = ephemeral)
    public String sshHostKey = "";         // last seen server host key fingerprint (informational)

    // ---- Manual ordering ----
    public int orderIndex = 0;

    // ---- OpenVPN transport / obfuscation / advanced ----
    public String ovpnProto = "";          // "" (use raw config) | "udp" | "tcp"
    public String ovpnObfsMode = "NONE"; // NONE | XOR | OBFS3 | OBFS4
    public String ovpnObfsPassword = "";
    public String ovpnScrambleMethod = "obfuscate";
    public String ovpnObfsRemote = "";
    public String ovpnObfsPort = "";
    public String ovpnObfsCert = "";
    public String ovpnObfsIatMode = "0";
    // OpenVPN advanced directives (empty = keep raw config / OpenVPN default)
    public String ovpnCipher = "";          // "" | AES-256-GCM | AES-128-GCM | CHACHA20-POLY1305 | AES-256-CBC | AES-128-CBC
    public String ovpnAuth = "";            // "" | SHA256 | SHA512 | SHA1
    public String ovpnTlsMin = "";          // "" | 1.3 | 1.2 | 1.0
    public String ovpnCompress = "";        // "" | none | lz4-v2 | lzo
    public String ovpnMssfix = "";          // optional MTU number
    public String ovpnPing = "";            // ping seconds
    public String ovpnPingRestart = "";     // ping-restart seconds
    public boolean ovpnRemoteCertTls = false; // inject remote-cert-tls server
    public boolean ovpnRedirectGateway = false; // inject redirect-gateway def1
    public boolean ovpnBlockIpv6 = false;      // inject block-ipv6
    public String ovpnCustomDirectives = "";   // appended verbatim

    // ---- Xray / Shadowsocks advanced ----
    public boolean xrayAllowInsecure = false;   // tlsSettings.allowInsecure
    public boolean xrayMux = false;             // proxy outbound mux.enabled
    public String xrayMuxConcurrency = "8";    // mux.concurrency (1-16)
    public boolean xrayFragment = false;        // TLS ClientHello fragment (freedom outbound + dialerProxy)
    public String xrayFragmentPackets = "tlshello";
    public String xrayFragmentLength = "100-200";
    public String xrayFragmentInterval = "10-20";

    // ---- OpenConnect advanced ----
    public String ocProtocol = "anyconnect";  // anyconnect | nc | gp | pulse | f5 | fortinet | array
    public String ocAuthGroup = "";           // authgroup form value (falls back to group when empty)
    public String ocUserAgent = "";           // custom HTTP User-Agent
    public String ocCertPin = "";             // server certificate SHA-256 pin (hex, ':' optional)
    public boolean ocXmlPost = true;           // XML POST (setXMLPost); false = legacy HTTP POST

    // ---- IKEv2 advanced (strongSwan VpnProfile) ----
    public String ikev2LocalId = "";
    public String ikev2RemoteId = "";
    public String ikev2ExcludedSubnets = "";
    public String ikev2Mtu = "";
    public String ikev2Port = "";          // "" = default 500/4500; else strongSwan setPort
    public String ikev2IkeProposal = "";   // "" = strongSwan default IKE proposal
    public String ikev2EspProposal = "";   // "" = strongSwan default ESP proposal

    // ---- SSH advanced ----
    public boolean sshCompression = false;     // zlib compression requested from the server
    public String sshHostKeyPin = "";         // optional SHA-256 host key pin (hex / base64 SHA-256)

    // ---- Common engine options ----
    public boolean setMtu = false;
    public String tunnelMtu = "1500";
    public boolean setRetry = false;
    public String retrySeconds = "10";
    public boolean obfuscation = false;
    public boolean retryOnError = true;
    public String proxyMode = "NONE";   // NONE | HTTP | SOCKS
    public String proxyAddress = "";
    public String proxyPort = "";
    public boolean autoReconnect = false;

    // ---- Routing tab ----
    public String dnsOverride = "";
    public String mtuOverride = "";
    public boolean bypassLan = true;
    public String splitMode = "OFF";    // OFF | ALLOW | DISALLOW
    public List<String> splitApps = new ArrayList<>();
    public List<String> includeRoutes = new ArrayList<>();
    public List<String> excludeRoutes = new ArrayList<>();

    // ---- Cumulative usage ----
    public long usageRx = 0L;
    public long usageTx = 0L;
    public long usageMs = 0L;

    public Profile() {
    }

    public Profile copyWithNewId() {
        Profile p = fromJson(toJson());
        p.id = UUID.randomUUID().toString();
        p.usageRx = 0;
        p.usageTx = 0;
        p.usageMs = 0;
        return p;
    }

    // -------------------------------------------------------------------
    // Display helpers
    // -------------------------------------------------------------------

    /** Name shown in lists / headers. */
    public String displayName() {
        if (name != null && !name.trim().isEmpty()) return name.trim();
        if (server != null && !server.isEmpty()) return server;
        return "(unnamed)";
    }

    public String host() {
        if (server != null && !server.trim().isEmpty()) return server.trim();
        // Derive from endpoint for WG profiles
        if (endpoint != null) {
            String ep = endpoint.trim();
            int colon = ep.lastIndexOf(':');
            if (colon > 0) return ep.substring(0, colon);
        }
        return "";
    }

    public int portOrZero() {
        if (port > 0) return port;
        if (endpoint != null) {
            String ep = endpoint.trim();
            int colon = ep.lastIndexOf(':');
            // IPv6 [..]:port
            if (colon > 0) {
                try {
                    return Integer.parseInt(ep.substring(colon + 1));
                } catch (NumberFormatException ignored) {
                }
            }
        }
        if (protocol == Protocol.XRAY) {
            if ("tls".equalsIgnoreCase(security) || "reality".equalsIgnoreCase(security)) return 443;
            return 443;
        }
        if (protocol == Protocol.WIREGUARD || protocol == Protocol.AMNEZIAWG) return 51820;
        if (protocol == Protocol.SSH) return 22;
        return 0;
    }

    public String hostPort() {
        // OpenVPN: the first `remote host [port]` line of the raw .ovpn is authoritative
        // (the editor may have been saved from an edited raw config, see 0.5.5).
        if (protocol == Protocol.OPENVPN && rawConfig != null && !rawConfig.trim().isEmpty()) {
            String rh = com.opentunnel.app.engine.OpenVpnConfigBuilder.remoteHost(this);
            if (rh != null && !rh.trim().isEmpty()) {
                int rp = com.opentunnel.app.engine.OpenVpnConfigBuilder.remotePort(this);
                return rp > 0 ? rh.trim() + ":" + rp : rh.trim();
            }
        }
        String h = host();
        if (h.isEmpty()) return "—";
        int p = portOrZero();
        return p > 0 ? h + ":" + p : h;
    }

    /** Short transport label for the Xray type, e.g. "VLESS XHTTP". */
    public String xrayTypeLabel() {
        String t;
        switch (xrayType == null ? "" : xrayType.toLowerCase()) {
            case "vmess":
                t = "VMess";
                break;
            case "trojan":
                t = "Trojan";
                break;
            case "ss":
                t = "Shadowsocks";
                break;
            default:
                t = "VLESS";
                break;
        }
        String net = network == null ? "" : network.trim().toLowerCase();
        if (net.equals("ws")) return t + " WS";
        if (net.equals("grpc")) return t + " gRPC";
        if (net.equals("xhttp")) return t + " XHTTP";
        if (net.equals("kcp")) return t + " kcp";
        return t;
    }

    /** e.g. "VLESS · XHTTP · TLS" for the detail Status tab. */
    public String protocolLine() {
        if (protocol == Protocol.XRAY) {
            StringBuilder sb = new StringBuilder();
            String t = xrayTypeLabel();
            sb.append(t);
            String sec = security == null ? "" : security.trim().toUpperCase();
            if (!sec.isEmpty() && !sec.equals("NONE")) sb.append(" · ").append(sec);
            if (useRawJson()) sb.append(" · raw JSON");
            return sb.toString();
        }
        if (protocol == Protocol.SHADOWSOCKS) {
            String cipher = method == null ? "" : method.trim();
            return cipher.isEmpty() ? protocol.title : protocol.title + " · " + cipher;
        }
        return protocol.title;
    }

    public boolean useRawJson() {
        return protocol == Protocol.XRAY && xrayJson != null && !xrayJson.trim().isEmpty();
    }

    /** Subtitle shown in the profile list: "AmneziaWG · host:port UDP". */
    public String subtitle() {
        if (protocol == Protocol.XRAY) {
            String tr = "UDP".equals(transportUdp()) ? "UDP" : "TCP";
            return xrayTypeLabel() + " · " + hostPort() + " " + tr;
        }
        if (protocol == Protocol.OPENVPN) {
            // Real transport: explicit editor choice (ovpnProto) first, else parsed from the raw .ovpn.
            String tr = com.opentunnel.app.engine.OpenVpnConfigRewriter.effectiveProto(this).toUpperCase(java.util.Locale.ROOT);
            return protocol.title + " · " + hostPort() + " " + tr;
        }
        return protocol.title + " · " + hostPort() + " " + protocol.transport;
    }

    private String transportUdp() {
        String n = network == null ? "" : network.toLowerCase();
        if ("kcp".equals(n)) return "UDP";
        return "TCP";
    }

    public int effectiveMtu() {
        int m = 1500;
        try {
            if (mtuOverride != null && !mtuOverride.trim().isEmpty()) {
                m = Integer.parseInt(mtuOverride.trim());
            } else if (setMtu && tunnelMtu != null && !tunnelMtu.trim().isEmpty()) {
                m = Integer.parseInt(tunnelMtu.trim());
            } else if ((protocol == Protocol.WIREGUARD || protocol == Protocol.AMNEZIAWG)
                    && wgMtu != null && !wgMtu.trim().isEmpty()) {
                m = Integer.parseInt(wgMtu.trim());
            }
        } catch (NumberFormatException ignored) {
        }
        if (m < 576) m = 576;
        if (m > 65535) m = 65535;
        return m;
    }

    // -------------------------------------------------------------------
    // Validation
    // -------------------------------------------------------------------

    /** Returns null when the profile is valid enough to connect, else an error message. */
    public String validate() {
        switch (protocol) {
            case XRAY: {
                if (useRawJson()) {
                    try {
                        JSONObject o = new JSONObject(xrayJson);
                        if (!o.has("outbounds")) return "Raw Xray JSON has no \"outbounds\" array";
                        return null;
                    } catch (Exception e) {
                        return "Raw Xray JSON is not valid JSON: " + e.getMessage();
                    }
                }
                if (host().isEmpty()) return "Server address is required";
                if (portOrZero() <= 0) return "Port is required";
                if ("vless".equalsIgnoreCase(xrayType)) {
                    if (uuid == null || uuid.trim().isEmpty()) return "VLESS UUID is required";
                } else if ("vmess".equalsIgnoreCase(xrayType)) {
                    if (uuid == null || uuid.trim().isEmpty()) return "VMess UUID is required";
                } else if ("trojan".equalsIgnoreCase(xrayType)) {
                    if (password == null || password.isEmpty()) return "Trojan password is required";
                } else if ("ss".equalsIgnoreCase(xrayType)) {
                    if (password == null || password.isEmpty()) return "Shadowsocks password is required";
                    if (method == null || method.trim().isEmpty()) return "Shadowsocks cipher is required";
                }
                return null;
            }
            case WIREGUARD:
            case AMNEZIAWG: {
                if (privateKey == null || privateKey.trim().isEmpty()) return "PrivateKey is required";
                if (address == null || address.trim().isEmpty()) return "Address is required";
                if (publicKey == null || publicKey.trim().isEmpty()) return "Peer PublicKey is required";
                if (host().isEmpty()) return "Endpoint is required";
                if (allowedIps == null || allowedIps.trim().isEmpty()) return "AllowedIPs is required";
                if (protocol == Protocol.WIREGUARD && wgReserved != null && !wgReserved.trim().isEmpty()) {
                    try {
                        com.opentunnel.app.engine.XrayConfigBuilder.parseWireGuardReserved(wgReserved);
                    } catch (IllegalArgumentException e) {
                        return e.getMessage();
                    }
                }
                if (protocol == Protocol.AMNEZIAWG) {
                    // AmneziaWG needs at least Jc/Jmin/Jmax to talk to an AmneziaWG server.
                    if (jc == null || jc.trim().isEmpty()) return "AmneziaWG obfuscation param Jc is required";
                    String awgErr = validateAmneziaParams();
                    if (awgErr != null) return awgErr;
                }
                return null;
            }
            case OPENVPN: {
                if ((rawConfig == null || rawConfig.trim().isEmpty()) && host().isEmpty())
                    return "OpenVPN config or server address is required";
                return null;
            }
            case OPENCONNECT: {
                if (host().isEmpty()) return "Server address is required";
                if (username == null || username.trim().isEmpty()) return "Username is required";
                return null;
            }
            case IKEV2: {
                if (host().isEmpty()) return "Server address is required";
                if (isIkev2CertMode()) {
                    boolean hasAlias = ikev2ClientCertAlias != null && !ikev2ClientCertAlias.trim().isEmpty();
                    boolean hasP12 = ikev2ClientCert != null && !ikev2ClientCert.trim().isEmpty();
                    if (!hasAlias && !hasP12) return "IKEv2 client certificate (.p12) or KeyChain alias is required";
                    return null;
                }
                if (username == null || username.trim().isEmpty()) return "Username is required";
                if (password == null || password.isEmpty()) return "Password is required";
                return null;
            }
            case SSTP: {
                if (host().isEmpty()) return "Server address is required";
                if (portOrZero() <= 0) return "Port is required";
                if (username == null || username.trim().isEmpty()) return "Username is required";
                return null;
            }
            case SHADOWSOCKS: {
                if (host().isEmpty()) return "Server address is required";
                if (portOrZero() <= 0 || portOrZero() > 65535) return "Shadowsocks port is required (default 8388)";
                if (password == null || password.isEmpty()) return "Shadowsocks password is required";
                if (method == null || method.trim().isEmpty()) return "Shadowsocks cipher is required";
                return null;
            }
            case SSH: {
                if (host().isEmpty()) return "SSH server address is required";
                if (portOrZero() <= 0 || portOrZero() > 65535) return "SSH port is required (default 22)";
                if (username == null || username.trim().isEmpty()) return "SSH username is required";
                boolean hasPassword = password != null && !password.isEmpty();
                boolean hasKey = sshPrivateKey != null && !sshPrivateKey.trim().isEmpty();
                if (!hasPassword && !hasKey) return "SSH password or private key is required";
                String keep = sshKeepalive == null ? "" : sshKeepalive.trim();
                if (!keep.isEmpty()) {
                    try {
                        int k = Integer.parseInt(keep);
                        if (k < 0 || k > 3600) return "SSH keepalive must be between 0 and 3600 seconds";
                    } catch (NumberFormatException e) {
                        return "SSH keepalive must be a number";
                    }
                }
                String sp = sshSocksPort == null ? "" : sshSocksPort.trim();
                if (!sp.isEmpty()) {
                    try {
                        int spv = Integer.parseInt(sp);
                        if (spv < 0 || spv > 65535) return "SSH local SOCKS5 port must be 0 (ephemeral) or 1024-65535";
                    } catch (NumberFormatException e) {
                        return "SSH local SOCKS5 port must be a number";
                    }
                }
                return null;
            }
        }
        return null;
    }

    public boolean isIkev2CertMode() {
        String m = ikev2AuthMode == null ? "" : ikev2AuthMode.trim().toUpperCase(java.util.Locale.ROOT);
        return m.equals("CERT") || m.contains("CERT") || m.contains("EAP-TLS") || m.contains("TLS");
    }

    /** Validates AmneziaWG obfuscation parameters. Returns null when they are acceptable. */
    public String validateAmneziaParams() {
        try {
            if (jc != null && !jc.trim().isEmpty()) {
                int v = Integer.parseInt(jc.trim());
                if (v < 1 || v > 128) return "AmneziaWG Jc must be between 1 and 128";
            }
            Integer jminV = parseIntOrNull(jmin);
            Integer jmaxV = parseIntOrNull(jmax);
            if (jmin != null && !jmin.trim().isEmpty() && jminV == null) return "AmneziaWG Jmin must be a number";
            if (jmax != null && !jmax.trim().isEmpty() && jmaxV == null) return "AmneziaWG Jmax must be a number";
            if (jminV != null && jminV < 0) return "AmneziaWG Jmin must not be negative";
            if (jmaxV != null && jmaxV < 0) return "AmneziaWG Jmax must not be negative";
            if (jminV != null && jmaxV != null && jmaxV <= jminV) return "AmneziaWG Jmax must be greater than Jmin";
            if (!isNonNegativeInt(s1)) return "AmneziaWG S1 must be a non-negative number";
            if (!isNonNegativeInt(s2)) return "AmneziaWG S2 must be a non-negative number";
            if (!isNonNegativeLong(h1) || !isNonNegativeLong(h2) || !isNonNegativeLong(h3) || !isNonNegativeLong(h4)) {
                return "AmneziaWG H1-H4 must be non-negative numbers";
            }
        } catch (NumberFormatException e) {
            return "AmneziaWG obfuscation param is not a number";
        }
        return null;
    }

    private static Integer parseIntOrNull(String s) {
        if (s == null || s.trim().isEmpty()) return null;
        return Integer.parseInt(s.trim());
    }

    private static boolean isNonNegativeInt(String s) {
        if (s == null || s.trim().isEmpty()) return true;
        try {
            return Integer.parseInt(s.trim()) >= 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static boolean isNonNegativeLong(String s) {
        if (s == null || s.trim().isEmpty()) return true;
        try {
            return Long.parseLong(s.trim()) >= 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    // -------------------------------------------------------------------
    // JSON serialisation
    // -------------------------------------------------------------------

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        try {
            o.put("id", id);
            o.put("name", name);
            o.put("group", group);
            o.put("protocol", protocol.name());
            o.put("favorite", favorite);
            o.put("server", server);
            o.put("port", port);

            o.put("xrayUri", xrayUri);
            o.put("xrayJson", xrayJson);
            o.put("xrayType", xrayType);
            o.put("uuid", uuid);
            o.put("password", password);
            o.put("method", method);
            o.put("ssPlugin", ssPlugin);
            o.put("ssPluginOpts", ssPluginOpts);
            o.put("alterId", alterId);
            o.put("flow", flow);
            o.put("network", network);
            o.put("security", security);
            o.put("sni", sni);
            o.put("wsHost", wsHost);
            o.put("wsPath", wsPath);
            o.put("grpcServiceName", grpcServiceName);
            o.put("xhttpMode", xhttpMode);
            o.put("fingerprint", fingerprint);
            o.put("realityPublicKey", realityPublicKey);
            o.put("realityShortId", realityShortId);
            o.put("spiderX", spiderX);
            o.put("alpn", alpn);
            o.put("headerType", headerType);

            o.put("privateKey", privateKey);
            o.put("publicKey", publicKey);
            o.put("presharedKey", presharedKey);
            o.put("address", address);
            o.put("endpoint", endpoint);
            o.put("allowedIps", allowedIps);
            o.put("keepalive", keepalive);
            o.put("wgMtu", wgMtu);
            o.put("wgReserved", wgReserved);
            o.put("listenPort", listenPort);
            o.put("jc", jc);
            o.put("jmin", jmin);
            o.put("jmax", jmax);
            o.put("s1", s1);
            o.put("s2", s2);
            o.put("h1", h1);
            o.put("h2", h2);
            o.put("h3", h3);
            o.put("h4", h4);
            o.put("rawConfig", rawConfig);
            o.put("username", username);
            o.put("sstpIgnoreCert", sstpIgnoreCert);
            o.put("sstpCa", sstpCa);
            o.put("sstpPpp", sstpPpp);
            o.put("sstpTls", sstpTls);

            o.put("ikev2AuthMode", ikev2AuthMode);
            o.put("ikev2CaCert", ikev2CaCert);
            o.put("ikev2ClientCert", ikev2ClientCert);
            o.put("ikev2ClientCertPass", ikev2ClientCertPass);
            o.put("ikev2ClientCertAlias", ikev2ClientCertAlias);

            o.put("ovpnProto", ovpnProto);
            o.put("ovpnObfsMode", ovpnObfsMode);
            o.put("ovpnObfsPassword", ovpnObfsPassword);
            o.put("ovpnScrambleMethod", ovpnScrambleMethod);
            o.put("ovpnObfsRemote", ovpnObfsRemote);
            o.put("ovpnObfsPort", ovpnObfsPort);
            o.put("ovpnObfsCert", ovpnObfsCert);
            o.put("ovpnObfsIatMode", ovpnObfsIatMode);
            o.put("ovpnCipher", ovpnCipher);
            o.put("ovpnAuth", ovpnAuth);
            o.put("ovpnTlsMin", ovpnTlsMin);
            o.put("ovpnCompress", ovpnCompress);
            o.put("ovpnMssfix", ovpnMssfix);
            o.put("ovpnPing", ovpnPing);
            o.put("ovpnPingRestart", ovpnPingRestart);
            o.put("ovpnRemoteCertTls", ovpnRemoteCertTls);
            o.put("ovpnRedirectGateway", ovpnRedirectGateway);
            o.put("ovpnBlockIpv6", ovpnBlockIpv6);
            o.put("ovpnCustomDirectives", ovpnCustomDirectives);

            o.put("xrayAllowInsecure", xrayAllowInsecure);
            o.put("xrayMux", xrayMux);
            o.put("xrayMuxConcurrency", xrayMuxConcurrency);
            o.put("xrayFragment", xrayFragment);
            o.put("xrayFragmentPackets", xrayFragmentPackets);
            o.put("xrayFragmentLength", xrayFragmentLength);
            o.put("xrayFragmentInterval", xrayFragmentInterval);

            o.put("ocProtocol", ocProtocol);
            o.put("ocAuthGroup", ocAuthGroup);
            o.put("ocUserAgent", ocUserAgent);
            o.put("ocCertPin", ocCertPin);
            o.put("ocXmlPost", ocXmlPost);

            o.put("ikev2LocalId", ikev2LocalId);
            o.put("ikev2RemoteId", ikev2RemoteId);
            o.put("ikev2ExcludedSubnets", ikev2ExcludedSubnets);
            o.put("ikev2Mtu", ikev2Mtu);
        o.put("ikev2Port", ikev2Port);
        o.put("ikev2IkeProposal", ikev2IkeProposal);
        o.put("ikev2EspProposal", ikev2EspProposal);

            o.put("sshCompression", sshCompression);
            o.put("sshHostKeyPin", sshHostKeyPin);

            o.put("openConnectLegacyTls", openConnectLegacyTls);
            o.put("sshPrivateKey", sshPrivateKey);
            o.put("sshKeyPassphrase", sshKeyPassphrase);
            o.put("sshKeepalive", sshKeepalive);
            o.put("sshSocksPort", sshSocksPort);
            o.put("sshHostKey", sshHostKey);
            o.put("orderIndex", orderIndex);

            o.put("setMtu", setMtu);
            o.put("tunnelMtu", tunnelMtu);
            o.put("setRetry", setRetry);
            o.put("retrySeconds", retrySeconds);
            o.put("obfuscation", obfuscation);
            o.put("retryOnError", retryOnError);
            o.put("proxyMode", proxyMode);
            o.put("proxyAddress", proxyAddress);
            o.put("proxyPort", proxyPort);
            o.put("autoReconnect", autoReconnect);

            o.put("dnsOverride", dnsOverride);
            o.put("mtuOverride", mtuOverride);
            o.put("bypassLan", bypassLan);
            o.put("splitMode", splitMode);
            o.put("splitApps", new JSONArray(splitApps == null ? new ArrayList<String>() : splitApps));
            o.put("includeRoutes", new JSONArray(includeRoutes == null ? new ArrayList<String>() : includeRoutes));
            o.put("excludeRoutes", new JSONArray(excludeRoutes == null ? new ArrayList<String>() : excludeRoutes));

            o.put("usageRx", usageRx);
            o.put("usageTx", usageTx);
            o.put("usageMs", usageMs);
        } catch (JSONException e) {
            throw new RuntimeException(e);
        }
        return o;
    }

    public static Profile fromJson(JSONObject o) {
        Profile p = new Profile();
        p.id = o.optString("id", UUID.randomUUID().toString());
        if (p.id.isEmpty()) p.id = UUID.randomUUID().toString();
        p.name = o.optString("name", "");
        p.group = o.optString("group", "");
        p.protocol = Protocol.fromKey(o.optString("protocol", "XRAY"));
        p.favorite = o.optBoolean("favorite", false);
        p.server = o.optString("server", "");
        p.port = o.optInt("port", 0);

        p.xrayUri = o.optString("xrayUri", "");
        p.xrayJson = o.optString("xrayJson", "");
        p.xrayType = o.optString("xrayType", "vless");
        p.uuid = o.optString("uuid", "");
        p.password = o.optString("password", "");
        p.method = o.optString("method", "aes-256-gcm");
        p.ssPlugin = o.optString("ssPlugin", "");
        p.ssPluginOpts = o.optString("ssPluginOpts", "");
        p.alterId = o.optString("alterId", "0");
        p.flow = o.optString("flow", "");
        p.network = o.optString("network", "tcp");
        p.security = o.optString("security", "none");
        p.sni = o.optString("sni", "");
        p.wsHost = o.optString("wsHost", "");
        p.wsPath = o.optString("wsPath", "");
        p.grpcServiceName = o.optString("grpcServiceName", "");
        p.xhttpMode = o.optString("xhttpMode", "auto");
        p.fingerprint = o.optString("fingerprint", "");
        p.realityPublicKey = o.optString("realityPublicKey", "");
        p.realityShortId = o.optString("realityShortId", "");
        p.spiderX = o.optString("spiderX", "");
        p.alpn = o.optString("alpn", "");
        p.headerType = o.optString("headerType", "none");

        p.privateKey = o.optString("privateKey", "");
        p.publicKey = o.optString("publicKey", "");
        p.presharedKey = o.optString("presharedKey", "");
        p.address = o.optString("address", "");
        p.endpoint = o.optString("endpoint", "");
        p.allowedIps = o.optString("allowedIps", "0.0.0.0/0, ::/0");
        p.keepalive = o.optString("keepalive", "0");
        p.wgMtu = o.optString("wgMtu", "1420");
        p.wgReserved = o.optString("wgReserved", "");
        p.listenPort = o.optString("listenPort", "");
        p.jc = o.optString("jc", "");
        p.jmin = o.optString("jmin", "");
        p.jmax = o.optString("jmax", "");
        p.s1 = o.optString("s1", "");
        p.s2 = o.optString("s2", "");
        p.h1 = o.optString("h1", "");
        p.h2 = o.optString("h2", "");
        p.h3 = o.optString("h3", "");
        p.h4 = o.optString("h4", "");
        p.rawConfig = o.optString("rawConfig", "");
        p.username = o.optString("username", "");
        p.sstpIgnoreCert = o.optBoolean("sstpIgnoreCert", true);
        p.sstpCa = o.optString("sstpCa", "");
        p.sstpPpp = o.optString("sstpPpp", "mschapv2");
        p.sstpTls = o.optString("sstpTls", "tls1_2");

        p.ikev2AuthMode = o.optString("ikev2AuthMode", "EAP");
        p.ikev2CaCert = o.optString("ikev2CaCert", "");
        p.ikev2ClientCert = o.optString("ikev2ClientCert", "");
        p.ikev2ClientCertPass = o.optString("ikev2ClientCertPass", "");
        p.ikev2ClientCertAlias = o.optString("ikev2ClientCertAlias", "");

        p.ovpnProto = o.optString("ovpnProto", "");
        p.ovpnObfsMode = o.optString("ovpnObfsMode", "NONE");
        p.ovpnObfsPassword = o.optString("ovpnObfsPassword", "");
        p.ovpnScrambleMethod = o.optString("ovpnScrambleMethod", "obfuscate");
        p.ovpnObfsRemote = o.optString("ovpnObfsRemote", "");
        p.ovpnObfsPort = o.optString("ovpnObfsPort", "");
        p.ovpnObfsCert = o.optString("ovpnObfsCert", "");
        p.ovpnObfsIatMode = o.optString("ovpnObfsIatMode", "0");
        p.ovpnCipher = o.optString("ovpnCipher", "");
        p.ovpnAuth = o.optString("ovpnAuth", "");
        p.ovpnTlsMin = o.optString("ovpnTlsMin", "");
        p.ovpnCompress = o.optString("ovpnCompress", "");
        p.ovpnMssfix = o.optString("ovpnMssfix", "");
        p.ovpnPing = o.optString("ovpnPing", "");
        p.ovpnPingRestart = o.optString("ovpnPingRestart", "");
        p.ovpnRemoteCertTls = o.optBoolean("ovpnRemoteCertTls", false);
        p.ovpnRedirectGateway = o.optBoolean("ovpnRedirectGateway", false);
        p.ovpnBlockIpv6 = o.optBoolean("ovpnBlockIpv6", false);
        p.ovpnCustomDirectives = o.optString("ovpnCustomDirectives", "");

        p.xrayAllowInsecure = o.optBoolean("xrayAllowInsecure", false);
        p.xrayMux = o.optBoolean("xrayMux", false);
        p.xrayMuxConcurrency = o.optString("xrayMuxConcurrency", "8");
        p.xrayFragment = o.optBoolean("xrayFragment", false);
        p.xrayFragmentPackets = o.optString("xrayFragmentPackets", "tlshello");
        p.xrayFragmentLength = o.optString("xrayFragmentLength", "100-200");
        p.xrayFragmentInterval = o.optString("xrayFragmentInterval", "10-20");

        p.ocProtocol = o.optString("ocProtocol", "anyconnect");
        p.ocAuthGroup = o.optString("ocAuthGroup", "");
        p.ocUserAgent = o.optString("ocUserAgent", "");
        p.ocCertPin = o.optString("ocCertPin", "");
        p.ocXmlPost = o.optBoolean("ocXmlPost", true);

        p.ikev2LocalId = o.optString("ikev2LocalId", "");
        p.ikev2RemoteId = o.optString("ikev2RemoteId", "");
        p.ikev2ExcludedSubnets = o.optString("ikev2ExcludedSubnets", "");
        p.ikev2Mtu = o.optString("ikev2Mtu", "");
        p.ikev2Port = o.optString("ikev2Port", "");
        p.ikev2IkeProposal = o.optString("ikev2IkeProposal", "");
        p.ikev2EspProposal = o.optString("ikev2EspProposal", "");

        p.sshCompression = o.optBoolean("sshCompression", false);
        p.sshHostKeyPin = o.optString("sshHostKeyPin", "");

        p.openConnectLegacyTls = o.optBoolean("openConnectLegacyTls", false);
        p.sshPrivateKey = o.optString("sshPrivateKey", "");
        p.sshKeyPassphrase = o.optString("sshKeyPassphrase", "");
        p.sshKeepalive = o.optString("sshKeepalive", "30");
        p.sshSocksPort = o.optString("sshSocksPort", "0");
        p.sshHostKey = o.optString("sshHostKey", "");
        p.orderIndex = o.optInt("orderIndex", 0);

        p.setMtu = o.optBoolean("setMtu", false);
        p.tunnelMtu = o.optString("tunnelMtu", "1500");
        p.setRetry = o.optBoolean("setRetry", false);
        p.retrySeconds = o.optString("retrySeconds", "10");
        p.obfuscation = o.optBoolean("obfuscation", false);
        p.retryOnError = o.optBoolean("retryOnError", true);
        p.proxyMode = o.optString("proxyMode", "NONE");
        p.proxyAddress = o.optString("proxyAddress", "");
        p.proxyPort = o.optString("proxyPort", "");
        p.autoReconnect = o.optBoolean("autoReconnect", false);

        p.dnsOverride = o.optString("dnsOverride", "");
        p.mtuOverride = o.optString("mtuOverride", "");
        p.bypassLan = o.optBoolean("bypassLan", true);
        p.splitMode = o.optString("splitMode", "OFF");
        p.splitApps = stringList(o.optJSONArray("splitApps"));
        p.includeRoutes = stringList(o.optJSONArray("includeRoutes"));
        p.excludeRoutes = stringList(o.optJSONArray("excludeRoutes"));

        p.usageRx = o.optLong("usageRx", 0L);
        p.usageTx = o.optLong("usageTx", 0L);
        p.usageMs = o.optLong("usageMs", 0L);
        return p;
    }

    private static List<String> stringList(JSONArray arr) {
        List<String> out = new ArrayList<>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length(); i++) {
            String s = arr.optString(i, "");
            if (s != null && !s.trim().isEmpty()) out.add(s.trim());
        }
        return out;
    }
}
