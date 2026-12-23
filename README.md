# VPN Client Pro+ (OpenTunnel) 0.5.5

Open-source multi-protocol Android VPN client, package `com.opentunnel.app`, `arm64-v8a`, minSdk 24, target/compile SDK 35.
Visible app name: **VPN Client Pro+** (`app_name`); the package/applicationId stays `com.opentunnel.app` and the
permanent release keystore is unchanged so 0.4.0 installs as an in-place upgrade over 0.3.0 / 0.2.0 / 0.1.0.

## Build

```sh
export JAVA_HOME=/workspace/toolchain/jdk17
export ANDROID_HOME=/workspace/toolchain/android-sdk
export GRADLE_USER_HOME=/workspace/.gradle-home
./gradlew --no-daemon --max-workers=1 \
  -Dorg.gradle.jvmargs="-Xmx1024m -XX:MaxMetaspaceSize=384m -Dfile.encoding=UTF-8" \
  :app:testDebugUnitTest :app:assembleRelease
```

Release signing reads `/workspace/signing/opentunnel-keystore.properties`
(override with `OPENTUNNEL_KEYSTORE_PROPERTIES` or `KEYSTORE_FILE`/`KEYSTORE_PASSWORD`/`KEY_ALIAS`/`KEY_PASSWORD`).
Output: `app/build/outputs/apk/release/app-release.apk`.

## What's new in 0.5.5

- **WireGuard Proxy mode** — Global Settings → Connection mode = Proxy now accepts WireGuard profiles.
  `XrayConfigBuilder.buildProxyMode` emits SOCKS5 (:10808) + HTTP (:10809) inbounds and a real Xray-core
  v26.x `wireguard` outbound (`secretKey`, `address`, `peers[publicKey, preSharedKey, endpoint, keepAlive,
  allowedIPs]`, `mtu`, `noKernelTun: true`, optional 3-byte `reserved`, `remoteDNS` IP literals) and
  `XrayProxyService` runs it without any VpnService/TUN. DNS server IPs are routed direct so the peer
  endpoint hostname resolves before the tunnel is up. AmneziaWG stays VPN-only (no AWG obfuscation params
  in Xray's outbound) with an honest log message.
- **OpenVPN host/port sync** — `OpenVpnConfigRewriter.firstRemote/syncRemoteFields` keeps `profile.server`/
  `profile.port` synced with the first `remote` line of the raw `.ovpn` (including `<connection>` blocks and
  an inline `<connection> remote …` line) on editor save; `Profile.hostPort()/subtitle()`, the connect
  header and `OpenVpnXorEngine.summarize` read the raw remote, so the list/header can no longer show a stale
  host:port. Default port 1194 when the remote line omits one.
- **IKEv2 `:ikev2` crash capture** — `Ikev2CrashLog` installs an `UncaughtExceptionHandler` in the `:ikev2`
  process (App.onCreate) writing redacted stacks to `files/ikev2_crash.txt`; `Ikev2Engine.diagnostics()`
  appends the crash tail and `ActivityManager.getHistoricalProcessExitReasons()` (API 30+) — REASON_CRASH /
  REASON_CRASH_NATIVE (signal) / REASON_ANR, status, timestamp and description — to the connect log.
- **Tests**: 250 JVM unit tests (230 previous + 20 new) — all passing.

## What's new in 0.5.0

- **SSH tunnel (real engine, `com.github.mwiede:jsch:0.2.25`)** — `SshTunnelManager` opens a real SSH
  session (password or PEM private key + optional passphrase, optional HTTP/SOCKS proxy chain,
  keepalive, StrictHostKeyChecking=no with the server host key fingerprint logged honestly on every
  connect) and a local dynamic **SOCKS5** forwarder on `127.0.0.1:<port>` (configured or ephemeral)
  backed by SSH `direct-tcpip` channels. **Proxy mode** exposes `socks5://127.0.0.1:<port>` directly;
  **VPN mode** starts `XrayVpnService` with `XrayConfigBuilder.buildSshVpn` (tun inbound → socks
  outbound to the local SSH SOCKS5, SSH server routed direct) with live Xray traffic stats.
- **OpenConnect legacy TLS option** — editor checkbox *Allow legacy TLS / older ciphers (TLS 1.0–1.1)*
  (`openConnectLegacyTls`, default off, in JSON/backup). On connect `OpenConnectEngine` calls the
  bundled wrapper's real `setAllowInsecureCrypto(true)` + `setPFS(false)`. Finding: `openconnect-wrapper.jar`
  exposes `setAllowInsecureCrypto(boolean)`/`setPFS(boolean)` and `libopenconnect.so` contains
  `openconnect_set_allow_insecure_crypto` + the legacy `+VERS-` priority append, but there is **no**
  direct GnuTLS priority-string setter in the wrapper — logged honestly at runtime.
- **Global split tunneling** — Global Settings: *Apply global split tunneling to all configs*,
  mode Off / Allow only selected / Disallow selected, and the launchable-app picker. Wired through
  `GlobalSettings.effectiveSplitMode/Apps` into Xray VpnService (also SSH VPN), WireGuard, AmneziaWG,
  OpenVpnXorVpnService, OpenConnectVpnService and SSTP (allow-list only; DISALLOW logs an honest note).
  strongSwan IKEv2 1.1.3 exposes no per-app split API → honest log note, full tunnel. Persisted in backup JSON.
- **Country flags from profile names** — pure-Java `CountryFlag` extracts standalone ISO 3166-1 alpha-2
  tokens (uppercase, `UK`→`GB`, lowercase only with numeric affix like `us-01`, rejecting words such as
  `in/no/is/it/at/me/my`) and renders the regional-indicator emoji in list rows and the detail header
  without mutating the stored name.
- **Drag to reorder** — `Sort by` gains **Manual**; a compact `≡` drag handle starts `ItemTouchHelper`
  on ACTION_DOWN (no conflict with long-press multi-select; disabled during selection/filters) and
  `ProfileStore.reorder` persists the new order + `orderIndex` atomically in one write.
- **Robust OpenVPN import** — multi-file SAF picker (`EXTRA_ALLOW_MULTIPLE`) in drawer Import and
  Add profile; `OpenVpnBulkImporter` handles BOM/CRLF, multiple `.ovpn/.conf`, `.zip` archives with
  zip-slip rejection, `__MACOSX` skip, 500-entry / 16 MB caps, external ca/cert/key inlining and a
  group-picker dialog (`<zip name>` default / existing / new / no group).
- **Quick Settings tile + home-screen widget** — `VpnQuickTileService` (STATE_ACTIVE/INACTIVE/UNAVAILABLE,
  active or last-used profile subtitle) and `VpnWidgetProvider` (matte dark 0.5.0-style card with
  profile, protocol/host, live status and toggle); both toggle via the translucent `TileConnectActivity`
  trampoline (handles VPN consent) and update on every `VpnManager` state change. Last-used profile id
  is stored in prefs/GlobalSettings.
- **Tests**: 142 JVM unit tests (112 existing + 30 new) — all passing.

## What's new in 0.4.0 — all 7 engines live

- **AmneziaWG engine live** — `AmneziaWgEngine` wraps the AmneziaWG Android `:tunnel` AAR
  (`org.amnezia.awg.*`, `libawg-go.so` + `libawg.so` + `libawg-quick.so`, renamed so it coexists with
  WireGuard's `libwg-go.so`). awg-quick config includes `Jc/Jmin/Jmax/S1/S2/H1–H4`, Global DNS override,
  MTU, AllowedIPs, PersistentKeepalive, per-app split tunnel; live stats via `GoBackend.getStatistics`.
- **OpenVPN 2.7 engine live (XOR scramble + real auth-user-pass)** — `OpenVpnXorVpnService` +
  `OpenVpnXorEngine` launch `libopenvpn-xor.so --config stdin` and host the Android unix management
  socket: `management <path> unix` / `management-client` / `management-query-passwords` /
  `management-hold`; handles `HOLD`, `NEED-OK` (`PROTECTFD`, `DNSSERVER/DNS6SERVER/DNSDOMAIN`,
  `ROUTE`/`ROUTE6`, `IFCONFIG`/`IFCONFIG6`, `PERSIST_TUN_ACTION`, `OPENTUN` with TUN fd over
  `SCM_RIGHTS`), `PASSWORD` (`username 'Auth'` / `password 'Auth'` from the profile), `STATE`,
  `BYTECOUNT` (live traffic). Tunnelblick XOR scramble (`xormask`, `xorptrpos`, `reverse`,
  `obfuscate`) is emitted as `scramble <method> <password>` into the real OpenVPN 2 config.
- **OpenVPN obfs3 / obfs4 via bundled obfs4proxy** — `Obfs4ProxyManager` runs `libobfs4proxy.so`
  as a managed PT client (`TOR_PT_MANAGED_TRANSPORT_VER=1`,
  `TOR_PT_CLIENT_TRANSPORTS=obfs3,obfs4`, `TOR_PT_STATE_LOCATION=<cache>/obfs4`,
  `TOR_PT_EXIT_ON_STDIN_CLOSE=1`) and parses `CMETHOD obfs4 socks5 127.0.0.1:<port>` +
  `CMETHODS DONE`. `ObfsRelay` is a local 127.0.0.1 TCP→SOCKS5 relay: OpenVPN connects to
  `remote 127.0.0.1 <relayPort> proto tcp-client`, the relay performs SOCKS5 + RFC 1929
  username/password (`cert=<cert>[;iat-mode=<0|1>]` escaped per goptlib) and CONNECTs to the
  bridge endpoint, piping both ways. Processes/sockets are torn down on disconnect.
- **OpenConnect engine live** — `OpenConnectVpnService` + `OpenConnectEngine` subclass
  `org.infradead.libopenconnect.LibOpenConnect` (`openconnect-wrapper.jar`, `libopenconnect.so` +
  `libstoken.so`): `parseURL → obtainCookie (onProcessAuthForm auto-fills stored
  username/password + authgroup) → makeCSTPConnection → getIPInfo → VpnService.Builder
  (addresses, routes/split includes/excludes, DNS, MTU, split tunnel) → setupTunFD → mainloop`.
  `onValidatePeerCert` logs the cert SHA-256 + reason and honours the profile's
  "Ignore certificate errors" toggle; `onProtectSocket` protects fds; `onStatsUpdate` feeds
  live traffic. `curl-bin` is shipped in `assets/raw/arm64-v8a/` and extracted for OIDC/SAML.
- **All engines live traffic** — WireGuard / AmneziaWG / OpenVPN (`>BYTECOUNT`) / OpenConnect
  (`onStatsUpdate`) feed the same 60 s graphs via cumulative-total deltas; IKEv2 / SSTP keep
  the TrafficStats sampler.
- **ABI**: every packaged `.so` is under `lib/arm64-v8a/` only (`libwg-go.so` + `libawg-go.so` +
  `libopenvpn-xor.so` + `libobfs4proxy.so` + `libopenconnect.so` + `libstoken.so` + `libovpn3.so` +
  `libcharon.so` + `libgojni.so`).

## What's new in 0.3.0

- **Backup / Restore whole configs** — Drawer → *Backup configs* (SAF `ACTION_CREATE_DOCUMENT`,
  `VPNClientProPlus-backup-YYYY-MM-DD.json`) and *Restore backup* (SAF `ACTION_OPEN_DOCUMENT`) with a
  **Merge** (add new, skip duplicates by id) or **Replace all** choice. The backup JSON contains every
  profile (including credentials, certificates, groups, stars, usage) plus all global settings.
  Legacy profile-only JSON exports (`opentunnel-profiles` object, plain array, single profile) still import.
- **Global DNS override** — Global Settings: Primary/Secondary DNS + *Apply global DNS to all configs*.
  When enabled and non-empty, Xray (`dns.servers`), WireGuard (`DNS =`), OpenVPN (`dhcp-option DNS`),
  SSTP (`customDnsServer`) and IKEv2 (`VpnProfile.dnsServers`) use the global DNS; otherwise each
  profile's own DNS is used. Xray VpnService DNS also uses the first pure-IP global server.
- **Multi-select in profile list** — long-press a row → checkboxes + contextual bar (count, Select all,
  Clear, Exit). Batch actions: **Set group** (type new or pick existing), **Delete** (stops active tunnel
  if selected), **Set OpenVPN credentials** (username + password; updates only selected OpenVPN profiles
  and tells you how many of the selection are OpenVPN). All batch writes persist atomically in one write.
- **Proxy mode** — Global Settings → Mode: *VPN mode (TUN)* vs *Proxy mode (local SOCKS5/HTTP)* with
  configurable SOCKS5 port (default `10808`), HTTP port (default `10809`) and listen-on-127.0.0.1-only
  toggle (default on). Live for Xray/V2Ray: `XrayProxyService` (foreground `specialUse` service, no
  VpnService/TUN) builds Xray JSON with `socks` + `http` inbounds, logs and shows the exact listening
  addresses in the detail STATUS tab, and reports live traffic stats. TUN-only protocols in Proxy mode
  log `Proxy mode is supported by Xray/V2Ray; switch to VPN mode to use <protocol>` and stay disconnected.
- **Real traffic graphs for OpenVPN / IKEv2 / SSTP** — `VpnManager` 1 Hz tick samples
  `TrafficStats.getUidRxBytes/getUidTxBytes(Process.myUid())`, guarded against UNSUPPORTED (-1) and
  negative resets, feeding the 60 s graphs and session totals.
- **OpenVPN auth-user-pass check** — inspected both `io.github.tim06:openvpn:1.1.3` and
  `io.github.tim06:vpnprotocols-openvpn:3.0.4`: neither wrapper calls `ClientAPI_OpenVPNClient.provide_creds()`
  (only ovpncliJNI/ClientAPI_OpenVPNClient reference it) and neither `OpenVPNConfig` constructor has
  username/password fields. `auth-user-pass` credentials therefore cannot be injected; certificate /
  embedded-auth configs work. Batch *Set OpenVPN credentials* stores username/password on profiles for
  future patched engines but the current stock wrapper logs the honest limitation.
- **IKEv2 certificate auth** — Editor auth mode *EAP username/password* vs *Certificate / EAP-TLS*:
  CA certificate `.crt/.pem/.cer` picker (stored as PEM text; at connect imported into strongSwan's
  `LocalCertificateStore` → `VpnProfile.certificateAlias` = `local:<sha1>`), client certificate
  `.p12/.pfx` picker (stored base64 in the profile + backup), passphrase field, *Install PKCS#12 in
  Android KeyChain* (system installer via `KeyChain.createInstallIntent()` `EXTRA_PKCS12`) and *Select
  installed KeyChain cert* (`KeyChain.choosePrivateKeyAlias`) → `VpnProfile.userCertificateAlias`
  (CharonVpnService loads cert chain + private key via Android KeyChain). If a `.p12` is stored but no
  KeyChain alias is selected, connect logs an honest note and refuses rather than faking success.
  `StrongSwanBootstrap` supplies the static app context strongSwan's LocalCertificateStore expects.
- **OpenVPN XOR / obfs3 / obfs4** — Editor fields for mode, scramble password/method
  (`reverse`, `xormask`, `xorptrpos`, `obfuscate`), obfs remote/port, obfs4 cert and iat-mode; preserved
  in JSON backup and exported as `scramble ...` / `# obfs3 ...` / `# obfs4 ...` directives. Parsed from
  `.ovpn` text on import. Honest runtime: stock `libovpn3.so` does NOT implement XOR/obfs3/obfs4 — the
  engine logs `OpenVPN <mode> requires ... planned for the Actions native build — connecting with
  standard OpenVPN 3 (obfuscation is NOT active)` and connects without obfuscation.
- **AmneziaWG** — Jc/Jmin/Jmax/S1/S2/H1–H4 fields validated (numeric, ranges, Jmax > Jmin) and
  `.conf` import/export covers all parameters. Native engine is not bundled yet: connect logs an honest
  notice pointing at the GitHub Actions `:tunnel` AAR (`libawg-go.so`) and stays disconnected.

## Layout

- `app/src/main/java/com/opentunnel/app/model` — `Profile` model, `GlobalSettings`
- `app/src/main/java/com/opentunnel/app/data` — `ProfileStore`, `BackupCodec`, `BatchOps`
- `app/src/main/java/com/opentunnel/app/parsing` — `XrayUriParser`, `WgConfParser`, `Parsers`
- `app/src/main/java/com/opentunnel/app/engine` — `XrayConfigBuilder`, `XrayStats`, `XrayCore`,
  `WireGuardEngine`, `OpenVpnConfigBuilder`, `OpenVpnObfs`, `OpenVpnEngine`, `Ikev2Config`, `Ikev2Engine`,
  `StrongSwanBootstrap`, `SstpConfigBuilder`, `SstpEngine`, `TrafficStatsSampler`, `VpnManager`
- `app/src/main/java/com/opentunnel/app/service` — `XrayVpnService` (TUN mode), `XrayProxyService` (proxy mode)
- `app/src/main/java/com/opentunnel/app/ui` — ProfileListActivity, AddProfileActivity, ProfileDetailActivity,
  ProfileEditorActivity, ProfileAdapter, TrafficGraphView
- `app/src/test` — JVM unit tests (84 tests)

## Engines

Live: Xray/V2Ray (TUN + proxy mode), WireGuard, OpenVPN (libovpn3; no auth-user-pass), IKEv2 (strongSwan;
EAP + cert fields wired as above), SSTP (pure Kotlin 3.0.4).
Config/UI ready, native engine pending: AmneziaWG (`libawg-go.so` via GitHub Actions `:tunnel` AAR),
OpenConnect (native build), OpenVPN XOR/obfs3/obfs4 (patched engine / obfs4proxy).

### Dependency note

`io.github.tim06:vpnprotocols-base:3.0.4` defines `com.tim.basevpn.BuildConfig`, which collides with the legacy
`io.github.tim06:basevpnprotocols:1.1.x` used by the OpenVPN/IKEv2 1.1.3 engines. A copy of the 3.0.4 AAR with only
that generated class removed is vendored in `local-repo/` (checked before mavenCentral in `build.gradle`); all other
classes, resources and its POM/module metadata are byte-identical to Maven Central.

See `PHASE2-PROBE.md` for the prebuilt library probe.
