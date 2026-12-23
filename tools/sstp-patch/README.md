# SSTP AAR bytecode patch (Proxy mode)

`app/libs/vpnprotocols-sstp-3.0.4-patched.aar` is
`io.github.tim06:vpnprotocols-sstp:3.0.4` (Apache-2.0,
https://github.com/tim06/VPNProtocols) with exactly one bytecode change,
applied by `patch_sstp_aar.py` in this directory:

- In `com/tim/vpnprotocols/sstp/SharedBridge.<init>`, the
  `new android/net/VpnService$Builder` + `invokespecial Builder.<init>(VpnService)`
  pair is rewritten to instantiate
  `com.opentunnel.app.engine.SstpCapturingBuilder` (app code, a
  `VpnService.Builder` subclass with the same constructor signature).
- The `builder` field type and `getBuilder()` return type are unchanged
  (`VpnService.Builder`); the subclass is assignable. No other class or
  instruction is modified. The construction sequence is straight-line, so
  no StackMapTable frame references the uninitialized type.

Why: IPTerminal configures that Builder (addAddress/addDnsServer/addRoute/
setMtu/setBlocking) and calls `establish()` for the TUN fd. The capturing
subclass records those calls and, in Proxy mode, `establish()` returns a
SOCK_DGRAM socketpair engine end backed by the socks2tun bridge instead of
a real TUN (no VPN consent, local SOCKS5/HTTP). In VPN mode it delegates
every call to the real Builder unchanged, so stock behaviour is preserved.
Mode/ports come from a descriptor file in filesDir written by SstpEngine
before connecting (the SSTP engine runs in the `:sstp` process).

Because the patched AAR is a flat `app/libs` dependency, its Maven
transitive dependencies are declared explicitly in `app/build.gradle`
(vpnprotocols-base-*:3.0.4, kotlin-stdlib/parcelize-runtime 2.2.21,
kotlinx-coroutines-core 1.10.2, kotlinx-serialization 1.7.3,
androidx.documentfile 1.0.1; androidx.core is already declared).

## Reapplying (library upgrade)

```sh
# download the new io.github.tim06:vpnprotocols-sstp AAR from Maven Central
python3 tools/sstp-patch/patch_sstp_aar.py \
    vpnprotocols-sstp-<version>.aar \
    app/libs/vpnprotocols-sstp-<version>-patched.aar
```

Then update the `app/build.gradle` dependency name and re-check the
explicit transitive dependencies against the new version's POM. The script
verifies the expected pattern and refuses to patch anything else.
