package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.HashSet;
import java.util.Set;

/**
 * Xray-core v26.x validates xray.xudp.basekey with base64.RawURLEncoding and requires
 * exactly 32 decoded bytes. Earlier builds stored a 32-char hex UUID string which decoded
 * to 24 bytes, breaking EVERY Xray/V2Ray/Shadowsocks/SSH-VPN start.
 */
public class XrayCoreKeyTest {

    @Test
    public void generatedKeysAre43CharBase64UrlAndDecodeTo32Bytes() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String key = XrayCore.generateXudpBaseKey();
            assertNotNull(key);
            assertEquals("unpadded base64url of 32 bytes must be 43 chars", 43, key.length());
            assertTrue("no '+' or '/' or '=' in base64url", key.matches("[A-Za-z0-9_-]+"));
            byte[] raw = XrayCore.decodeBase64Url(key);
            assertNotNull(raw);
            assertEquals(32, raw.length);
            assertTrue(XrayCore.isValidXudpBaseKey(key));
            assertTrue("keys must be random", seen.add(key));
        }
    }

    @Test
    public void legacyUuidHexKeyIsRejected() {
        // Exact shape from the user's real-device log: 32 hex chars -> base64url decodes to 24 bytes.
        String legacy = "7a7a337a34c84dc1bc0bdd3e086a315f";
        assertEquals(32, legacy.length());
        byte[] decoded = XrayCore.decodeBase64Url(legacy);
        assertNotNull(decoded);
        assertEquals("legacy hex key decodes to 24 bytes (the bug)", 24, decoded.length);
        assertFalse(XrayCore.isValidXudpBaseKey(legacy));
        // Also the full UUID-hex shape used before
        assertFalse(XrayCore.isValidXudpBaseKey("3f2a9c2e4b1d4e7fa8c9b0d1e2f3a4b5"));
        assertFalse(XrayCore.isValidXudpBaseKey(""));
        assertFalse(XrayCore.isValidXudpBaseKey(null));
        // 32-byte raw base64 (std base64, 44 chars with '=') is NOT what RawURLEncoding expects
        assertFalse(XrayCore.isValidXudpBaseKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    }

    @Test
    public void decodeRejectsPlusSlashAndGarbage() {
        assertNull(XrayCore.decodeBase64Url("+++++++++++++++++++++++++++++++++++++++++++"));
        assertNull(XrayCore.decodeBase64Url("//////////////////////////////////////////"));
        assertNull(XrayCore.decodeBase64Url("not base64 at all !!"));
        assertNull(XrayCore.decodeBase64Url(null));
    }

    @Test
    public void encodedKeyRoundTripsKnownBytes() {
        byte[] raw = new byte[32];
        for (int i = 0; i < 32; i++) raw[i] = (byte) (i * 7 + 3);
        String enc = XrayCore.encodeBase64UrlNoPad(raw);
        assertEquals(43, enc.length());
        byte[] back = XrayCore.decodeBase64Url(enc);
        assertNotNull(back);
        assertEquals(32, back.length);
        for (int i = 0; i < 32; i++) assertEquals(raw[i], back[i]);
        assertTrue(XrayCore.isValidXudpBaseKey(enc));
    }
}
