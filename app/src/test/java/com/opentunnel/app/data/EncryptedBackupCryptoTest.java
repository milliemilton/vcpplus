package com.opentunnel.app.data;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class EncryptedBackupCryptoTest {

    private static final char[] PASS = "correct horse battery staple".toCharArray();
    private static final String SECRET_PAYLOAD = "{\"format\":\"opentunnel-backup\",\"profiles\":[{\"name\":\"SECRET-PROFILE-NAME-9f3a7b\",\"password\":\"hunter2-super-secret\"}]}";

    @Test
    public void roundTripMatchesPayloadBytes() throws Exception {
        byte[] plain = SECRET_PAYLOAD.getBytes(StandardCharsets.UTF_8);
        byte[] enc = EncryptedBackupCrypto.encrypt(plain, PASS);
        byte[] dec = EncryptedBackupCrypto.decrypt(enc, PASS);
        assertArrayEquals(plain, dec);
        assertEquals(SECRET_PAYLOAD, EncryptedBackupCrypto.decryptText(enc, PASS));
    }

    @Test
    public void outputIsNotPlaintextJson() throws Exception {
        byte[] enc = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        assertTrue("starts with VCPB magic", EncryptedBackupCrypto.isEncrypted(enc));
        assertEquals('V', (char) enc[0]);
        assertEquals('C', (char) enc[1]);
        assertEquals('P', (char) enc[2]);
        assertEquals('B', (char) enc[3]);
        assertEquals(EncryptedBackupCrypto.HEADER_BYTES + SECRET_PAYLOAD.getBytes(StandardCharsets.UTF_8).length
                + EncryptedBackupCrypto.TAG_BYTES, enc.length);
        assertFalse("must not be detected as legacy JSON", EncryptedBackupCrypto.looksLikeLegacyJson(enc));
        String latin = new String(enc, StandardCharsets.ISO_8859_1);
        assertFalse(latin.contains("SECRET-PROFILE-NAME-9f3a7b"));
        assertFalse(latin.contains("hunter2-super-secret"));
        assertFalse(latin.contains("opentunnel-backup"));
        assertTrue(enc[4] == EncryptedBackupCrypto.VERSION);
    }

    @Test
    public void wrongPassphraseThrowsAuthError() throws Exception {
        byte[] enc = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        try {
            EncryptedBackupCrypto.decrypt(enc, "wrong passphrase".toCharArray());
            fail("expected AuthException");
        } catch (EncryptedBackupCrypto.AuthException expected) {
            assertNotNull(expected.getMessage());
        }
    }

    @Test
    public void flippedCiphertextBitThrowsAuthError() throws Exception {
        byte[] enc = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        byte[] tampered = enc.clone();
        tampered[tampered.length - 1] ^= 0x01; // inside GCM tag / ciphertext
        try {
            EncryptedBackupCrypto.decrypt(tampered, PASS);
            fail("expected AuthException for tampered ciphertext");
        } catch (EncryptedBackupCrypto.AuthException expected) {
        }
    }

    @Test
    public void flippedIvBitThrowsAuthError() throws Exception {
        byte[] enc = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        byte[] tampered = enc.clone();
        tampered[26] ^= 0x01; // first IV byte (offset 4+1+1+4+16 = 26)
        try {
            EncryptedBackupCrypto.decrypt(tampered, PASS);
            fail("expected AuthException for tampered IV");
        } catch (EncryptedBackupCrypto.AuthException expected) {
        }
    }

    @Test
    public void flippedSaltBitThrowsAuthError() throws Exception {
        byte[] enc = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        byte[] tampered = enc.clone();
        tampered[10] ^= 0x01; // first salt byte (offset 4+1+1+4 = 10)
        try {
            EncryptedBackupCrypto.decrypt(tampered, PASS);
            fail("expected AuthException for tampered salt");
        } catch (EncryptedBackupCrypto.AuthException expected) {
        }
    }

    @Test
    public void flippedIterationBitThrowsAuthError() throws Exception {
        byte[] enc = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        byte[] tampered = enc.clone();
        tampered[9] ^= 0x01; // lowest byte of the big-endian iteration count
        try {
            EncryptedBackupCrypto.decrypt(tampered, PASS);
            fail("expected AuthException for tampered iterations header");
        } catch (EncryptedBackupCrypto.AuthException expected) {
        }
    }

    @Test
    public void freshSaltAndIvProduceDifferentCiphertexts() throws Exception {
        byte[] a = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        byte[] b = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        assertFalse("whole containers must differ", Arrays.equals(a, b));
        assertFalse("salt must differ", Arrays.equals(Arrays.copyOfRange(a, 10, 26), Arrays.copyOfRange(b, 10, 26)));
        assertFalse("iv must differ", Arrays.equals(Arrays.copyOfRange(a, 26, 38), Arrays.copyOfRange(b, 26, 38)));
        assertFalse("ciphertext must differ", Arrays.equals(Arrays.copyOfRange(a, 38, a.length), Arrays.copyOfRange(b, 38, b.length)));
        assertArrayEquals(SECRET_PAYLOAD.getBytes(StandardCharsets.UTF_8), EncryptedBackupCrypto.decrypt(a, PASS));
        assertArrayEquals(SECRET_PAYLOAD.getBytes(StandardCharsets.UTF_8), EncryptedBackupCrypto.decrypt(b, PASS));
    }

    @Test
    public void sha1KdfFallbackStillDecrypts() throws Exception {
        byte[] enc = EncryptedBackupCrypto.encryptText(SECRET_PAYLOAD, PASS);
        // Force the API 24-25 fallback KDF id (PBKDF2WithHmacSHA1) with fewer iterations for speed.
        byte[] sha1 = EncryptedBackupCrypto.encrypt(SECRET_PAYLOAD.getBytes(StandardCharsets.UTF_8), PASS, 1000,
                EncryptedBackupCrypto.KDF_SHA1);
        assertEquals(EncryptedBackupCrypto.KDF_SHA1, sha1[5]);
        assertEquals(SECRET_PAYLOAD, EncryptedBackupCrypto.decryptText(sha1, PASS));
        assertTrue(EncryptedBackupCrypto.isEncrypted(enc));
    }

    @Test
    public void garbageAndLegacyDetection() throws Exception {
        assertFalse(EncryptedBackupCrypto.isEncrypted("not a backup".getBytes(StandardCharsets.UTF_8)));
        assertTrue(EncryptedBackupCrypto.looksLikeLegacyJson("  {\"profiles\":[]}".getBytes(StandardCharsets.UTF_8)));
        assertTrue(EncryptedBackupCrypto.looksLikeLegacyJson("\uFEFF[{}]".getBytes(StandardCharsets.UTF_8)));
        assertFalse(EncryptedBackupCrypto.looksLikeLegacyJson("plain text".getBytes(StandardCharsets.UTF_8)));
        try {
            EncryptedBackupCrypto.decrypt("not a backup".getBytes(StandardCharsets.UTF_8), PASS);
            fail("expected FormatException");
        } catch (EncryptedBackupCrypto.FormatException expected) {
        }
        // Truncated container
        byte[] enc = EncryptedBackupCrypto.encryptText("x", PASS);
        byte[] cut = Arrays.copyOf(enc, 20);
        try {
            EncryptedBackupCrypto.decrypt(cut, PASS);
            fail("expected FormatException for truncated container");
        } catch (EncryptedBackupCrypto.FormatException expected) {
        }
    }
}
