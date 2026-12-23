package com.opentunnel.app.data;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypted backup format ".vcpbak" (AES-256-GCM + PBKDF2). Pure Java javax.crypto, no
 * third-party dependencies, unit-tested on the JVM.
 *
 * Binary layout (big-endian integers):
 * <pre>
 *   offset  size  field
 *   0       4     magic "VCPB" (ASCII)
 *   4       1     format version (0x01)
 *   5       1     KDF id: 0x01 = PBKDF2WithHmacSHA256 (API 26+), 0x02 = PBKDF2WithHmacSHA1 (API 24-25 fallback)
 *   6       4     PBKDF2 iteration count (default 200000)
 *   10      16    random salt
 *   26      12    random GCM IV / nonce
 *   38      ...   ciphertext followed by the 16-byte GCM authentication tag
 * </pre>
 *
 * The first 38 bytes (the whole header) are passed as GCM AAD, so tampering with header
 * metadata (version, KDF id, iterations, salt or IV) fails authentication.
 */
public final class EncryptedBackupCrypto {

    public static final byte[] MAGIC = {'V', 'C', 'P', 'B'};
    public static final String MAGIC_STRING = "VCPB";
    public static final int VERSION = 1;
    public static final byte KDF_SHA256 = 1;
    public static final byte KDF_SHA1 = 2;
    public static final int DEFAULT_ITERATIONS = 200000;
    public static final int SALT_BYTES = 16;
    public static final int IV_BYTES = 12;
    public static final int KEY_BITS = 256;
    public static final int TAG_BITS = 128;
    public static final int HEADER_BYTES = 4 + 1 + 1 + 4 + SALT_BYTES + IV_BYTES; // 38
    public static final int TAG_BYTES = TAG_BITS / 8; // 16
    public static final String FILE_EXTENSION = ".vcpbak";
    public static final String MIME_TYPE = "application/octet-stream";

    private static final int MAX_ITERATIONS = 2000000;
    private static final SecureRandom RANDOM = new SecureRandom();

    private EncryptedBackupCrypto() {
    }

    /** Thrown when decryption fails authentication: wrong passphrase or corrupted ciphertext. */
    public static final class AuthException extends Exception {
        public AuthException(String message) {
            super(message);
        }
    }

    /** Thrown when the bytes are not a well-formed .vcpbak container. */
    public static final class FormatException extends Exception {
        public FormatException(String message) {
            super(message);
        }
    }

    /** True when the data starts with the "VCPB" magic header. */
    public static boolean isEncrypted(byte[] data) {
        if (data == null || data.length < MAGIC.length) return false;
        for (int i = 0; i < MAGIC.length; i++) {
            if (data[i] != MAGIC[i]) return false;
        }
        return true;
    }

    /** True when the bytes look like a legacy unencrypted JSON backup (optional BOM/whitespace + '{' or '['). */
    public static boolean looksLikeLegacyJson(byte[] data) {
        if (data == null) return false;
        int i = 0;
        // Skip UTF-8 BOM
        if (data.length >= 3 && (data[0] & 0xFF) == 0xEF && (data[1] & 0xFF) == 0xBB && (data[2] & 0xFF) == 0xBF) {
            i = 3;
        }
        while (i < data.length) {
            int b = data[i] & 0xFF;
            if (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
                i++;
            } else {
                return b == '{' || b == '[';
            }
        }
        return false;
    }

    /** Encrypts plaintext with the default 200000 PBKDF2 iterations. */
    public static byte[] encrypt(byte[] plaintext, char[] passphrase) throws Exception {
        return encrypt(plaintext, passphrase, DEFAULT_ITERATIONS, null);
    }

    /**
     * Encrypts plaintext to the .vcpbak binary container.
     *
     * @param forcedKdf optional KDF id override (KDF_SHA1 for tests / legacy devices); null = auto
     */
    public static byte[] encrypt(byte[] plaintext, char[] passphrase, int iterations, Byte forcedKdf) throws Exception {
        if (plaintext == null) plaintext = new byte[0];
        if (passphrase == null || passphrase.length == 0) {
            throw new IllegalArgumentException("Passphrase is required");
        }
        if (iterations <= 0 || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException("Invalid iteration count");
        }
        byte kdfId = forcedKdf != null ? forcedKdf : selectKdf();
        byte[] salt = new byte[SALT_BYTES];
        byte[] iv = new byte[IV_BYTES];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(iv);

        ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES);
        header.put(MAGIC);
        header.put((byte) VERSION);
        header.put(kdfId);
        header.putInt(iterations);
        header.put(salt);
        header.put(iv);
        byte[] headerBytes = header.array();

        SecretKey key = deriveKey(passphrase, salt, iterations, kdfId);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
        cipher.updateAAD(headerBytes);
        byte[] ciphertext = cipher.doFinal(plaintext);

        byte[] out = new byte[HEADER_BYTES + ciphertext.length];
        System.arraycopy(headerBytes, 0, out, 0, HEADER_BYTES);
        System.arraycopy(ciphertext, 0, out, HEADER_BYTES, ciphertext.length);
        return out;
    }

    /** Decrypts a .vcpbak container back to the original plaintext bytes. */
    public static byte[] decrypt(byte[] data, char[] passphrase) throws Exception {
        if (passphrase == null || passphrase.length == 0) {
            throw new AuthException("Wrong passphrase or corrupted backup.");
        }
        if (data == null || data.length < MAGIC.length || !isEncrypted(data)) {
            throw new FormatException("Unrecognized backup file.");
        }
        if (data.length < HEADER_BYTES + TAG_BYTES) {
            throw new FormatException("Truncated or corrupted backup file.");
        }
        ByteBuffer buf = ByteBuffer.wrap(data, 0, HEADER_BYTES);
        byte[] magic = new byte[4];
        buf.get(magic);
        int version = buf.get() & 0xFF;
        byte kdfId = buf.get();
        int iterations = buf.getInt();
        byte[] salt = new byte[SALT_BYTES];
        buf.get(salt);
        byte[] iv = new byte[IV_BYTES];
        buf.get(iv);

        if (version != VERSION) {
            throw new FormatException("Unsupported backup version: " + version);
        }
        if (kdfId != KDF_SHA256 && kdfId != KDF_SHA1) {
            throw new FormatException("Unsupported backup KDF id: " + kdfId);
        }
        if (iterations <= 0 || iterations > MAX_ITERATIONS) {
            throw new FormatException("Invalid backup iteration count.");
        }

        byte[] headerBytes = Arrays.copyOfRange(data, 0, HEADER_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(data, HEADER_BYTES, data.length);

        try {
            SecretKey key = deriveKey(passphrase, salt, iterations, kdfId);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(headerBytes);
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new AuthException("Wrong passphrase or corrupted backup.");
        }
    }

    /** Convenience: encrypt UTF-8 text. */
    public static byte[] encryptText(String plaintext, char[] passphrase) throws Exception {
        return encrypt(plaintext == null ? new byte[0] : plaintext.getBytes(StandardCharsets.UTF_8), passphrase);
    }

    /** Convenience: decrypt to UTF-8 text. */
    public static String decryptText(byte[] data, char[] passphrase) throws Exception {
        return new String(decrypt(data, passphrase), StandardCharsets.UTF_8);
    }

    private static byte selectKdf() {
        try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return KDF_SHA256;
        } catch (Exception e) {
            // Android API 24-25: PBKDF2WithHmacSHA256 is not available; PBKDF2WithHmacSHA1 is.
            return KDF_SHA1;
        }
    }

    private static SecretKey deriveKey(char[] passphrase, byte[] salt, int iterations, byte kdfId)
            throws GeneralSecurityException {
        String algorithm = kdfId == KDF_SHA1 ? "PBKDF2WithHmacSHA1" : "PBKDF2WithHmacSHA256";
        KeySpec spec = new PBEKeySpec(passphrase, salt, iterations, KEY_BITS);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(algorithm);
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        return new SecretKeySpec(keyBytes, "AES");
    }
}
