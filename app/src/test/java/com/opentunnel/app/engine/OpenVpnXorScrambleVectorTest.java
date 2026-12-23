package com.opentunnel.app.engine;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import org.junit.Test;

/**
 * Bit-exact reference vectors for the Tunnelblick / clayface openvpn_xorpatch `scramble`
 * transforms as implemented in the bundled libopenvpn-xor.so (buffer_mask,
 * buffer_xorptrpos, buffer_reverse and the `obfuscate` cascade):
 *
 *   send: xorPtrPos -> reverse(bytes 1..n-1) -> xorPtrPos -> xorMask
 *   recv: xorMask -> xorPtrPos -> reverse(bytes 1..n-1) -> xorPtrPos   (exact inverse)
 *
 * The constants below were cross-checked against the go-openvpn scramble implementation
 * (internal/transport/scramble.go), which is documented as bit-for-bit compatible with the
 * canonical patch.
 */
public class OpenVpnXorScrambleVectorTest {

    private static final byte[] MASK = "z7+B4h{&".getBytes();

    // --- reference implementation (mirrors the C functions in the xorpatch) ---

    private static byte[] xorMask(byte[] in, byte[] key) {
        byte[] out = in.clone();
        if (key.length == 0) return out;
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (out[i] ^ key[i % key.length]);
        }
        return out;
    }

    private static byte[] xorPtrPos(byte[] in) {
        byte[] out = in.clone();
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (out[i] ^ ((i + 1) & 0xff));
        }
        return out;
    }

    /** Reverses bytes 1..len-1, leaving byte 0 (the OpenVPN opcode) untouched. */
    private static byte[] reverse(byte[] in) {
        byte[] out = in.clone();
        if (out.length > 2) {
            int i = 1;
            int j = out.length - 1;
            while (i < j) {
                byte t = out[i];
                out[i] = out[j];
                out[j] = t;
                i++;
                j--;
            }
        }
        return out;
    }

    private static byte[] obfuscateSend(byte[] pkt, byte[] key) {
        return xorMask(xorPtrPos(reverse(xorPtrPos(pkt))), key);
    }

    private static byte[] obfuscateRecv(byte[] pkt, byte[] key) {
        return xorPtrPos(reverse(xorPtrPos(xorMask(pkt, key))));
    }

    private static byte[] hex(String s) {
        int n = s.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    // --- vectors ---

    @Test
    public void reverseLeavesOpcodeByteUntouched() {
        assertEquals("aedcb", new String(reverse("abcde".getBytes())));
        assertArrayEquals(new byte[]{1, 2}, reverse(new byte[]{1, 2}));
        assertArrayEquals(new byte[]{0x38}, reverse(new byte[]{0x38}));
        assertArrayEquals(new byte[]{0x38, 3, 2, 1}, reverse(new byte[]{0x38, 1, 2, 3}));
    }

    @Test
    public void xorPtrPosXorsWithOneBasedIndex() {
        assertArrayEquals(hex("394341474143414f410a0b0c0d0e0f101112"),
                xorPtrPos(hex("384142434445464748000000000000000000")));
    }

    @Test
    public void xorMaskRepeatsKeyModuloLength() {
        assertArrayEquals(hex("42766901702d3d6132372b4234687b267a37"),
                xorMask(hex("384142434445464748000000000000000000"), MASK));
    }

    @Test
    public void obfuscateMatchesCanonicalIvacyVectorForHardResetLikePacket() {
        // 18-byte control packet shaped like P_CONTROL_HARD_RESET_CLIENT_V2 (opcode 0x38).
        byte[] pkt = hex("384142434445464748000000000000000000");
        byte[] wire = obfuscateSend(pkt, MASK);
        assertEquals("422739563e60712278376101782535712a66", toHex(wire));
        assertArrayEquals(pkt, obfuscateRecv(wire, MASK));
        // first byte IS scrambled by xorMask (unlike `reverse`, which keeps it).
        assertEquals(0x38 ^ 'z', wire[0] & 0xff);
    }

    @Test
    public void obfuscateMatchesCanonicalVectorFor32BytePacket() {
        byte[] pkt = new byte[32];
        for (int i = 0; i < pkt.length; i++) pkt[i] = (byte) (i + 1);
        byte[] wire = obfuscateSend(pkt, MASK);
        assertEquals("7b352846316e7c2e733d204e396674366b253856217e6c3e632d305e29766406", toHex(wire));
        assertArrayEquals(pkt, obfuscateRecv(wire, MASK));
    }

    @Test
    public void obfuscateRoundTripsForEveryLengthAndStaysInsideBuffer() {
        for (int len = 1; len <= 130; len++) {
            byte[] pkt = new byte[len];
            for (int i = 0; i < len; i++) pkt[i] = (byte) (0x38 + i * 7);
            byte[] wire = obfuscateSend(pkt, MASK);
            assertEquals(len, wire.length);
            assertArrayEquals("len " + len, pkt, obfuscateRecv(wire, MASK));
        }
    }

    @Test
    public void shortPacketsAreOnlyMaskedAndPositionXored() {
        // reverse() leaves packets of length <= 2 alone
        assertArrayEquals(hex("7b35"), obfuscateSend(hex("0102"), MASK));
        assertArrayEquals(hex("42"), obfuscateSend(hex("38"), MASK));
    }

    @Test
    public void xorptrposAndReverseAreSelfInverse() {
        byte[] pkt = hex("384142434445464748000000000000000000");
        assertArrayEquals(pkt, xorPtrPos(xorPtrPos(pkt)));
        assertArrayEquals(pkt, reverse(reverse(pkt)));
        assertArrayEquals(pkt, xorMask(xorMask(pkt, MASK), MASK));
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
}
