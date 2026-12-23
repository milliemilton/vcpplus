package com.opentunnel.app.engine;

/**
 * Pure helper for converting whole-UID TrafficStats counters (android.net.TrafficStats
 * getUidRxBytes / getUidTxBytes) into per-tick byte deltas for the OpenVPN / IKEv2 / SSTP
 * traffic graphs. Guards against UNSUPPORTED (-1) and counter resets.
 */
public final class TrafficStatsSampler {

    /** android.net.TrafficStats.UNSUPPORTED */
    public static final long UNSUPPORTED = -1L;

    private TrafficStatsSampler() {
    }

    public static boolean isValidTotal(long rx, long tx) {
        return rx >= 0 && tx >= 0;
    }

    /**
     * Computes the {rx, tx} byte delta between two UID counter readings.
     * The first reading only establishes the baseline (returns {0,0}). Unsupported (-1) or
     * negative-reset readings return {0,0} rather than a huge bogus value.
     */
    public static long[] delta(long prevRx, long prevTx, long curRx, long curTx, boolean havePrev) {
        if (!isValidTotal(curRx, curTx)) return new long[]{0, 0};
        if (!havePrev) return new long[]{0, 0};
        if (curRx < prevRx || curTx < prevTx) return new long[]{0, 0};
        return new long[]{curRx - prevRx, curTx - prevTx};
    }
}
