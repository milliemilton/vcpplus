package com.opentunnel.app.engine;

/**
 * Parser for libv2ray's queryAllOutboundTrafficStats() payload.
 *
 * Format (from AndroidLibXrayLite): "tag,direction,value;tag,direction,value;"
 * where direction is "uplink" or "downlink". The Go side resets the counters on each call,
 * so values are deltas since the previous poll.
 */
public final class XrayStats {

    private XrayStats() {
    }

    /**
     * Sums all outbound counters into {rxBytes, txBytes}.
     * downlink -> receive (download), uplink -> transmit (upload).
     */
    public static long[] parse(String payload) {
        long rx = 0;
        long tx = 0;
        if (payload == null || payload.isEmpty()) return new long[]{0, 0};
        for (String entry : payload.split(";")) {
            if (entry == null || entry.trim().isEmpty()) continue;
            String[] parts = entry.split(",", 3);
            if (parts.length != 3) continue;
            String dir = parts[1].trim().toLowerCase();
            long value;
            try {
                value = Long.parseLong(parts[2].trim());
            } catch (NumberFormatException e) {
                continue;
            }
            if (value <= 0) continue;
            if ("uplink".equals(dir)) {
                tx += value;
            } else if ("downlink".equals(dir)) {
                rx += value;
            } else {
                // Unknown direction: count toward both totals conservatively? Ignore to stay accurate.
            }
        }
        return new long[]{rx, tx};
    }
}
