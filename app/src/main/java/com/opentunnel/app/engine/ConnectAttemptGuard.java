package com.opentunnel.app.engine;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Pure-Java generation guard for engine connect attempts (IKEv2 in particular).
 *
 * A new attempt gets a fresh generation; callbacks, state events and cleanup
 * belonging to an older generation must never fail, disconnect or otherwise
 * disturb the newer attempt. Also holds the pure decision logic for stale
 * strongSwan states: a DISCONNECTED that arrives before Charon was started,
 * or before a fresh CONNECTING was seen for this attempt, is the previous
 * attempt's leftovers — not a failure of this one. A DISCONNECTED after a
 * fresh CONNECTING gets a grace window (charon may still be negotiating /
 * the state service may flap) before it is treated as a failure.
 */
public final class ConnectAttemptGuard {

    public enum DisconnectedDecision {
        /** State belongs to a previous attempt / pre-start noise: ignore it. */
        IGNORE_STALE,
        /** Tunnel was up and went down. */
        TUNNEL_DOWN,
        /** Fresh CONNECTING was seen but not CONNECTED: wait out the grace window. */
        GRACE,
        /** Grace window expired and the state is still down: fail the attempt. */
        FAIL
    }

    /** Grace window after DISCONNECTED-after-CONNECTING before failing (ms). */
    public static final long DISCONNECTED_GRACE_MS = 8000L;

    private final AtomicLong generation = new AtomicLong(0L);

    /** Starts a new attempt and returns its generation (invalidates older ones). */
    public long begin() {
        return generation.incrementAndGet();
    }

    /** Invalidates the current generation (user disconnect / superseded attempt). */
    public long invalidate() {
        return generation.incrementAndGet();
    }

    public boolean isCurrent(long gen) {
        return gen > 0 && gen == generation.get();
    }

    public long current() {
        return generation.get();
    }

    /**
     * Decides what a DISCONNECTED/IDLE state means for this attempt.
     *
     * @param charonStarted      startForegroundService(Charon) has been issued for this attempt
     * @param sawFreshConnecting a CONNECTING state was seen after Charon was started
     * @param sawConnected       CONNECTED was seen for this attempt
     * @param graceElapsedMs     ms since the first DISCONNECTED of this grace window,
     *                           or -1 when no grace window is running yet
     */
    public static DisconnectedDecision onDisconnected(boolean charonStarted,
                                                      boolean sawFreshConnecting,
                                                      boolean sawConnected,
                                                      long graceElapsedMs) {
        if (sawConnected) return DisconnectedDecision.TUNNEL_DOWN;
        if (!charonStarted || !sawFreshConnecting) return DisconnectedDecision.IGNORE_STALE;
        if (graceElapsedMs >= DISCONNECTED_GRACE_MS) return DisconnectedDecision.FAIL;
        return DisconnectedDecision.GRACE;
    }

    /** True when a state must be ignored as stale for this attempt. */
    public static boolean isStaleState(String stateName, boolean charonStarted,
                                       boolean sawFreshConnecting) {
        if (stateName == null) return true;
        switch (stateName) {
            case "CONNECTED":
            case "PERMISSION_NOT_GRANTED":
                // A CONNECTED / permission verdict before we even started Charon
                // belongs to a previous attempt.
                return !charonStarted;
            case "DISCONNECTED":
            case "IDLE":
                return !charonStarted || !sawFreshConnecting;
            default:
                return false;
        }
    }
}
