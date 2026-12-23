package com.opentunnel.app.engine;

/**
 * Callback from a native protocol engine (OpenVPN / IKEv2 / SSTP) back into VpnManager.
 * Always invoked on the main thread.
 */
public interface EngineCallback {
    void onConnected();

    void onDisconnected(String message);

    void onError(String message);

    /** Optional informational line forwarded to the per-profile log. */
    default void onLog(String message) {
    }

    /** Proxy mode: local SOCKS5/HTTP bridge is listening (urls may be null). */
    default void onProxyReady(String socksUrl, String httpUrl) {
    }
}
