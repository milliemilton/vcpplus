package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

public class Ikev2CrashLogTest {

    @Test
    public void redactHidesPasswordSecretTokenAndKeys() {
        assertEquals("auth password=<redacted>", Ikev2CrashLog.redact("auth password=hunter2"));
        assertEquals("presharedkey=<redacted>", Ikev2CrashLog.redact("preSharedKey=abc="));
        assertEquals("plain values here", Ikev2CrashLog.redact("plain values here"));
        assertEquals("plain stack frame", Ikev2CrashLog.redact("plain stack frame"));
    }

    @Test
    public void formatCrashIncludesThreadExceptionAndStackTrace() {
        String text = Ikev2CrashLog.formatCrash(Thread.currentThread(), new IllegalStateException("boom"));
        assertTrue(text.contains("=== ikev2 crash "));
        assertTrue(text.contains("thread: " + Thread.currentThread().getName()));
        assertTrue(text.contains("IllegalStateException: boom"));
        assertTrue(text.contains("at com.opentunnel.app.engine.Ikev2CrashLogTest"));
    }

    @Test
    public void tailReadsLastLinesRedacted() throws Exception {
        File f = File.createTempFile("ikev2-crash-test", ".txt");
        try {
            try (FileOutputStream out = new FileOutputStream(f)) {
                out.write("line1\nline2\npassword=secretvalue\n".getBytes(StandardCharsets.UTF_8));
            }
            String tail = Ikev2CrashLog.tail(f, 2);
            assertTrue(tail, tail.contains("line2"));
            assertTrue(tail, tail.contains("password=<redacted>"));
            assertFalse(tail, tail.contains("secretvalue"));
            assertFalse(tail, tail.contains("line1"));
        } finally {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    @Test
    public void exitReasonNames() {
        assertEquals("REASON_CRASH", Ikev2CrashLog.reasonName(4));
        assertEquals("REASON_CRASH_NATIVE", Ikev2CrashLog.reasonName(5));
        assertEquals("REASON_ANR", Ikev2CrashLog.reasonName(6));
    }
}
