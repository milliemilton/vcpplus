package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class TrafficStatsSamplerTest {

    @Test
    public void firstSampleEstablishesBaselineOnly() {
        long[] d = TrafficStatsSampler.delta(0, 0, 1000, 2000, false);
        assertEquals(0, d[0]);
        assertEquals(0, d[1]);
    }

    @Test
    public void computesDeltasBetweenReadings() {
        long[] d = TrafficStatsSampler.delta(1000, 2000, 1500, 2650, true);
        assertEquals(500, d[0]);
        assertEquals(650, d[1]);
    }

    @Test
    public void unsupportedCountersReturnZero() {
        assertFalse(TrafficStatsSampler.isValidTotal(-1, 100));
        assertFalse(TrafficStatsSampler.isValidTotal(100, -1));
        assertTrue(TrafficStatsSampler.isValidTotal(0, 0));
        long[] d = TrafficStatsSampler.delta(1000, 2000, -1, 2500, true);
        assertEquals(0, d[0]);
        assertEquals(0, d[1]);
    }

    @Test
    public void negativeResetReturnsZeroInsteadOfHugeDelta() {
        long[] d = TrafficStatsSampler.delta(100000, 200000, 500, 1500, true);
        assertEquals(0, d[0]);
        assertEquals(0, d[1]);
    }
}
