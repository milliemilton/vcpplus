package com.opentunnel.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class CountryFlagTest {

    @Test
    public void extractsUppercaseIsoCodesWithBoundaries() {
        assertEquals("DE", CountryFlag.extractCode("DE Berlin"));
        assertEquals("NL", CountryFlag.extractCode("[NL] Fast"));
        assertEquals("FR", CountryFlag.extractCode("FR_Paris"));
        assertEquals("US", CountryFlag.extractCode("US-01"));
        assertEquals("IR", CountryFlag.extractCode("IR Tehran"));
        assertEquals("JP", CountryFlag.extractCode("Tokyo (JP)"));
        assertEquals("GB", CountryFlag.extractCode("GB London"));
        assertEquals("SG", CountryFlag.extractCode("Node/SG/fast"));
        assertEquals("CA", CountryFlag.extractCode("CA | Toronto"));
        assertEquals("TR", CountryFlag.extractCode("TR.Istanbul"));
        assertEquals("FI", CountryFlag.extractCode("🏁 FI node 1"));
    }

    @Test
    public void ukIsMappedToGb() {
        assertEquals("GB", CountryFlag.extractCode("UK London"));
        assertEquals(CountryFlag.flagEmoji("GB"), CountryFlag.flagEmoji("UK"));
        assertEquals(CountryFlag.flagEmoji("GB"), CountryFlag.flagForName("UK-1"));
    }

    @Test
    public void lowercaseOnlyMatchesWithExplicitNumericAffix() {
        assertEquals("US", CountryFlag.extractCode("us-01"));
        assertEquals("DE", CountryFlag.extractCode("de_2"));
        assertEquals("FR", CountryFlag.extractCode("01-fr"));
        // Plain lowercase English words that happen to be ISO codes are rejected.
        assertNull(CountryFlag.extractCode("in my server"));
        assertNull(CountryFlag.extractCode("no way"));
        assertNull(CountryFlag.extractCode("this is it"));
        assertNull(CountryFlag.extractCode("at home"));
        assertNull(CountryFlag.extractCode("me too"));
        assertNull(CountryFlag.extractCode("my node"));
        assertNull(CountryFlag.extractCode("us server"));
        assertNull(CountryFlag.extractCode("id number"));
        assertNull(CountryFlag.extractCode("tv box"));
        assertNull(CountryFlag.extractCode("am server"));
        // Lowercase non-ambiguous codes now match too (0.5.2): "de node" -> DE.
        assertEquals("DE", CountryFlag.extractCode("de node"));
        assertNull(CountryFlag.extractCode("to work"));
        assertNull(CountryFlag.extractCode("or die"));
        assertNull(CountryFlag.extractCode("ok go"));
        assertNull(CountryFlag.extractCode("up"));
    }

    @Test
    public void rejectsNonIsoMixedCaseAndDigitAdjacency() {
        assertNull(CountryFlag.extractCode("Fast Server"));     // "Fa" is not ISO
        assertNull(CountryFlag.extractCode("My Server"));       // title case rejected
        assertNull(CountryFlag.extractCode("Us server"));       // mixed case rejected
        assertNull(CountryFlag.extractCode("dE node"));         // mixed case rejected
        // 0.5.2: letter-digit boundary is a common VPN naming convention and now matches
        assertEquals("DE", CountryFlag.extractCode("DE1 node"));
        assertEquals("US", CountryFlag.extractCode("US01"));
        assertNull(CountryFlag.extractCode("ZZ node"));         // not an ISO code
        assertNull(CountryFlag.extractCode("ON switch"));       // ON is not ISO
        assertNull(CountryFlag.extractCode(""));
        assertNull(CountryFlag.extractCode(null));
    }

    @Test
    public void flagEmojiConversion() {
        String de = new String(Character.toChars(0x1F1E9)) + new String(Character.toChars(0x1F1EA));
        assertEquals(de, CountryFlag.flagEmoji("DE"));
        assertEquals(de, CountryFlag.flagEmoji("de"));
        assertEquals("", CountryFlag.flagEmoji("ZZZ"));
        assertEquals("", CountryFlag.flagEmoji(null));
        assertTrue(CountryFlag.isKnownCode("NL"));
        assertTrue(CountryFlag.isKnownCode("uk"));
        assertFalse(CountryFlag.isKnownCode("ZZ"));
    }

    @Test
    public void withFlagNeverMutatesInput() {
        String name = "DE Berlin";
        assertEquals(CountryFlag.flagEmoji("DE") + " " + name, CountryFlag.withFlag(name));
        assertEquals("Plain server", CountryFlag.withFlag("Plain server"));
        assertEquals("", CountryFlag.withFlag(null));
    }
}
