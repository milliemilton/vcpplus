package com.opentunnel.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** 0.5.2 CountryFlag expansion: full country names + case-insensitive 2-letter codes. */
public class CountryFlagNamesTest {

    @Test
    public void fullCountryNamesCaseInsensitiveLongestMatchFirst() {
        assertEquals("DE", CountryFlag.extractCode("germany"));
        assertEquals("DE", CountryFlag.extractCode("Germany-Fast"));
        assertEquals("DE", CountryFlag.extractCode("frankfurt germany 1"));
        assertEquals("NL", CountryFlag.extractCode("netherlands"));
        assertEquals("NL", CountryFlag.extractCode("holland"));
        assertEquals("IR", CountryFlag.extractCode("iran"));
        assertEquals("GB", CountryFlag.extractCode("united kingdom"));
        assertEquals("GB", CountryFlag.extractCode("United-Kingdom 01"));
        assertEquals("GB", CountryFlag.extractCode("uk"));
        assertEquals("US", CountryFlag.extractCode("united states"));
        assertEquals("US", CountryFlag.extractCode("usa"));
        assertEquals("KR", CountryFlag.extractCode("south korea"));
        assertEquals("KR", CountryFlag.extractCode("korea"));
        assertEquals("HK", CountryFlag.extractCode("hong kong"));
        assertEquals("CZ", CountryFlag.extractCode("czech republic"));
        assertEquals("CZ", CountryFlag.extractCode("czechia"));
        assertEquals("NZ", CountryFlag.extractCode("new zealand"));
        assertEquals("SA", CountryFlag.extractCode("saudi arabia"));
        assertEquals("ZA", CountryFlag.extractCode("south africa"));
        assertEquals("AE", CountryFlag.extractCode("dubai"));
        assertEquals("TR", CountryFlag.extractCode("turkiye"));
        assertEquals("CH", CountryFlag.extractCode("swiss"));
        assertEquals("FR", CountryFlag.extractCode("france"));
        assertEquals("JP", CountryFlag.extractCode("japan"));
        assertEquals("SG", CountryFlag.extractCode("singapore"));
        assertEquals("FI", CountryFlag.extractCode("finland"));
        assertEquals("CA", CountryFlag.extractCode("canada"));
        assertEquals("AU", CountryFlag.extractCode("australia"));
        assertEquals("IN", CountryFlag.extractCode("india"));
    }

    @Test
    public void twoLetterCodesCaseInsensitive() {
        assertEquals("DE", CountryFlag.extractCode("de"));
        assertEquals("DE", CountryFlag.extractCode("DE"));
        assertEquals("DE", CountryFlag.extractCode("de1"));
        assertEquals("DE", CountryFlag.extractCode("DE1"));
        assertEquals("DE", CountryFlag.extractCode("DE-01"));
        assertEquals("DE", CountryFlag.extractCode("de berlin"));
        assertEquals("DE", CountryFlag.extractCode("berlin de"));
        assertEquals("DE", CountryFlag.extractCode("[de]"));
        assertEquals("NL", CountryFlag.extractCode("nl3"));
        assertEquals("FR", CountryFlag.extractCode("fr01"));
        assertEquals("FR", CountryFlag.extractCode("01-fr"));
        assertEquals("US", CountryFlag.extractCode("US"));
        assertEquals("US", CountryFlag.extractCode("us-01"));
        assertEquals("US", CountryFlag.extractCode("us1"));
        assertEquals("GB", CountryFlag.extractCode("uk"));
        assertEquals("GB", CountryFlag.extractCode("UK-1"));
        assertEquals("IT", CountryFlag.extractCode("IT"));
        assertEquals("NO", CountryFlag.extractCode("NO"));
        assertEquals("TR", CountryFlag.extractCode("tr-istanbul"));
        assertEquals("SE", CountryFlag.extractCode("se"));
        assertEquals("CH", CountryFlag.extractCode("ch-01"));
    }

    @Test
    public void ambiguousLowercaseWordsDoNotFalseMatch() {
        assertNull(CountryFlag.extractCode("login"));
        assertNull(CountryFlag.extractCode("my server"));
        assertNull(CountryFlag.extractCode("at home"));
        assertNull(CountryFlag.extractCode("no pass"));
        assertNull(CountryFlag.extractCode("fast vpn"));
        assertNull(CountryFlag.extractCode("us server"));
        assertNull(CountryFlag.extractCode("in the box"));
        assertNull(CountryFlag.extractCode("on my way"));
        assertNull(CountryFlag.extractCode("it is up"));
        assertNull(CountryFlag.extractCode("go to work"));
        assertNull(CountryFlag.extractCode("so be it"));
        assertNull(CountryFlag.extractCode("am pm"));
        assertNull(CountryFlag.extractCode("id number"));
        assertNull(CountryFlag.extractCode("do or die"));
        assertNull(CountryFlag.extractCode("node"));
    }

    @Test
    public void flagEmojiForNamesAndCodes() {
        assertEquals(CountryFlag.flagEmoji("DE"), CountryFlag.flagForName("germany"));
        assertEquals(CountryFlag.flagEmoji("GB"), CountryFlag.flagForName("united kingdom"));
        assertEquals(CountryFlag.flagEmoji("DE"), CountryFlag.flagForName("de berlin"));
        assertTrue(CountryFlag.withFlag("Germany-Fast").startsWith(CountryFlag.flagEmoji("DE")));
    }
}
