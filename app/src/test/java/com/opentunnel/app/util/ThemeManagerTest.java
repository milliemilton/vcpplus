package com.opentunnel.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class ThemeManagerTest {

    @Test
    public void fiveModesWithLabels() {
        assertEquals(5, ThemeManager.MODES.length);
        assertEquals(5, ThemeManager.LABELS.length);
        assertEquals("DEFAULT", ThemeManager.MODES[0]);
        assertEquals("LIGHT", ThemeManager.MODES[1]);
        assertEquals("GRAY", ThemeManager.MODES[2]);
        assertEquals("DARK", ThemeManager.MODES[3]);
        assertEquals("AMOLED", ThemeManager.MODES[4]);

        assertEquals("System default", ThemeManager.labelFor("DEFAULT"));
        assertEquals("Light", ThemeManager.labelFor("light"));
        assertEquals("Gray (classic)", ThemeManager.labelFor("gray"));
        assertEquals("Dark", ThemeManager.labelFor("DARK"));
        assertEquals("AMOLED", ThemeManager.labelFor("amoled"));
        assertEquals("System default", ThemeManager.labelFor("unknown"));
    }

    @Test
    public void normalisationAndIndex() {
        for (int i = 0; i < ThemeManager.MODES.length; i++) {
            assertEquals(i, ThemeManager.indexOf(ThemeManager.MODES[i]));
            assertEquals(ThemeManager.MODES[i], ThemeManager.normalize(ThemeManager.MODES[i].toLowerCase()));
        }
        assertEquals("DEFAULT", ThemeManager.normalize(null));
        assertEquals("DEFAULT", ThemeManager.normalize("system"));
        assertEquals("DEFAULT", ThemeManager.normalize("auto"));
        assertEquals("GRAY", ThemeManager.normalize("grey"));
        assertEquals("GRAY", ThemeManager.normalize("classic"));
        assertEquals("AMOLED", ThemeManager.normalize("black"));
        assertEquals("DARK", ThemeManager.normalize("slate"));
        assertEquals("DEFAULT", ThemeManager.normalize("bogus"));
    }

    @Test
    public void defaultFollowsSystemNight() {
        assertEquals("LIGHT", ThemeManager.resolveConcrete("DEFAULT", false));
        assertEquals("DARK", ThemeManager.resolveConcrete("DEFAULT", true));
        assertEquals("LIGHT", ThemeManager.resolveConcrete("LIGHT", true));
        assertEquals("GRAY", ThemeManager.resolveConcrete("GRAY", false));
        assertEquals("DARK", ThemeManager.resolveConcrete("DARK", false));
        assertEquals("AMOLED", ThemeManager.resolveConcrete("AMOLED", false));
    }

    @Test
    public void lightDetection() {
        assertTrue(ThemeManager.isLightConcrete("LIGHT"));
        assertFalse(ThemeManager.isLightConcrete("DARK"));
        assertFalse(ThemeManager.isLightConcrete("GRAY"));
        assertFalse(ThemeManager.isLightConcrete("AMOLED"));
    }

    @Test
    public void persistenceKeyAndGlobalSettingsRoundTrip() {
        assertEquals("theme_mode", Prefs.KEY_THEME_MODE);
        com.opentunnel.app.model.GlobalSettings s = new com.opentunnel.app.model.GlobalSettings();
        assertEquals("DEFAULT", s.themeMode);
        s.themeMode = "AMOLED";
        assertEquals("AMOLED", com.opentunnel.app.model.GlobalSettings.fromJson(s.toJson()).themeMode);
        s.themeMode = "gray";
        assertEquals("GRAY", com.opentunnel.app.model.GlobalSettings.fromJson(s.toJson()).themeMode);
        s.themeMode = "nope";
        assertEquals("DEFAULT", com.opentunnel.app.model.GlobalSettings.fromJson(s.toJson()).themeMode);
    }

    @Test
    public void themeResourcePerConcretePalette() {
        assertEquals(com.opentunnel.app.R.style.Theme_OpenTunnel_Light, ThemeManager.themeResFor("LIGHT"));
        assertEquals(com.opentunnel.app.R.style.Theme_OpenTunnel_Gray, ThemeManager.themeResFor("GRAY"));
        assertEquals(com.opentunnel.app.R.style.Theme_OpenTunnel_Amoled, ThemeManager.themeResFor("AMOLED"));
        assertEquals(com.opentunnel.app.R.style.Theme_OpenTunnel, ThemeManager.themeResFor("DARK"));
    }
}
