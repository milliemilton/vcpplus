package com.opentunnel.app.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.HashSet;
import java.util.Set;

public class AppIconManagerTest {

    @Test
    public void catalogHasFourIconsWithDefaultShieldPlus() {
        assertEquals(4, AppIconCatalog.COUNT);
        assertEquals(AppIconCatalog.ICON_SHIELD, AppIconCatalog.DEFAULT_ICON);
        assertEquals("Shield +", AppIconCatalog.label(AppIconCatalog.DEFAULT_ICON));
        assertEquals(AppIconCatalog.ICON_SHIELD, AppIconCatalog.indexOfId("shield"));
        assertEquals(AppIconCatalog.ICON_TUNNEL, AppIconCatalog.indexOfId("tunnel"));
        assertEquals(AppIconCatalog.ICON_LOCK, AppIconCatalog.indexOfId("lock"));
        assertEquals(AppIconCatalog.ICON_ROUTING, AppIconCatalog.indexOfId("routing"));
        assertEquals(4, AppIconCatalog.LABELS.length);
        assertEquals(4, AppIconCatalog.ALIASES.length);
        assertEquals(4, AppIconCatalog.IDS.length);
    }

    @Test
    public void labelsAndAliasesAreDistinctAndExactlyOneIsDefaultEnabledAlias() {
        Set<String> labels = new HashSet<>();
        Set<String> aliases = new HashSet<>();
        Set<String> classes = new HashSet<>();
        for (int i = 0; i < AppIconCatalog.COUNT; i++) {
            assertTrue(labels.add(AppIconCatalog.label(i)));
            assertTrue(aliases.add(AppIconCatalog.ALIASES[i]));
            assertTrue(classes.add(AppIconCatalog.aliasClassName("com.opentunnel.app", i)));
        }
        assertEquals(4, labels.size());
        assertEquals(4, aliases.size());
        assertEquals("com.opentunnel.app.LauncherShield", AppIconCatalog.aliasClassName("com.opentunnel.app", 0));
        assertEquals(".LauncherTunnel", AppIconCatalog.ALIASES[1]);
        assertEquals(".LauncherLock", AppIconCatalog.ALIASES[2]);
        assertEquals(".LauncherRouting", AppIconCatalog.ALIASES[3]);
        assertEquals(AppIconCatalog.DEFAULT_ICON, 0);
    }

    @Test
    public void everyIconMapsToDistinctValidResources() {
        Set<Integer> mono = new HashSet<>();
        Set<Integer> fg = new HashSet<>();
        Set<Integer> widget = new HashSet<>();
        for (int i = 0; i < AppIconCatalog.COUNT; i++) {
            int m = AppIconManager.monoIconResFor(i);
            int f = AppIconManager.foregroundIconResFor(i);
            int w = AppIconManager.widgetIconResFor(i);
            assertTrue("non-zero stat icon for " + i, m != 0);
            assertTrue("non-zero foreground icon for " + i, f != 0);
            assertTrue("non-zero widget icon for " + i, w != 0);
            assertTrue("unique stat icon for " + i, mono.add(m));
            assertTrue("unique foreground icon for " + i, fg.add(f));
            assertTrue("unique widget icon for " + i, widget.add(w));
            assertNotEquals(m, f);
        }
        assertEquals(4, mono.size());
        assertEquals(4, fg.size());
        assertEquals(4, widget.size());
    }

    @Test
    public void invalidIndexFallsBackToDefault() {
        assertEquals(AppIconManager.monoIconResFor(0), AppIconManager.monoIconResFor(-1));
        assertEquals(AppIconManager.monoIconResFor(0), AppIconManager.monoIconResFor(99));
        assertEquals(AppIconManager.foregroundIconResFor(0), AppIconManager.foregroundIconResFor(42));
        assertEquals("Shield +", AppIconCatalog.label(123));
    }
}
