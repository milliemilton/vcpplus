package com.opentunnel.app.data;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class ManualOrderTest {

    private static Profile p(String id, String name) {
        Profile pr = new Profile();
        pr.id = id;
        pr.name = name;
        return pr;
    }

    @Test
    public void reorderHelperPersistsNewSequenceAndOrderIndices() {
        List<Profile> list = new ArrayList<>(Arrays.asList(p("a", "A"), p("b", "B"), p("c", "C")));
        boolean changed = BatchOps.applyOrder(list, Arrays.asList("c", "a", "b"));
        assertTrue(changed);
        assertEquals("c", list.get(0).id);
        assertEquals("a", list.get(1).id);
        assertEquals("b", list.get(2).id);
        assertEquals(0, list.get(0).orderIndex);
        assertEquals(1, list.get(1).orderIndex);
        assertEquals(2, list.get(2).orderIndex);

        // Same order again -> no change reported
        assertFalse(BatchOps.applyOrder(list, Arrays.asList("c", "a", "b")));
    }

    @Test
    public void unknownAndMissingIdsAreAppendedSafely() {
        List<Profile> list = new ArrayList<>(Arrays.asList(p("a", "A"), p("b", "B"), p("c", "C")));
        boolean changed = BatchOps.applyOrder(list, Arrays.asList("c", "ghost", "a"));
        assertTrue(changed);
        assertEquals("c", list.get(0).id);
        assertEquals("a", list.get(1).id);
        assertEquals("b", list.get(2).id); // unmentioned keeps relative order at the end
        assertEquals(2, list.get(2).orderIndex);

        // Duplicate ids in the request are ignored
        List<Profile> list2 = new ArrayList<>(Arrays.asList(p("a", "A"), p("b", "B")));
        BatchOps.applyOrder(list2, Arrays.asList("b", "b", "a"));
        assertEquals(2, list2.size());
        assertEquals("b", list2.get(0).id);
    }

    @Test
    public void orderIndexRoundTripsInProfileJson() {
        Profile pr = p("x", "X");
        pr.orderIndex = 7;
        assertEquals(7, Profile.fromJson(pr.toJson()).orderIndex);
    }
}
