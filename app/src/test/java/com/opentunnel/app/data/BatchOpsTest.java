package com.opentunnel.app.data;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class BatchOpsTest {

    private static Profile profile(String id, Profile.Protocol proto, String group) {
        Profile p = new Profile();
        p.id = id;
        p.name = id;
        p.protocol = proto;
        p.group = group;
        p.username = proto == Profile.Protocol.OPENVPN ? "old-user" : "keep-user";
        p.password = proto == Profile.Protocol.OPENVPN ? "old-pass" : "keep-pass";
        return p;
    }

    @Test
    public void applyGroupUpdatesOnlySelectedAndTrims() {
        List<Profile> list = Arrays.asList(
                profile("a", Profile.Protocol.XRAY, "g1"),
                profile("b", Profile.Protocol.OPENVPN, "g1"),
                profile("c", Profile.Protocol.WIREGUARD, "g2"));
        int n = BatchOps.applyGroup(list, Arrays.asList("a", "b"), "  New Group  ");
        assertEquals(2, n);
        assertEquals("New Group", list.get(0).group);
        assertEquals("New Group", list.get(1).group);
        assertEquals("g2", list.get(2).group);
    }

    @Test
    public void applyGroupWithEmptyClearsGroup() {
        List<Profile> list = new ArrayList<>();
        list.add(profile("a", Profile.Protocol.XRAY, "old"));
        assertEquals(1, BatchOps.applyGroup(list, Arrays.asList("a"), "   "));
        assertEquals("", list.get(0).group);
    }

    @Test
    public void batchCredentialsTouchOnlySelectedOpenVpn() {
        List<Profile> list = Arrays.asList(
                profile("ovpn1", Profile.Protocol.OPENVPN, "g"),
                profile("ovpn2", Profile.Protocol.OPENVPN, "g"),
                profile("xray", Profile.Protocol.XRAY, "g"),
                profile("wg", Profile.Protocol.WIREGUARD, "g"));

        // Mixed selection: 2 OpenVPN + 1 Xray selected, wg not selected
        List<String> ids = Arrays.asList("ovpn1", "ovpn2", "xray");
        List<Profile> targets = BatchOps.openVpnProfiles(list, ids);
        assertEquals(2, targets.size());

        int n = BatchOps.applyOpenVpnCredentials(list, ids, "  alice  ", "s3cret");
        assertEquals(2, n);
        assertEquals("alice", list.get(0).username);
        assertEquals("s3cret", list.get(0).password);
        assertEquals("alice", list.get(1).username);
        assertEquals("s3cret", list.get(1).password);
        // Non-OpenVPN selected profile untouched
        assertEquals("keep-user", list.get(2).username);
        assertEquals("keep-pass", list.get(2).password);
        // Unselected profile untouched
        assertEquals("keep-user", list.get(3).username);
        assertEquals("keep-pass", list.get(3).password);
    }

    @Test
    public void batchCredentialsWithNoOpenVpnUpdatesNothing() {
        List<Profile> list = new ArrayList<>();
        list.add(profile("xray", Profile.Protocol.XRAY, "g"));
        assertEquals(0, BatchOps.openVpnProfiles(list, Arrays.asList("xray")).size());
        assertEquals(0, BatchOps.applyOpenVpnCredentials(list, Arrays.asList("xray"), "u", "p"));
        assertEquals("keep-user", list.get(0).username);
    }

    @Test
    public void removeSelectedDeletesOnlySelectedIds() {
        List<Profile> list = new ArrayList<>();
        list.add(profile("a", Profile.Protocol.XRAY, ""));
        list.add(profile("b", Profile.Protocol.XRAY, ""));
        list.add(profile("c", Profile.Protocol.XRAY, ""));
        int removed = BatchOps.removeSelected(list, Arrays.asList("a", "c", "missing"));
        assertEquals(2, removed);
        assertEquals(1, list.size());
        assertEquals("b", list.get(0).id);
    }

    @Test
    public void selectionContainsActiveId() {
        assertTrue(BatchOps.selectionContainsId(Arrays.asList("a", "b"), "b"));
        assertFalse(BatchOps.selectionContainsId(Arrays.asList("a", "b"), "c"));
        assertFalse(BatchOps.selectionContainsId(null, "a"));
        assertFalse(BatchOps.selectionContainsId(Arrays.asList("a"), null));
    }
}
