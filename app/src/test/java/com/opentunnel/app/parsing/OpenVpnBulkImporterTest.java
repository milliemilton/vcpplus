package com.opentunnel.app.parsing;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public class OpenVpnBulkImporterTest {

    private static final String BASIC_OVPN = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nremote-cert-tls server\n";

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] zip(Map<String, byte[]> entries) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(bos)) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                ZipEntry ze = new ZipEntry(e.getKey());
                zos.putNextEntry(ze);
                zos.write(e.getValue());
                zos.closeEntry();
            }
        }
        return bos.toByteArray();
    }

    @Test
    public void parsesBomAndCrlfAndDerivesNameFromFilename() {
        String raw = "\uFEFFclient\r\ndev tun\r\nproto tcp-client\r\nremote de.example.com 443\r\nremote-cert-tls server\r\n";
        Profile p = OpenVpnBulkImporter.parseOpenVpn(raw, "DE-Berlin.ovpn");
        assertEquals(Profile.Protocol.OPENVPN, p.protocol);
        assertEquals("DE-Berlin", p.name);
        assertEquals("de.example.com", p.server);
        assertEquals(443, p.port);
        assertEquals("tcp", p.network);
        assertFalse(p.rawConfig.startsWith("\uFEFF"));
        assertFalse(p.rawConfig.contains("\r"));
    }

    @Test
    public void parsesScrambleAndObfsDirectives() {
        String raw = BASIC_OVPN + "scramble xormask hunter2\n# obfs4 203.0.113.5 443 cert=ABC iat-mode=1\n";
        Profile p = OpenVpnBulkImporter.parseOpenVpn(raw, "scrambled.ovpn");
        // both directives are parsed; the last one (obfs4) wins for the mode field
        assertEquals("xormask", p.ovpnScrambleMethod);
        assertEquals("hunter2", p.ovpnObfsPassword);
        assertEquals("OBFS4", p.ovpnObfsMode);

        Profile xor = OpenVpnBulkImporter.parseOpenVpn(BASIC_OVPN + "scramble xormask hunter2\n", "xor.ovpn");
        assertEquals("XOR", xor.ovpnObfsMode);
        assertEquals("xormask", xor.ovpnScrambleMethod);
        assertEquals("hunter2", xor.ovpnObfsPassword);
        assertEquals("203.0.113.5", p.ovpnObfsRemote);
        assertEquals("443", p.ovpnObfsPort);
        assertEquals("ABC", p.ovpnObfsCert);
        assertEquals("1", p.ovpnObfsIatMode);
    }

    @Test
    public void importsMultiplePlainFilesAndCountsSkipped() {
        List<OpenVpnBulkImporter.InputFile> files = new ArrayList<>();
        files.add(new OpenVpnBulkImporter.InputFile("NL-Amsterdam.ovpn", utf8(BASIC_OVPN)));
        files.add(new OpenVpnBulkImporter.InputFile("broken.ovpn", utf8("hello world, not a vpn config")));
        files.add(new OpenVpnBulkImporter.InputFile("notes.txt", utf8("ignore me")));
        files.add(new OpenVpnBulkImporter.InputFile("WG.conf", utf8("[Interface]\nPrivateKey = abc\n")));

        OpenVpnBulkImporter.ImportResult res = OpenVpnBulkImporter.importPlainFiles(files);
        assertEquals(1, res.profiles.size());
        assertEquals("NL-Amsterdam", res.profiles.get(0).name);
        assertEquals(3, res.skipped);
        assertEquals("Imported 1 profile(s), skipped 3", res.summary());
    }

    @Test
    public void zipImportSkipsMacMetadataInlinesReferencedCertAndAssignsGroup() throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("bundle/DE-Frankfurt.ovpn", utf8("\uFEFFclient\r\ndev tun\r\nproto udp\r\nremote de.example.com 1194\r\nca ca.crt\r\n"));
        entries.put("bundle/NL-01.conf", utf8(BASIC_OVPN.replace("vpn.example.com", "nl.example.com")));
        entries.put("bundle/ca.crt", utf8("-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----"));
        entries.put("__MACOSX/bundle/._DE-Frankfurt.ovpn", utf8("junk"));
        entries.put("bundle/readme.txt", utf8("text"));
        entries.put("bundle/wg.conf", utf8("[Interface]\nPrivateKey = x\n"));

        OpenVpnBulkImporter.ZipImport zi = OpenVpnBulkImporter.readZip("MyBundle.zip", zip(entries));
        assertEquals("MyBundle", zi.defaultGroup());
        assertEquals(2, zi.configs.size());
        assertEquals("DE-Frankfurt", zi.configs.get(0).displayName);
        assertTrue(zi.configs.get(0).content.contains("<ca>"));
        assertTrue(zi.configs.get(0).content.contains("CERTDATA"));
        assertEquals("NL-01", zi.configs.get(1).displayName);
        assertEquals(1, zi.skipped); // wg.conf skipped as non-OpenVPN

        List<Profile> profiles = OpenVpnBulkImporter.profilesFromZip(zi, "MyBundle");
        assertEquals(2, profiles.size());
        assertEquals("MyBundle", profiles.get(0).group);
        assertEquals("MyBundle", profiles.get(1).group);
        assertEquals("de.example.com", profiles.get(0).server);
        assertEquals("nl.example.com", profiles.get(1).server);
        assertTrue(profiles.get(0).rawConfig.contains("<ca>"));
    }

    @Test
    public void zipSlipAndUnsafeEntriesAreRejected() throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("../evil.ovpn", utf8(BASIC_OVPN));
        entries.put("sub/../../evil2.ovpn", utf8(BASIC_OVPN));
        entries.put("/absolute.ovpn", utf8(BASIC_OVPN));
        entries.put("C:/drive.ovpn", utf8(BASIC_OVPN));
        entries.put("good/ok.ovpn", utf8(BASIC_OVPN));

        OpenVpnBulkImporter.ZipImport zi = OpenVpnBulkImporter.readZip("evil.zip", zip(entries));
        assertEquals(1, zi.configs.size());
        assertEquals("ok", zi.configs.get(0).displayName);
        assertEquals(4, zi.skipped);
        assertFalse(zi.configs.get(0).content.contains("evil"));
        assertTrue(zi.warnings.size() >= 4);

        assertFalse(OpenVpnBulkImporter.isSafeZipEntryName("../x"));
        assertFalse(OpenVpnBulkImporter.isSafeZipEntryName("a/../../x"));
        assertFalse(OpenVpnBulkImporter.isSafeZipEntryName("/etc/passwd"));
        assertFalse(OpenVpnBulkImporter.isSafeZipEntryName("C:\\x"));
        assertTrue(OpenVpnBulkImporter.isSafeZipEntryName("sub/dir/ok.ovpn"));
    }

    @Test
    public void zipLimitsAreEnforced() throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        for (int i = 0; i < 5; i++) entries.put("c" + i + ".ovpn", utf8(BASIC_OVPN));
        byte[] data = zip(entries);
        try {
            OpenVpnBulkImporter.readZip("many.zip", data, 3, 1024 * 1024, 1024 * 1024);
            fail("expected entry-count limit");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("entries"));
        }
        try {
            OpenVpnBulkImporter.readZip("many.zip", data, 500, 20, 1024 * 1024);
            fail("expected per-entry size limit");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("size"));
        }
        try {
            OpenVpnBulkImporter.readZip("many.zip", data, 500, 1024 * 1024, 120);
            fail("expected total size limit");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("total"));
        }
    }

    @Test
    public void importAllHandlesMixedZipAndPlainInputs() throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("FR-Paris.ovpn", utf8(BASIC_OVPN.replace("vpn.example.com", "fr.example.com")));
        List<OpenVpnBulkImporter.InputFile> files = new ArrayList<>();
        files.add(new OpenVpnBulkImporter.InputFile("FR-Bundle.zip", zip(entries)));
        files.add(new OpenVpnBulkImporter.InputFile("US-01.ovpn", utf8(BASIC_OVPN.replace("vpn.example.com", "us.example.com"))));

        OpenVpnBulkImporter.ImportResult res = OpenVpnBulkImporter.importAll(files);
        assertEquals(2, res.profiles.size());
        assertEquals(0, res.skipped);
        boolean zipGrouped = false;
        for (Profile p : res.profiles) {
            if ("FR-Paris".equals(p.name)) {
                assertEquals("FR-Bundle", p.group);
                zipGrouped = true;
            }
        }
        assertTrue(zipGrouped);
        assertNotNull(res.summary());
        assertEquals("FR-Bundle", OpenVpnBulkImporter.defaultGroupName("C:\\path\\FR-Bundle.zip"));
        assertTrue(OpenVpnBulkImporter.isZipBytes(zip(Collections.singletonMap("a.ovpn", utf8(BASIC_OVPN)))));
    }
}
