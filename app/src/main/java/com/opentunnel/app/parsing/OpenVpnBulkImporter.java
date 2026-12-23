package com.opentunnel.app.parsing;

import com.opentunnel.app.engine.OpenVpnObfs;
import com.opentunnel.app.model.Profile;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Robust OpenVPN bulk importer: multiple .ovpn/.conf files and .zip archives.
 *
 * Pure Java (no Android imports) so it is unit-testable on the JVM.
 *
 * Safety limits for zip archives:
 *   - at most {@link #MAX_ZIP_ENTRIES} entries
 *   - at most {@link #MAX_ENTRY_BYTES} per extracted entry (uncompressed)
 *   - at most {@link #MAX_TOTAL_BYTES} extracted bytes in total
 *   - zip-slip entries (absolute paths, drive letters, ".." segments) are rejected
 *   - __MACOSX/ metadata and directories are skipped
 *   - referenced external ca/cert/key/tls-auth/tls-crypt files inside the same zip are
 *     inlined into the config (if the directive is not already inline)
 */
public final class OpenVpnBulkImporter {

    public static final int MAX_ZIP_ENTRIES = 500;
    public static final long MAX_ENTRY_BYTES = 16L * 1024 * 1024;
    public static final long MAX_TOTAL_BYTES = 16L * 1024 * 1024;

    private static final Pattern REMOTE = Pattern.compile("(?im)^\\s*(?:<connection[^>]*>\\s*)?remote\\s+(\\S+)(?:\\s+(\\d+))?");
    private static final Pattern PROTO = Pattern.compile("(?im)^\\s*proto\\s+(\\S+)");
    private static final Pattern DIRECTIVE_FILE = Pattern.compile("(?im)^\\s*(ca|cert|key|tls-auth|tls-crypt|tls-crypt-v2|dh|extra-certs|pkcs12)\\s+(\\S+)\\s*$");

    private OpenVpnBulkImporter() {
    }

    /** One selected file from SAF (name + raw bytes). */
    public static final class InputFile {
        public final String name;
        public final byte[] data;

        public InputFile(String name, byte[] data) {
            this.name = name == null ? "" : name;
            this.data = data == null ? new byte[0] : data;
        }
    }

    /** Result of importing plain (non-zip) files. */
    public static final class ImportResult {
        public final List<Profile> profiles = new ArrayList<>();
        public int skipped = 0;
        public final List<String> errors = new ArrayList<>();

        public String summary() {
            return "Imported " + profiles.size() + " profile(s), skipped " + skipped;
        }
    }

    /** One OpenVPN config extracted from a zip archive. */
    public static final class ZipEntryConfig {
        public final String entryName;   // full path inside the zip
        public final String displayName; // base name without extension
        public final String content;

        ZipEntryConfig(String entryName, String displayName, String content) {
            this.entryName = entryName;
            this.displayName = displayName;
            this.content = content;
        }
    }

    /** Parsed contents of a zip archive. */
    public static final class ZipImport {
        public final String zipName;
        public final List<ZipEntryConfig> configs = new ArrayList<>();
        public int skipped = 0;
        public final List<String> warnings = new ArrayList<>();

        ZipImport(String zipName) {
            this.zipName = zipName == null ? "" : zipName;
        }

        public String defaultGroup() {
            return defaultGroupName(zipName);
        }
    }

    // ------------------------------------------------------------------
    // Text helpers
    // ------------------------------------------------------------------

    /** Strips a UTF-8 BOM and normalises CRLF / CR line endings to LF. */
    public static String normalizeText(String raw) {
        if (raw == null) return "";
        String s = raw;
        if (s.startsWith("\uFEFF")) s = s.substring(1);
        s = s.replace("\r\n", "\n").replace('\r', '\n');
        return s;
    }

    public static String baseName(String path) {
        if (path == null) return "";
        String p = path.replace('\\', '/');
        int slash = p.lastIndexOf('/');
        if (slash >= 0) p = p.substring(slash + 1);
        return p.trim();
    }

    public static String stripExtension(String name) {
        if (name == null) return "";
        String n = baseName(name);
        int dot = n.lastIndexOf('.');
        if (dot > 0) n = n.substring(0, dot);
        return n.trim();
    }

    public static boolean isZipName(String name) {
        return name != null && name.trim().toLowerCase(Locale.ROOT).endsWith(".zip");
    }

    public static boolean isZipBytes(byte[] data) {
        if (data == null || data.length < 4) return false;
        return data[0] == 'P' && data[1] == 'K'
                && ((data[2] == 3 && data[3] == 4) || (data[2] == 5 && data[3] == 6) || (data[2] == 7 && data[3] == 8));
    }

    public static boolean isConfigName(String name) {
        if (name == null) return false;
        String lower = baseName(name).toLowerCase(Locale.ROOT);
        return lower.endsWith(".ovpn") || lower.endsWith(".conf");
    }

    /** Default group name for a zip file: its base name without the .zip extension. */
    public static String defaultGroupName(String zipFileName) {
        String base = baseName(zipFileName);
        String lower = base.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".zip")) base = base.substring(0, base.length() - 4);
        return base.trim();
    }

    // ------------------------------------------------------------------
    // Single OpenVPN config parsing
    // ------------------------------------------------------------------

    /**
     * Parses one OpenVPN config text (BOM/CRLF tolerant) into a Profile. Throws
     * IllegalArgumentException when the text is not an OpenVPN config.
     */
    public static Profile parseOpenVpn(String content, String filename) {
        String text = normalizeText(content).trim();
        if (text.isEmpty()) throw new IllegalArgumentException("Empty file");
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("[interface]") && lower.contains("privatekey")) {
            throw new IllegalArgumentException("Not an OpenVPN config (WireGuard/AmneziaWG format)");
        }

        Profile p = null;
        try {
            Profile parsed = Parsers.autoDetect(text, filename);
            if (parsed.protocol == Profile.Protocol.OPENVPN) p = parsed;
        } catch (IllegalArgumentException ignored) {
        }

        Matcher remote = REMOTE.matcher(text);
        boolean hasRemote = remote.find();
        if (p == null) {
            boolean looksOpenVpn = hasRemote || lower.contains("client") || lower.contains("dev tun")
                    || lower.contains("proto ") || lower.contains("remote-cert-tls");
            if (!looksOpenVpn) throw new IllegalArgumentException("Not an OpenVPN config");
            p = new Profile();
            p.protocol = Profile.Protocol.OPENVPN;
            p.rawConfig = text;
            if (hasRemote) {
                remote.reset();
                if (remote.find()) {
                    p.server = remote.group(1);
                    if (remote.group(2) != null) {
                        try {
                            p.port = Integer.parseInt(remote.group(2));
                        } catch (NumberFormatException ignored) {
                        }
                    }
                }
            }
            if (p.port <= 0) p.port = 1194;
            String proto = "";
            Matcher pm = PROTO.matcher(text);
            if (pm.find()) proto = pm.group(1).toLowerCase(Locale.ROOT);
            p.network = proto.startsWith("tcp") ? "tcp" : "udp";
        }
        p.rawConfig = text;
        p.server = p.server == null ? "" : p.server.trim();
        if (p.port <= 0) p.port = 1194;
        com.opentunnel.app.engine.OpenVpnConfigRewriter.syncRemoteFields(p);
        OpenVpnObfs.applyFromConfigText(text, p);
        String name = stripExtension(filename);
        if (!name.isEmpty()) p.name = name;
        if (p.name == null || p.name.trim().isEmpty()) {
            p.name = p.server.isEmpty() ? "OpenVPN" : p.server;
        }
        return p;
    }

    // ------------------------------------------------------------------
    // Plain multi-file import
    // ------------------------------------------------------------------

    /** Parses a list of plain .ovpn/.conf files; invalid entries are counted as skipped. */
    public static ImportResult importPlainFiles(List<InputFile> files) {
        ImportResult result = new ImportResult();
        if (files == null) return result;
        for (InputFile f : files) {
            if (f == null) continue;
            if (!isConfigName(f.name)) {
                result.skipped++;
                result.errors.add(baseName(f.name) + ": not an .ovpn/.conf file");
                continue;
            }
            try {
                String text = new String(stripZipPrefix(f.data), StandardCharsets.UTF_8);
                result.profiles.add(parseOpenVpn(text, f.name));
            } catch (Exception e) {
                result.skipped++;
                result.errors.add(baseName(f.name) + ": " + (e.getMessage() == null ? "unreadable" : e.getMessage()));
            }
        }
        return result;
    }

    private static byte[] stripZipPrefix(byte[] data) {
        if (data == null || data.length < 3) return data == null ? new byte[0] : data;
        if ((data[0] & 0xFF) == 0xEF && (data[1] & 0xFF) == 0xBB && (data[2] & 0xFF) == 0xBF) {
            byte[] out = new byte[data.length - 3];
            System.arraycopy(data, 3, out, 0, out.length);
            return out;
        }
        return data;
    }

    // ------------------------------------------------------------------
    // Zip import
    // ------------------------------------------------------------------

    public static ZipImport readZip(String zipName, byte[] zipData) {
        return readZip(zipName, zipData, MAX_ZIP_ENTRIES, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES);
    }

    /** Testable variant with explicit limits. */
    public static ZipImport readZip(String zipName, byte[] zipData, int maxEntries, long maxEntryBytes, long maxTotalBytes) {
        if (zipData == null || zipData.length == 0) throw new IllegalArgumentException("Empty zip archive");
        ZipImport out = new ZipImport(zipName);
        Map<String, String> supportFiles = new HashMap<>();
        List<ZipEntryConfig> rawConfigs = new ArrayList<>();
        int entryCount = 0;
        long totalExtracted = 0;

        try (ZipInputStream zin = new ZipInputStream(new ByteArrayInputStream(zipData), StandardCharsets.UTF_8)) {
            ZipEntry ze;
            byte[] buf = new byte[8192];
            while ((ze = zin.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > maxEntries) {
                    throw new IllegalArgumentException("Zip archive has more than " + maxEntries + " entries");
                }
                String name = ze.getName() == null ? "" : ze.getName().replace('\\', '/');
                if (ze.isDirectory() || name.endsWith("/")) continue;
                if (isMacMetadata(name)) continue;

                if (!isSafeZipEntryName(name)) {
                    out.skipped++;
                    out.warnings.add("Rejected unsafe zip entry: " + name);
                    continue;
                }

                // Read with size caps (never trust the optional entry size header).
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                int n;
                long entryBytes = 0;
                boolean tooBig = false;
                while ((n = zin.read(buf)) > 0) {
                    entryBytes += n;
                    totalExtracted += n;
                    if (entryBytes > maxEntryBytes) {
                        throw new IllegalArgumentException("Zip entry exceeds size limit: " + baseName(name));
                    }
                    if (totalExtracted > maxTotalBytes) {
                        throw new IllegalArgumentException("Zip archive exceeds total extracted size limit");
                    }
                    bos.write(buf, 0, n);
                }
                if (tooBig) continue;

                byte[] data = bos.toByteArray();
                String baseLower = baseName(name).toLowerCase(Locale.ROOT);
                if (baseLower.endsWith(".ovpn") || baseLower.endsWith(".conf")) {
                    String text = normalizeText(new String(stripZipPrefix(data), StandardCharsets.UTF_8));
                    // Quick format check: WireGuard [Interface] files are not OpenVPN configs.
                    String lower = text.toLowerCase(Locale.ROOT);
                    if (lower.contains("[interface]") && lower.contains("privatekey")) {
                        out.skipped++;
                        out.warnings.add("Skipped non-OpenVPN config: " + name);
                        continue;
                    }
                    rawConfigs.add(new ZipEntryConfig(name, stripExtension(name), text));
                } else if (isSupportFile(baseLower)) {
                    supportFiles.put(baseLower, new String(data, StandardCharsets.UTF_8));
                }
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (IOException e) {
            throw new IllegalArgumentException("Unreadable zip archive: " + e.getMessage());
        }

        for (ZipEntryConfig c : rawConfigs) {
            out.configs.add(new ZipEntryConfig(c.entryName, c.displayName, inlineReferencedFiles(c.content, supportFiles)));
        }
        return out;
    }

    private static boolean isSupportFile(String baseLower) {
        return baseLower.endsWith(".crt") || baseLower.endsWith(".key")
                || baseLower.endsWith(".pem") || baseLower.endsWith(".ca")
                || baseLower.endsWith(".cer") || baseLower.endsWith(".param");
    }

    static boolean isMacMetadata(String name) {
        String p = name.replace('\\', '/');
        return p.startsWith("__MACOSX/") || p.contains("/__MACOSX/") || baseName(p).startsWith("._");
    }

    /** Rejects absolute paths, drive letters and any ".." path segment (zip-slip). */
    public static boolean isSafeZipEntryName(String name) {
        if (name == null || name.trim().isEmpty()) return false;
        String p = name.replace('\\', '/');
        if (p.startsWith("/")) return false;
        if (p.length() >= 2 && p.charAt(1) == ':') return false;
        for (String seg : p.split("/")) {
            if (seg.equals("..")) return false;
        }
        return true;
    }

    /**
     * Inlines external files referenced by ca/cert/key/tls-auth/tls-crypt/dh directives
     * from the same archive when that directive is not already an inline &lt;tag&gt; block.
     */
    static String inlineReferencedFiles(String content, Map<String, String> supportFiles) {
        if (supportFiles == null || supportFiles.isEmpty() || content == null) return content;
        Map<String, String> append = new LinkedHashMap<>();
        Matcher m = DIRECTIVE_FILE.matcher(content);
        while (m.find()) {
            String tag = m.group(1).toLowerCase(Locale.ROOT);
            String file = baseName(m.group(2)).toLowerCase(Locale.ROOT);
            if (append.containsKey(tag)) continue;
            if (content.toLowerCase(Locale.ROOT).contains("<" + tag + ">")) continue;
            String data = supportFiles.get(file);
            if (data == null) continue;
            data = normalizeText(data).trim();
            if (data.isEmpty()) continue;
            append.put(tag, "<" + tag + ">\n" + data + "\n</" + tag + ">");
        }
        if (append.isEmpty()) return content;
        StringBuilder sb = new StringBuilder(content);
        if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
        for (Map.Entry<String, String> e : append.entrySet()) {
            sb.append('\n').append(e.getValue()).append('\n');
        }
        return sb.toString();
    }

    /** Converts parsed zip entries into profiles, optionally assigning a group. */
    public static List<Profile> profilesFromZip(ZipImport zip, String group) {
        List<Profile> out = new ArrayList<>();
        if (zip == null) return out;
        String g = group == null ? "" : group.trim();
        for (ZipEntryConfig c : zip.configs) {
            try {
                Profile p = parseOpenVpn(c.content, c.displayName);
                p.group = g;
                out.add(p);
            } catch (Exception e) {
                zip.skipped++;
                zip.warnings.add(c.entryName + ": " + (e.getMessage() == null ? "invalid" : e.getMessage()));
            }
        }
        return out;
    }

    /** Imports every plain and zip input file; zip files use their file name as group. */
    public static ImportResult importAll(List<InputFile> files) {
        ImportResult result = new ImportResult();
        if (files == null) return result;
        for (InputFile f : files) {
            if (f == null) continue;
            if (isZipName(f.name) || isZipBytes(f.data)) {
                try {
                    ZipImport zi = readZip(f.name, f.data);
                    List<Profile> profiles = profilesFromZip(zi, zi.defaultGroup());
                    result.profiles.addAll(profiles);
                    result.skipped += zi.skipped;
                    result.errors.addAll(zi.warnings);
                } catch (Exception e) {
                    result.skipped++;
                    result.errors.add(baseName(f.name) + ": " + (e.getMessage() == null ? "invalid zip" : e.getMessage()));
                }
            } else {
                ImportResult one = importPlainFiles(java.util.Collections.singletonList(f));
                result.profiles.addAll(one.profiles);
                result.skipped += one.skipped;
                result.errors.addAll(one.errors);
            }
        }
        return result;
    }
}
