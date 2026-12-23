package com.opentunnel.app.util;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Detects a country (ISO 3166-1 alpha-2 code or full country name) in a profile name and
 * converts it to its Unicode regional-indicator flag emoji. Pure Java, no Android deps.
 *
 * Rules:
 *   1. Full country names (case-insensitive, word boundaries, longest match first):
 *      "germany", "Germany-Fast", "united kingdom", "netherlands", "holland", "iran" ...
 *   2. 2-letter ISO codes (case-insensitive) on letter boundaries (digit adjacent allowed,
 *      so "DE1", "de2", "fr01", "nl3", "DE-01", "de_2", "us-01", "[de]", "de berlin",
 *      "berlin de" all match).
 *      - Uppercase codes always match ("DE", "US", "UK" -> "GB").
 *      - Lowercase codes match too, except the handful of super-common ambiguous English
 *        lowercase words ("in", "on", "to", "is", "it", "at", "no", "me", "my", "or", "am",
 *        "pm", "up", "id", "so", "by", "do", "go", "be", "an", "as", "of", "us", "tv")
 *        when NOT attached to digits/separators ("us-01" and "us1" still match).
 *      - Mixed/Title case ("Us", "De", "dE") is not matched.
 */
public final class CountryFlag {

    private static final Set<String> ISO = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
            "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
            "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
            "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE",
            "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
            "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
            "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM",
            "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC",
            "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
            "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
            "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG",
            "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
            "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
            "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO",
            "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
            "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW")));

    /** Lowercase two-letter tokens that are far more often English words than country codes. */
    private static final Set<String> AMBIGUOUS_LOWER = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "in", "on", "to", "is", "it", "at", "no", "me", "my", "or", "am", "pm", "up",
            "id", "so", "by", "do", "go", "be", "an", "as", "of", "us", "tv")));

    /** Country name aliases (lowercase) -> ISO code. Longest names are matched first. */
    private static final Map<String, String> NAMES = buildNames();
    private static final List<String> SORTED_NAMES = buildSortedNames();

    private CountryFlag() {
    }

    private static Map<String, String> buildNames() {
        Map<String, String> m = new HashMap<>();
        // Major VPN countries + common short names / aliases
        m.put("germany", "DE");
        m.put("deutschland", "DE");
        m.put("netherlands", "NL");
        m.put("holland", "NL");
        m.put("nederland", "NL");
        m.put("iran", "IR");
        m.put("turkey", "TR");
        m.put("turkiye", "TR");
        m.put("türkiye", "TR");
        m.put("france", "FR");
        m.put("england", "GB");
        m.put("scotland", "GB");
        m.put("wales", "GB");
        m.put("britain", "GB");
        m.put("great britain", "GB");
        m.put("united kingdom", "GB");
        m.put("uk", "GB");
        m.put("usa", "US");
        m.put("united states", "US");
        m.put("united states of america", "US");
        m.put("america", "US");
        m.put("japan", "JP");
        m.put("singapore", "SG");
        m.put("finland", "FI");
        m.put("sweden", "SE");
        m.put("switzerland", "CH");
        m.put("swiss", "CH");
        m.put("canada", "CA");
        m.put("australia", "AU");
        m.put("poland", "PL");
        m.put("russia", "RU");
        m.put("ukraine", "UA");
        m.put("italy", "IT");
        m.put("spain", "ES");
        m.put("romania", "RO");
        m.put("austria", "AT");
        m.put("belgium", "BE");
        m.put("czech", "CZ");
        m.put("czechia", "CZ");
        m.put("czech republic", "CZ");
        m.put("denmark", "DK");
        m.put("norway", "NO");
        m.put("ireland", "IE");
        m.put("portugal", "PT");
        m.put("greece", "GR");
        m.put("hungary", "HU");
        m.put("bulgaria", "BG");
        m.put("slovakia", "SK");
        m.put("slovenia", "SI");
        m.put("croatia", "HR");
        m.put("serbia", "RS");
        m.put("estonia", "EE");
        m.put("latvia", "LV");
        m.put("lithuania", "LT");
        m.put("luxembourg", "LU");
        m.put("moldova", "MD");
        m.put("cyprus", "CY");
        m.put("iceland", "IS");
        m.put("armenia", "AM");
        m.put("georgia", "GE");
        m.put("azerbaijan", "AZ");
        m.put("kazakhstan", "KZ");
        m.put("uzbekistan", "UZ");
        m.put("uae", "AE");
        m.put("emirates", "AE");
        m.put("united arab emirates", "AE");
        m.put("dubai", "AE");
        m.put("israel", "IL");
        m.put("india", "IN");
        m.put("hong kong", "HK");
        m.put("taiwan", "TW");
        m.put("korea", "KR");
        m.put("south korea", "KR");
        m.put("north korea", "KP");
        m.put("china", "CN");
        m.put("vietnam", "VN");
        m.put("viet nam", "VN");
        m.put("thailand", "TH");
        m.put("malaysia", "MY");
        m.put("indonesia", "ID");
        m.put("philippines", "PH");
        m.put("brazil", "BR");
        m.put("mexico", "MX");
        m.put("argentina", "AR");
        m.put("chile", "CL");
        m.put("colombia", "CO");
        m.put("egypt", "EG");
        m.put("south africa", "ZA");
        m.put("new zealand", "NZ");
        m.put("pakistan", "PK");
        m.put("iraq", "IQ");
        m.put("saudi", "SA");
        m.put("saudi arabia", "SA");
        m.put("qatar", "QA");
        m.put("oman", "OM");
        m.put("bahrain", "BH");
        m.put("kuwait", "KW");
        m.put("jordan", "JO");
        m.put("lebanon", "LB");
        m.put("albania", "AL");
        m.put("bosnia", "BA");
        m.put("bosnia and herzegovina", "BA");
        m.put("macedonia", "MK");
        m.put("north macedonia", "MK");
        m.put("montenegro", "ME");
        m.put("belarus", "BY");
        m.put("malta", "MT");
        m.put("monaco", "MC");
        // Extra common VPN locations
        m.put("nigeria", "NG");
        m.put("kenya", "KE");
        m.put("ghana", "GH");
        m.put("morocco", "MA");
        m.put("algeria", "DZ");
        m.put("tunisia", "TN");
        m.put("peru", "PE");
        m.put("venezuela", "VE");
        m.put("ecuador", "EC");
        m.put("uruguay", "UY");
        m.put("paraguay", "PY");
        m.put("bolivia", "BO");
        m.put("panama", "PA");
        m.put("costa rica", "CR");
        m.put("cuba", "CU");
        m.put("bangladesh", "BD");
        m.put("sri lanka", "LK");
        m.put("nepal", "NP");
        m.put("syria", "SY");
        m.put("yemen", "YE");
        m.put("libya", "LY");
        m.put("libya", "LY");
        m.put("slovenia", "SI");
        m.put("luxembourg", "LU");
        m.put("moldova", "MD");
        m.put("mongolia", "MN");
        m.put("turkmenistan", "TM");
        m.put("kyrgyzstan", "KG");
        m.put("tajikistan", "TJ");
        m.put("palestine", "PS");
        m.put("greenland", "GL");
        m.put("puerto rico", "PR");
        return m;
    }

    private static List<String> buildSortedNames() {
        List<String> list = new ArrayList<>(NAMES.keySet());
        Collections.sort(list, new Comparator<String>() {
            @Override
            public int compare(String a, String b) {
                return Integer.compare(b.length(), a.length());
            }
        });
        return list;
    }

    public static boolean isKnownCode(String code) {
        return code != null && ISO.contains(normalizeAlias(code.trim().toUpperCase(Locale.ROOT)));
    }

    private static String normalizeAlias(String code) {
        if ("UK".equals(code)) return "GB";
        return code;
    }

    /**
     * Extracts the ISO 3166-1 alpha-2 code from a profile name, or null when none is found.
     * "UK" is normalised to "GB".
     */
    public static String extractCode(String name) {
        if (name == null || name.isEmpty()) return null;
        String fromName = extractCountryName(name);
        if (fromName != null) return fromName;
        return extractCodeToken(name);
    }

    // ------------------------------------------------------------------
    // Full country names (longest-match first, word boundaries)
    // ------------------------------------------------------------------

    private static String extractCountryName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        // Normalise separators (- _ / | . :) to spaces so "united-kingdom" matches too.
        StringBuilder norm = new StringBuilder(lower.length());
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            if (isAsciiLetter(c) || c == ' ' || Character.isWhitespace(c)) {
                norm.append(Character.isWhitespace(c) ? ' ' : c);
            } else {
                norm.append(' ');
            }
        }
        String text = collapseSpaces(norm.toString());
        for (String phrase : SORTED_NAMES) {
            int from = 0;
            while (true) {
                int idx = text.indexOf(phrase, from);
                if (idx < 0) break;
                int end = idx + phrase.length();
                boolean leftOk = idx == 0 || !isAsciiLetter(text.charAt(idx - 1));
                boolean rightOk = end >= text.length() || !isAsciiLetter(text.charAt(end));
                if (leftOk && rightOk) {
                    return NAMES.get(phrase);
                }
                from = idx + 1;
            }
        }
        return null;
    }

    private static String collapseSpaces(String s) {
        StringBuilder out = new StringBuilder();
        boolean prevSpace = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ' ') {
                if (!prevSpace && out.length() > 0) out.append(' ');
                prevSpace = true;
            } else {
                out.append(c);
                prevSpace = false;
            }
        }
        int len = out.length();
        if (len > 0 && out.charAt(len - 1) == ' ') out.setLength(len - 1);
        return out.toString();
    }

    // ------------------------------------------------------------------
    // 2-letter ISO codes (case-insensitive, letter boundaries, digits OK)
    // ------------------------------------------------------------------

    private static String extractCodeToken(String name) {
        int len = name.length();
        for (int i = 0; i + 1 < len; i++) {
            char c0 = name.charAt(i);
            char c1 = name.charAt(i + 1);
            if (!isAsciiLetter(c0) || !isAsciiLetter(c1)) continue;
            // Left boundary: previous char must not be a letter (digit/separator/start OK).
            if (i > 0 && isAsciiLetter(name.charAt(i - 1))) continue;
            // Right boundary: next char must not be a letter (digit/separator/end OK).
            if (i + 2 < len && isAsciiLetter(name.charAt(i + 2))) continue;

            boolean upper = isUpper(c0) && isUpper(c1);
            boolean lower = isLower(c0) && isLower(c1);
            String token = "" + c0 + c1;
            if (upper) {
                String code = normalizeAlias(token);
                if (ISO.contains(code)) return code;
            } else if (lower) {
                String code = normalizeAlias(token.toUpperCase(Locale.ROOT));
                if (!ISO.contains(code)) continue;
                if (AMBIGUOUS_LOWER.contains(token) && !hasNumericAffix(name, i, i + 2)) continue;
                return code;
            }
        }
        return null;
    }

    /**
     * True when a 2-letter token starting at {@code start} is directly attached to a digit
     * ("us1", "1us") or to a separator followed by a digit ("us-01", "de_2", "01-fr").
     */
    private static boolean hasNumericAffix(String name, int start, int end) {
        int len = name.length();
        if (end < len && Character.isDigit(name.charAt(end))) return true;
        if (start > 0 && Character.isDigit(name.charAt(start - 1))) return true;
        if (end + 1 < len && isNumericSeparator(name.charAt(end)) && Character.isDigit(name.charAt(end + 1))) return true;
        if (start >= 2 && isNumericSeparator(name.charAt(start - 1)) && Character.isDigit(name.charAt(start - 2))) return true;
        return false;
    }

    private static boolean isNumericSeparator(char c) {
        return c == '-' || c == '_';
    }

    /** Flag emoji for a name, or "" when no country code is detected. */
    public static String flagForName(String name) {
        String code = extractCode(name);
        return code == null ? "" : flagEmoji(code);
    }

    /** Converts a two-letter code to its regional indicator flag emoji ("" when invalid). */
    public static String flagEmoji(String code) {
        if (code == null) return "";
        String c = normalizeAlias(code.trim().toUpperCase(Locale.ROOT));
        if (c.length() != 2 || !isAsciiLetter(c.charAt(0)) || !isAsciiLetter(c.charAt(1))) return "";
        int first = 0x1F1E6 + (c.charAt(0) - 'A');
        int second = 0x1F1E6 + (c.charAt(1) - 'A');
        return new String(Character.toChars(first)) + new String(Character.toChars(second));
    }

    /** Name prefixed with its flag emoji (never mutates the profile). */
    public static String withFlag(String name) {
        if (name == null) return "";
        String flag = flagForName(name);
        return flag.isEmpty() ? name : flag + " " + name;
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    private static boolean isUpper(char c) {
        return c >= 'A' && c <= 'Z';
    }

    private static boolean isLower(char c) {
        return c >= 'a' && c <= 'z';
    }
}
