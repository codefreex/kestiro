// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/** The text helpers the rules share. */
final class Text {
    private Text() {}

    static String lower(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 'A' || c > 'Z') continue;
            char[] b = s.toCharArray();
            for (; i < b.length; i++) if (b[i] >= 'A' && b[i] <= 'Z') b[i] += 'a' - 'A';
            return new String(b);
        }
        return s;
    }

    static String clip(String s, int n) {
        return s.length() <= n ? s : s.substring(0, n);
    }

    /** A value no rule can match: letters, digits, - and _ only. */
    static boolean plain(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-')) return false;
        }
        return true;
    }

    /** Java reads $ as "before a last line break" too; the rules mean the end. */
    static Pattern pattern(String p) {
        StringBuilder b = new StringBuilder();
        boolean set = false;
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c == '\\' && i + 1 < p.length()) b.append(c).append(p.charAt(++i));
            else if (c == '$' && !set) b.append("\\z");
            else {
                if (c == '[' && set) b.append('\\'); // Java nests classes; the rules do not
                if (c == '&' && set) b.append('\\');
                if (c == '[') set = true;
                if (c == ']') set = false;
                b.append(c);
            }
        }
        return Pattern.compile(b.toString());
    }

    private static int hex(String s, int from, int to) {
        if (to > s.length()) return -1;
        int v = 0;
        for (int i = from; i < to; i++) {
            int d = Character.digit(s.charAt(i), 16);
            if (d < 0 || s.charAt(i) > 'f') return -1;
            v = v * 16 + d;
        }
        return v;
    }

    static String percentDecode(String s) {
        if (s.indexOf('%') < 0) return s;
        byte[] out = new byte[s.length() * 3];
        int n = 0;
        for (int i = 0; i < s.length(); ) {
            char c = s.charAt(i);
            if (c == '%') {
                int v = -1;
                if (i + 1 < s.length() && (s.charAt(i + 1) == 'u' || s.charAt(i + 1) == 'U')) {
                    v = hex(s, i + 2, i + 6);
                    if (v >= 0) {
                        for (byte b : String.valueOf((char) v).getBytes(StandardCharsets.UTF_8)) out[n++] = b;
                        i += 6;
                        continue;
                    }
                }
                v = hex(s, i + 1, i + 3);
                if (v >= 0) {
                    out[n++] = (byte) v;
                    i += 3;
                    continue;
                }
            }
            if (c < 0x80) {
                out[n++] = (byte) c;
                i++;
                continue;
            }
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            for (byte b : new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8)) out[n++] = b;
        }
        // Old path decoders accepted these long forms of . / and \.
        int m = 0;
        for (int i = 0; i < n; i++) {
            int a = out[i] & 255;
            int b = i + 1 < n ? out[i + 1] & 255 : 0;
            int c = i + 2 < n ? out[i + 2] & 255 : 0;
            if (a == 0xc0 && (b == 0xae || b == 0xaf)) {
                out[m++] = (byte) (b == 0xae ? '.' : '/');
                i++;
            } else if (a == 0xc1 && b == 0x9c) {
                out[m++] = '\\';
                i++;
            } else if (a == 0xe0 && b == 0x80 && (c == 0xae || c == 0xaf)) {
                out[m++] = (byte) (c == 0xae ? '.' : '/');
                i += 2;
            } else {
                out[m++] = out[i];
            }
        }
        return new String(out, 0, m, StandardCharsets.UTF_8);
    }

    static String foldWide(String s) {
        return s.replace('\uff0e', '.').replace('\uff0f', '/').replace('\uff3c', '\\').replace('\u2215', '/').replace('\u2216', '\\');
    }

    private static boolean space(char c) {
        return c == ' ' || c >= '\t' && c <= '\r' || c == 0xa0;
    }

    static String collapse(String s) {
        StringBuilder b = new StringBuilder(s.length());
        boolean gap = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (space(c)) {
                gap = true;
                continue;
            }
            if (gap && b.length() > 0) b.append(' ');
            gap = false;
            b.append(c);
        }
        return b.toString();
    }

    static String compact(String s) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c > ' ' && c != 0x7f && c != 0xa0) b.append(c);
        }
        return b.toString();
    }

    /** Turns a SQL comment into a space and keeps the body of a MySQL one that the database runs. */
    static String stripSqlComments(String s) {
        StringBuilder b = new StringBuilder();
        for (;;) {
            int i = s.indexOf("/*");
            if (i < 0) return b.append(s).toString();
            b.append(s, 0, i).append(' ');
            int j = s.indexOf("*/", i + 2);
            String body = s.substring(i + 2, j < 0 ? s.length() : j);
            if (body.startsWith("!")) b.append(body.substring(1).replaceFirst("^[0-9]+", "")).append(' ');
            if (j < 0) return b.toString();
            s = s.substring(j + 2);
        }
    }

    static String trimLeft(String s, String chars) {
        int i = 0;
        while (i < s.length() && chars.indexOf(s.charAt(i)) >= 0) i++;
        return s.substring(i);
    }

    static int indexOfAny(String s, String chars) {
        for (int i = 0; i < s.length(); i++) if (chars.indexOf(s.charAt(i)) >= 0) return i;
        return -1;
    }

    /** The text of these bytes, or null when they are not text. */
    static String utf8(byte[] b) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }
}
