// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A small JSON reader and writer, so the library brings nothing into the app. */
final class Json {
    private static final int DEPTH = 200;

    private final String s;
    private int i;

    private Json(String s) {
        this.s = s;
    }

    /** Reads one JSON value: Map, List, String, Double, Long, Boolean or null. */
    static Object parse(String s) {
        Json j = new Json(s);
        Object v = j.value(0);
        j.space();
        if (j.i < s.length()) throw j.bad();
        return v;
    }

    private IllegalArgumentException bad() {
        return new IllegalArgumentException("not JSON at character " + i);
    }

    private void space() {
        while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++;
    }

    private char next() {
        if (i >= s.length()) throw bad();
        return s.charAt(i++);
    }

    private Object value(int depth) {
        if (depth > DEPTH) throw bad();
        space();
        if (i >= s.length()) throw bad();
        char c = s.charAt(i);
        switch (c) {
            case '{': {
                i++;
                Map<String, Object> m = new LinkedHashMap<>();
                space();
                if (i < s.length() && s.charAt(i) == '}') {
                    i++;
                    return m;
                }
                for (;;) {
                    space();
                    if (next() != '"') throw bad();
                    String k = string();
                    space();
                    if (next() != ':') throw bad();
                    m.put(k, value(depth + 1));
                    space();
                    char e = next();
                    if (e == '}') return m;
                    if (e != ',') throw bad();
                }
            }
            case '[': {
                i++;
                List<Object> l = new ArrayList<>();
                space();
                if (i < s.length() && s.charAt(i) == ']') {
                    i++;
                    return l;
                }
                for (;;) {
                    l.add(value(depth + 1));
                    space();
                    char e = next();
                    if (e == ']') return l;
                    if (e != ',') throw bad();
                }
            }
            case '"':
                i++;
                return string();
            default:
                return literal();
        }
    }

    private Object literal() {
        int a = i;
        while (i < s.length() && "+-.0123456789abcdefghijklmnopqrstuvwxyzE".indexOf(s.charAt(i)) >= 0) i++;
        String w = s.substring(a, i);
        switch (w) {
            case "true": return Boolean.TRUE;
            case "false": return Boolean.FALSE;
            case "null": return null;
            default:
                if (!w.matches("-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?")) throw bad();
                if (w.length() < 18 && w.matches("-?\\d+")) return Long.valueOf(w);
                return Double.valueOf(w);
        }
    }

    private String string() {
        StringBuilder b = null;
        int a = i;
        for (;;) {
            char c = next();
            if (c == '"') return b == null ? s.substring(a, i - 1) : b.toString();
            if (c != '\\') {
                if (b != null) b.append(c);
                continue;
            }
            if (b == null) b = new StringBuilder(s.substring(a, i - 1));
            c = next();
            switch (c) {
                case 'b': b.append('\b'); break;
                case 'f': b.append('\f'); break;
                case 'n': b.append('\n'); break;
                case 'r': b.append('\r'); break;
                case 't': b.append('\t'); break;
                case 'u':
                    if (i + 4 > s.length()) throw bad();
                    try {
                        b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                    } catch (NumberFormatException e) {
                        throw bad();
                    }
                    i += 4;
                    break;
                case '"': case '\\': case '/': b.append(c); break;
                default: throw bad();
            }
        }
    }

    static String write(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v);
        return b.toString();
    }

    /** Fields that are null or empty text are left out. */
    private static void write(StringBuilder b, Object v) {
        if (v instanceof Map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (e.getValue() == null || "".equals(e.getValue())) continue;
                if (!first) b.append(',');
                first = false;
                text(b, String.valueOf(e.getKey()));
                b.append(':');
                write(b, e.getValue());
            }
            b.append('}');
        } else if (v instanceof Iterable) {
            b.append('[');
            boolean first = true;
            for (Object x : (Iterable<?>) v) {
                if (!first) b.append(',');
                first = false;
                write(b, x);
            }
            b.append(']');
        } else if (v == null || v instanceof Number || v instanceof Boolean) {
            b.append(v);
        } else {
            text(b, v.toString());
        }
    }

    private static void text(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c == 0x2028 || c == 0x2029 || Character.isSurrogate(c)) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        b.append('"');
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : new LinkedHashMap<>();
    }

    static List<?> list(Object v) {
        return v instanceof List ? (List<?>) v : new ArrayList<>();
    }

    static List<String> strings(Object v) {
        List<String> out = new ArrayList<>();
        for (Object x : list(v)) out.add(String.valueOf(x));
        return out;
    }

    static String str(Object v) {
        return v == null ? "" : v.toString();
    }

    static long num(Object v) {
        return v instanceof Number ? ((Number) v).longValue() : 0;
    }
}
