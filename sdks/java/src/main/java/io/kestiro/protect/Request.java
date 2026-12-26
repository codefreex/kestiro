// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What the library remembers while a request is handled. */
final class Request {
    final String method;
    final String path;
    String id = "", host = "", clientIp = "", userAgent = "", agentId = "", sessionId = "";
    String user = "";
    String contentType = "";
    Map<String, Object> credential;
    /** The event that stopped this request, when one did. */
    volatile Map<String, Object> stop;
    /** The last statement that was checked: drivers often pass one text through several calls. */
    String lastSql;

    private final List<Input> head = new ArrayList<>();
    private List<Input> all = head;
    private final Map<String, Map<String, Object>> seen = new HashMap<>();
    private final ByteArrayOutputStream body = new ByteArrayOutputStream(0);
    private int parsed;
    private long length = -1;
    private long read;
    private boolean scanned;

    Request(String method, String path) {
        this.method = method == null ? "" : method;
        this.path = path == null || path.isEmpty() ? "/" : path;
    }

    void add(String where, String name, String value) {
        if (value != null && !value.isEmpty() && head.size() < 2000) head.add(new Input(where, name, value));
    }

    void addForm(String where, String s) {
        form(head, where, s);
    }

    /** Takes one header, in any case. */
    void header(String name, String value) {
        if (value == null) return;
        String n = Text.lower(name);
        switch (n) {
            case "x-request-id": id = Text.clip(value, 200); break;
            case "host": host = value; break;
            case "user-agent": userAgent = value; break;
            case "x-kestiro-agent-id": agentId = value; break;
            case "x-kestiro-session-id": sessionId = value; break;
            case "content-type": contentType = value; break;
            case "content-length":
                try {
                    length = Long.parseLong(value.trim());
                } catch (NumberFormatException e) {
                    length = -1;
                }
                break;
            case "cookie":
                for (String c : value.split(";")) {
                    int i = c.indexOf('=');
                    if (i <= 0) continue;
                    String k = c.substring(0, i).trim(), v = unquote(c.substring(i + 1).trim());
                    add("cookie", k, v);
                    String l = Text.lower(k);
                    if (credential == null && (l.contains("sess") || l.contains("auth") || l.contains("token") || l.equals("sid") || l.endsWith(".sid"))) {
                        credential = credential("session", fingerprint(v), "");
                    }
                }
                break;
            default:
        }
        if (!n.equals("cookie") && !n.equals("authorization") && !n.equals("proxy-authorization")) add("header", n, value);
    }

    private static String unquote(String v) {
        return v.length() > 1 && v.startsWith("\"") && v.endsWith("\"") ? v.substring(1, v.length() - 1) : v;
    }

    /** Says which credential a request used, never the credential. */
    void authorize(String authorization, String apiKey) {
        if (authorization != null && !authorization.isEmpty()) {
            int i = authorization.indexOf(' ');
            String kind = Text.lower(i < 0 ? authorization : authorization.substring(0, i)), v = i < 0 ? "" : authorization.substring(i + 1).trim(), who = "";
            if (kind.equals("bearer")) {
                String[] p = v.split("\\.");
                if (p.length == 3) {
                    try {
                        Object sub = Json.map(Json.parse(new String(Base64.getUrlDecoder().decode(p[1]), StandardCharsets.UTF_8))).get("sub");
                        if (sub instanceof String) who = Text.clip((String) sub, 100);
                    } catch (IllegalArgumentException e) {
                        // Not a readable token: the fingerprint is enough.
                    }
                }
                credential = credential(kind, fingerprint(v), who);
            } else if (kind.equals("basic")) {
                try {
                    who = Text.clip(new String(Base64.getDecoder().decode(v), StandardCharsets.UTF_8).split(":", 2)[0], 100);
                } catch (IllegalArgumentException e) {
                    who = "";
                }
                credential = credential(kind, "", who);
            } else {
                credential = credential(i < 0 ? "other" : Text.clip(kind, 20), fingerprint(authorization), "");
            }
        } else if (apiKey != null && !apiKey.isEmpty()) {
            credential = credential("api_key", fingerprint(apiKey), "");
        }
    }

    private static Map<String, Object> credential(String kind, String fingerprint, String subject) {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("kind", kind);
        c.put("fingerprint", fingerprint);
        c.put("subject", subject);
        return c;
    }

    private static String fingerprint(String s) {
        try {
            StringBuilder b = new StringBuilder();
            for (byte x : Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)), 6)) b.append(String.format("%02x", x));
            return b.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // The body is never read ahead of the app. The library keeps a copy of what the app itself reads.

    /** Keeps a part of the body the app has just read. Returns true once, when the whole body has been read. */
    synchronized boolean body(byte[] b, int off, int n, int max) {
        if (n > 0) {
            read += n;
            int keep = Math.min(n, max - body.size());
            if (keep > 0) body.write(b, off, keep);
        }
        if (scanned || n > 0 && (length < 0 || read < length)) return false;
        scanned = true;
        return body.size() > 0;
    }

    /** Keeps a form field of a server that hands over fields instead of bytes. */
    synchronized void field(String name, String value) {
        if (value == null || value.isEmpty() || all.size() >= 2000) return;
        List<Input> next = new ArrayList<>(all);
        next.add(new Input("query_name", name, name));
        next.add(new Input("form", name, value));
        all = next;
    }

    /** Every value of the request the app has seen so far. */
    synchronized List<Input> inputs() {
        if (body.size() > parsed) {
            parsed = body.size();
            lastSql = null;
            all = new ArrayList<>(head);
            body(all, contentType, body.toByteArray());
        }
        return all;
    }

    private static void form(List<Input> out, String where, String s) {
        for (String p : s.split("&")) {
            if (p.isEmpty() || out.size() >= 2000) continue;
            int i = p.indexOf('=');
            String k = Text.percentDecode((i < 0 ? p : p.substring(0, i)).replace('+', ' ')), v = i < 0 ? "" : Text.percentDecode(p.substring(i + 1).replace('+', ' '));
            put(out, "query_name", k, k);
            put(out, where, k, v);
        }
    }

    private static void put(List<Input> out, String where, String name, String value) {
        if (!value.isEmpty() && out.size() < 2000) out.add(new Input(where, name, value));
    }

    static void body(List<Input> out, String contentType, byte[] b) {
        String ct = Text.lower(contentType.split(";", 2)[0].trim());
        String text = new String(b, StandardCharsets.UTF_8);
        if (ct.equals("application/x-www-form-urlencoded")) {
            form(out, "form", text);
        } else if (ct.equals("application/json") || ct.endsWith("+json")) {
            if (!json(out, text)) put(out, "body", "", text);
        } else if (ct.startsWith("multipart/")) {
            Matcher m = BOUNDARY.matcher(contentType);
            if (m.find()) multipart(out, new String(b, StandardCharsets.ISO_8859_1), m.group(1));
        } else if (text.indexOf('\0') < 0 && Text.utf8(b) != null) {
            String t = text.trim();
            if (!((t.startsWith("{") || t.startsWith("[")) && json(out, text))) put(out, "body", "", text);
        }
    }

    private static final Pattern BOUNDARY = Pattern.compile("(?i)boundary=\"?([^\";]+)\"?");
    private static final Pattern NAME = Pattern.compile("(?i)[;\\s]name=\"([^\"]*)\"");
    private static final Pattern FILE = Pattern.compile("(?i)filename=\"((?:[^\"\\\\]|\\\\.)*)\"|filename\\*=(?:utf-8'')?([^;\\r\\n]+)");

    private static void multipart(List<Input> out, String body, String boundary) {
        String[] parts = body.split(Pattern.quote("--" + boundary), 202);
        for (int i = 1; i < parts.length && i <= 200; i++) {
            int j = parts[i].indexOf("\r\n\r\n");
            if (j < 0) continue;
            String h = parts[i].substring(0, j), name = "";
            Matcher m = NAME.matcher(h);
            if (m.find()) name = utf8(m.group(1));
            m = FILE.matcher(h);
            if (m.find()) {
                put(out, "multipart_filename", name, utf8(m.group(1) != null ? m.group(1) : m.group(2)));
                continue;
            }
            String v = Text.clip(parts[i].substring(j + 4), 65536);
            put(out, "multipart", name, utf8(v.endsWith("\r\n") ? v.substring(0, v.length() - 2) : v));
        }
    }

    private static String utf8(String latin1) {
        return new String(latin1.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
    }

    private static boolean json(List<Input> out, String s) {
        Object v;
        try {
            v = Json.parse(s);
        } catch (IllegalArgumentException e) {
            return false;
        }
        walk(out, v, "", 0);
        return true;
    }

    private static void walk(List<Input> out, Object v, String name, int depth) {
        if (depth > 32) return;
        if (v instanceof String) {
            put(out, "json", name, (String) v);
        } else if (v instanceof List) {
            for (Object x : (List<?>) v) walk(out, x, name, depth + 1);
        } else if (v instanceof Map) {
            for (Map.Entry<String, Object> e : Json.map(v).entrySet()) {
                put(out, "query_name", e.getKey(), e.getKey());
                walk(out, e.getValue(), name.isEmpty() ? e.getKey() : name + "." + e.getKey(), depth + 1);
            }
        }
    }

    /** Keeps the first event for a rule and value, and returns that one when the same thing was seen before. */
    synchronized Map<String, Object> remember(Hit h, Map<String, Object> event) {
        return seen.putIfAbsent(h.rule + "\n" + h.where + "\n" + h.name + "\n" + h.sample, event);
    }
}
