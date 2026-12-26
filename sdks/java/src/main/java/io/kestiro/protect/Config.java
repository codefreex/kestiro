// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** The signed set of choices a customer made in Kestiro. */
final class Config {
    static final String FORMAT = "kestiro-app-config/1";

    /** Modes for one route and everything below it. */
    private static final class Route {
        String path, method, mode;
        Map<String, Object> calls;
    }

    /** A temporary block rule that stands in for a fix. */
    private static final class Temp {
        String id, title, attack, method, path, match, param, mode;
        Pattern allow;
        Instant until;
    }

    final long version;
    final String app;
    final String mode;
    final Map<String, Object> calls;
    final Map<String, Object> rules;
    final List<String> allowHosts;
    final List<String> stoppedAgents;
    final int maxBody;
    final String onLoss;
    final int lossAfter;
    final boolean stopped;
    final boolean off;
    private final List<Route> routes = new ArrayList<>();
    private final List<Temp> temps = new ArrayList<>();

    Config(Map<String, Object> d) {
        if (!FORMAT.equals(d.get("format"))) throw new IllegalArgumentException("read settings: unknown format");
        version = Json.num(d.get("version"));
        app = Json.str(d.get("app"));
        String m = Json.str(d.get("mode"));
        mode = m.equals("block") || m.equals("off") ? m : "monitor";
        calls = Json.map(d.get("calls"));
        rules = Json.map(d.get("rules"));
        allowHosts = Json.strings(d.get("allow_hosts"));
        stoppedAgents = Json.strings(d.get("stopped_agents"));
        long n = Json.num(d.get("max_body"));
        maxBody = n > 0 ? (int) Math.min(n, 64 << 20) : 1 << 20;
        onLoss = Json.str(d.get("on_loss"));
        lossAfter = Json.num(d.get("loss_after")) > 0 ? (int) Json.num(d.get("loss_after")) : 60;
        stopped = Boolean.TRUE.equals(d.get("stopped"));
        off = Boolean.TRUE.equals(d.get("off"));
        for (Object o : Json.list(d.get("routes"))) {
            Map<String, Object> x = Json.map(o);
            Route r = new Route();
            r.path = Json.str(x.get("path"));
            r.method = Json.str(x.get("method"));
            r.mode = Json.str(x.get("mode"));
            r.calls = Json.map(x.get("calls"));
            routes.add(r);
        }
        for (Object o : Json.list(d.get("temp_rules"))) {
            Map<String, Object> x = Json.map(o);
            Temp t = new Temp();
            t.id = Json.str(x.get("id"));
            t.title = Json.str(x.get("title"));
            t.attack = Json.str(x.get("attack"));
            t.method = Json.str(x.get("method"));
            t.path = Json.str(x.get("path"));
            t.match = Json.str(x.get("path_match"));
            t.param = Json.str(x.get("param"));
            t.mode = Json.str(x.get("mode"));
            if (!Json.str(x.get("allow_pattern")).isEmpty()) t.allow = Text.pattern("(?:" + Json.str(x.get("allow_pattern")) + ")");
            if (!Json.str(x.get("expires_at")).isEmpty()) t.until = java.time.OffsetDateTime.parse(Json.str(x.get("expires_at"))).toInstant();
            temps.add(t);
        }
    }

    static Config start(String mode) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("format", FORMAT);
        d.put("mode", mode);
        return new Config(d);
    }

    private static String cut(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }

    private static boolean covers(String route, String path) {
        String r = cut(route);
        return r.isEmpty() || route.equals(path) || path.equals(r) || path.startsWith(r + "/");
    }

    /**
     * The mode for a rule on a route. call is empty for a check of the request itself. The most specific choice wins:
     * this kind of call on this route, the route, this kind of call, the rule, its category, then the default. Turning
     * a kind of call off applies everywhere except where a route says otherwise for that same kind.
     */
    String modeFor(String method, String path, String call, String rule, String category) {
        if (off) return "off";
        String routeMode = "", routeCall = "";
        int bestMode = -1, bestCall = -1;
        for (Route r : routes) {
            if (!r.method.isEmpty() && !r.method.equalsIgnoreCase(method) || !covers(r.path, path)) continue;
            if (!r.mode.isEmpty() && r.path.length() > bestMode) {
                routeMode = r.mode;
                bestMode = r.path.length();
            }
            String m = call.isEmpty() ? "" : Json.str(r.calls.get(call));
            if (!m.isEmpty() && r.path.length() > bestCall) {
                routeCall = m;
                bestCall = r.path.length();
            }
        }
        if (!routeCall.isEmpty()) return routeCall;
        String m = call.isEmpty() ? "" : Json.str(calls.get(call));
        if (m.equals("off")) return "off";
        if (!routeMode.isEmpty()) return routeMode;
        if (!m.isEmpty()) return m;
        m = Json.str(rules.get(rule));
        if (m.isEmpty()) m = Json.str(rules.get(category));
        return m.isEmpty() ? mode : m;
    }

    private static boolean namesParam(String name, String param) {
        String n = Text.lower(name), p = Text.lower(param);
        return n.equals(p) || n.endsWith("." + p);
    }

    boolean hasTemp() {
        return !temps.isEmpty();
    }

    /** The temporary block rules the request breaks. */
    List<Hit> matchTemp(Rules r, String method, String path, List<Input> inputs, Instant now) {
        List<Hit> out = new ArrayList<>();
        for (Temp t : temps) {
            if (t.mode.equals("off") || t.until != null && !now.isBefore(t.until) || !t.method.isEmpty() && !t.method.equalsIgnoreCase(method)) continue;
            if (t.match.equals("exact") ? !path.equals(t.path) && !path.equals(cut(t.path)) : !covers(t.path, path)) continue;
            Hit h = new Hit("temporary:" + t.id, "temporary_rule", "high", t.title, !t.mode.equals("block"));
            h.tempRule = t.id;
            if (t.attack.equals("all")) {
                h.where = "path";
                out.add(h);
                continue;
            }
            if (t.param.isEmpty()) {
                for (Hit m : r.scan(inputs)) {
                    if (!m.category.equals(t.attack)) continue;
                    h.where = m.where;
                    h.name = m.name;
                    h.sample = m.sample;
                    out.add(h);
                    break;
                }
                continue;
            }
            for (Input in : inputs) {
                if (in.where.equals("header") || in.where.equals("path") || in.where.equals("query_name") || in.where.equals("body") || !namesParam(in.name, t.param)) continue;
                boolean bad = t.allow != null && !t.allow.matcher(in.value).matches();
                if (!bad) {
                    Rules.Norm n = r.normalize(in.value);
                    Rules.Strict s = r.strict.get(t.attack);
                    if (s != null) bad = s.re.matcher(n.form(s.form)).find() || t.attack.equals("path_traversal") && n.hadNul;
                    else if (t.attack.equals("server_side_request_forgery")) bad = !r.address(in.name, n.decoded).isEmpty();
                }
                if (bad) {
                    out.add(h.at(in, in.value));
                    break;
                }
            }
        }
        return out;
    }

    // Signed files --------------------------------------------------------------------------------------------------

    static PublicKey key(byte[] raw) throws GeneralSecurityException {
        if (raw.length != 32) throw new GeneralSecurityException("the key is not complete");
        byte[] y = new byte[32];
        for (int i = 0; i < 32; i++) y[i] = raw[31 - i];
        boolean odd = (y[0] & 0x80) != 0;
        y[0] &= 0x7f;
        return KeyFactory.getInstance("Ed25519").generatePublic(new EdECPublicKeySpec(NamedParameterSpec.ED25519, new EdECPoint(odd, new BigInteger(1, y))));
    }

    /** Checks the signature. The purpose is part of what is signed, so rules can never be passed off as settings. */
    private static String open(Map<String, Object> envelope, String purpose, PublicKey key) throws GeneralSecurityException {
        byte[] b = Base64.getDecoder().decode(Json.str(envelope.get("payload")));
        Signature s = Signature.getInstance("Ed25519");
        s.initVerify(key);
        s.update((purpose + "\n").getBytes(StandardCharsets.UTF_8));
        s.update(b);
        if (!s.verify(Base64.getDecoder().decode(Json.str(envelope.get("sig"))))) throw new GeneralSecurityException("the signature does not match");
        return new String(b, StandardCharsets.UTF_8);
    }

    static Config openConfig(Map<String, Object> envelope, PublicKey key) throws GeneralSecurityException {
        return new Config(Json.map(Json.parse(open(envelope, FORMAT, key))));
    }

    static Rules openRules(Map<String, Object> envelope, List<PublicKey> keys) throws GeneralSecurityException {
        GeneralSecurityException last = new GeneralSecurityException("no key");
        for (PublicKey k : keys) {
            String text;
            try {
                text = open(envelope, Rules.FORMAT, k);
            } catch (GeneralSecurityException e) {
                last = e;
                continue;
            }
            return new Rules(text);
        }
        throw last;
    }
}
