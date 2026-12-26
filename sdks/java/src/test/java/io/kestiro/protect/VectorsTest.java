// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/** The shared cases of sdks/spec. Every language gives the same answers. */
class VectorsTest {
    private static String read(String name) throws IOException {
        return Files.readString(Paths.get(System.getProperty("spec"), name));
    }

    private static Map<String, Object> spec(String name) throws IOException {
        return Json.map(Json.parse(read(name)));
    }

    private static List<Input> inputs(Object list) {
        List<Input> out = new ArrayList<>();
        for (Object o : Json.list(list)) {
            Map<String, Object> i = Json.map(o);
            out.add(new Input(Json.str(i.get("where")), Json.str(i.get("name")), Json.str(i.get("value"))));
        }
        return out;
    }

    @Test
    void theBuiltInRulesAreTheSharedOnes() throws IOException {
        assertEquals(read("rules.json"), new String(getClass().getResourceAsStream("rules.json").readAllBytes(), StandardCharsets.UTF_8));
    }

    @Test
    void requests() throws IOException {
        Rules r = new Rules(read("rules.json"));
        List<String> bad = new ArrayList<>();
        List<?> cases = Json.list(spec("vectors.json").get("request"));
        for (Object o : cases) {
            Map<String, Object> c = Json.map(o);
            TreeSet<String> got = new TreeSet<>();
            for (Hit h : r.scan(inputs(List.of(c.get("input"))))) got.add(h.rule);
            if (!got.equals(new TreeSet<>(Json.strings(c.get("rules"))))) bad.add(Json.write(c.get("input")) + " got " + got + " want " + c.get("rules"));
        }
        assertTrue(cases.size() > 100);
        assertEquals(List.of(), bad);
    }

    @Test
    void calls() throws IOException {
        Rules rules = new Rules(read("rules.json"));
        Calls r = new Calls(rules);
        List<String> bad = new ArrayList<>();
        List<?> cases = Json.list(spec("vectors.json").get("calls"));
        for (Object o : cases) {
            Map<String, Object> c = Json.map(o), d = Json.map(c.get("call"));
            Call call = new Call(Json.str(d.get("kind")), Json.str(d.get("text")));
            call.args = Json.strings(d.get("args"));
            call.dialect = Json.str(d.get("dialect"));
            call.platform = Json.str(d.get("platform"));
            call.format = Json.str(d.get("format"));
            call.resolved = Json.strings(d.get("resolved"));
            call.allowHosts = Json.strings(d.get("allow_hosts"));
            Hit h = r.check(inputs(c.get("inputs")), call);
            boolean wantMonitor = Boolean.TRUE.equals(c.get("monitor")), monitor = h != null && h.monitorOnly;
            if (!Json.str(c.get("want")).equals(h == null ? "" : h.rule) || h != null && c.containsKey("monitor") && monitor != wantMonitor) {
                bad.add(Json.write(c) + " got " + (h == null ? null : h.rule + " " + h.monitorOnly));
            }
        }
        assertTrue(cases.size() > 100);
        assertEquals(List.of(), bad);
    }

    @Test
    void signedSettings() throws IOException, GeneralSecurityException {
        Map<String, Object> s = spec("settings-vectors.json");
        PublicKey key = Config.key(Base64.getDecoder().decode(Json.str(s.get("public_key"))));
        assertEquals(5, Config.openConfig(Json.map(s.get("signed")), key).version);
        assertThrows(GeneralSecurityException.class, () -> Config.openConfig(Json.map(s.get("changed")), key));
        assertThrows(GeneralSecurityException.class, () -> Config.openRules(Json.map(s.get("as_rules")), List.of(key)));
        assertThrows(GeneralSecurityException.class, () -> Config.openRules(Json.map(s.get("signed")), List.of(key)));
        assertTrue(Config.openRules(Json.map(s.get("new_rules")), List.of(key)).version > new Rules(read("rules.json")).version);
    }

    @Test
    void modesAndTemporaryRules() throws IOException {
        Map<String, Object> s = spec("settings-vectors.json");
        Config c = new Config(Json.map(s.get("config")));
        for (Object o : Json.list(s.get("modes"))) {
            Map<String, Object> m = Json.map(o);
            assertEquals(m.get("want"), c.modeFor(Json.str(m.get("method")), Json.str(m.get("path")), Json.str(m.get("call")), Json.str(m.get("rule")),
                Json.str(m.get("category"))), Json.write(m));
        }
        Rules r = new Rules(read("rules.json"));
        for (Object o : Json.list(s.get("temp"))) {
            Map<String, Object> t = Json.map(o);
            List<String> got = new ArrayList<>();
            for (Hit h : c.matchTemp(r, Json.str(t.get("method")), Json.str(t.get("path")), inputs(t.get("inputs")), Instant.now())) got.add(h.rule);
            assertEquals(Json.strings(t.get("want")), got, Json.write(t));
        }
    }

    @Test
    void onlyNewerSignedSettingsAreTaken() throws Exception {
        Map<String, Object> s = spec("settings-vectors.json");
        PublicKey key = Config.key(Base64.getDecoder().decode(Json.str(s.get("public_key"))));
        Protector p = new Protector("http://127.0.0.1:1", Json.str(s.get("token")), "", "", Collections.singletonList(key));
        assertEquals("monitor", p.config().mode);
        long built = p.rulesVersion();
        p.apply(Map.of("config", s.get("signed"), "rules", s.get("new_rules")));
        assertEquals(5, p.config().version);
        assertTrue(p.rulesVersion() > built);
        assertThrows(GeneralSecurityException.class, () -> p.apply(Map.of("config", s.get("changed"))));
        assertThrows(IllegalArgumentException.class, () -> new Protector("http://127.0.0.1:1", "kapp1.a.b", "", "", null));
    }

    @Test
    void bodies() {
        List<Input> in = new ArrayList<>();
        Request.body(in, "application/json", "{\"a\":{\"b\":[\"x y\"]},\"n\":1}".getBytes(StandardCharsets.UTF_8));
        assertTrue(in.stream().anyMatch(i -> i.where.equals("json") && i.name.equals("a.b") && i.value.equals("x y")));
        in.clear();
        Request.body(in, "multipart/form-data; boundary=b", ("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../../x\"\r\n\r\nz\r\n--b\r\n"
            + "Content-Disposition: form-data; name=\"t\"\r\n\r\nhi there\r\n--b--\r\n").getBytes(StandardCharsets.UTF_8));
        assertTrue(in.stream().anyMatch(i -> i.where.equals("multipart_filename") && i.value.equals("../../x")));
        assertTrue(in.stream().anyMatch(i -> i.where.equals("multipart") && i.name.equals("t") && i.value.equals("hi there")));
        Request rq = new Request("POST", "/x");
        rq.header("Content-Length", "6");
        rq.header("Content-Type", "application/x-www-form-urlencoded");
        rq.header("Cookie", "sessionid=abc; theme=dark");
        assertFalse(rq.body("a=%27".getBytes(StandardCharsets.UTF_8), 0, 5, 100));
        assertTrue(rq.body("b".getBytes(StandardCharsets.UTF_8), 0, 1, 100));
        assertTrue(rq.inputs().stream().anyMatch(i -> i.where.equals("form") && i.value.equals("'b")));
        assertEquals("session", rq.credential.get("kind"));
        assertFalse(Json.write(rq.credential).contains("abc"));
    }
}
