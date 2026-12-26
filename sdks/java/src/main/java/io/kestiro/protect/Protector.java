// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

/** Checks requests and calls, and keeps the connection to Kestiro. */
final class Protector {
    static final String VERSION = "0.1.0";

    /** Checks rule updates. Only Kestiro can sign them. */
    private static final String RELEASE_KEY = "gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4=";

    private static final String[] HIDDEN = {"pass", "secret", "token", "key", "auth", "card", "cvv", "ssn", "pin"};

    private static final class State {
        final Rules rules;
        final Config config;
        final Calls calls;

        State(Rules rules, Config config) {
            this.rules = rules;
            this.config = config;
            this.calls = new Calls(rules);
        }
    }

    private final String url;
    private final boolean connected;
    private String tokenId = "", tokenSecret = "";
    private PublicKey settingsKey;
    private final List<PublicKey> ruleKeys;
    private final Path cache;
    private final boolean loud;
    private final SecureRandom random = new SecureRandom();
    private final BlockingQueue<Map<String, Object>> events = new ArrayBlockingQueue<>(1000);
    private final LongAdder requests = new LongAdder(), callCount = new LongAdder(), blocked = new LongAdder(), micros = new LongAdder(), dropped = new LongAdder();
    private volatile State state;
    private volatile long lastOk = System.nanoTime();
    private volatile boolean closed;

    static String setting(String name) {
        String v = System.getProperty(name.toLowerCase(java.util.Locale.ROOT).replace('_', '.'));
        if (v == null) v = System.getenv(name);
        return v == null ? "" : v.trim();
    }

    /** It fails only for a token that is not complete, never because Kestiro is not reachable. */
    Protector(String url, String token, String mode, String cacheFile, List<PublicKey> ruleKeys) throws IOException, GeneralSecurityException {
        String text;
        try (InputStream in = Protector.class.getResourceAsStream("rules.json")) {
            text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        this.state = new State(new Rules(text), Config.start(mode));
        this.ruleKeys = ruleKeys != null ? ruleKeys : Collections.singletonList(Config.key(Base64.getDecoder().decode(RELEASE_KEY)));
        this.url = url.replaceAll("/+$", "");
        this.cache = cacheFile.isEmpty() ? null : Paths.get(cacheFile).toAbsolutePath();
        this.loud = !setting("KESTIRO_APP_LOG").isEmpty();
        this.connected = !token.isEmpty();
        if (!connected) return;
        String[] p = token.split("\\.", -1);
        if (p.length != 4 || !p[0].equals("kapp1") || p[1].isEmpty() || p[2].isEmpty() || !p[3].matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("the Kestiro app token is not complete");
        }
        if (this.url.isEmpty()) throw new IllegalArgumentException("set KESTIRO_APP_URL to the address Kestiro listens on");
        tokenId = p[1];
        tokenSecret = p[2];
        byte[] k = new byte[32];
        for (int i = 0; i < 32; i++) k[i] = (byte) Integer.parseInt(p[3].substring(2 * i, 2 * i + 2), 16);
        settingsKey = Config.key(k);
        loadCache();
    }

    void start() {
        if (!connected) return;
        thread("kestiro-settings", this::follow);
        thread("kestiro-events", this::send);
        Runtime.getRuntime().addShutdownHook(new Thread(this::close, "kestiro-close"));
    }

    private static void thread(String name, Runnable r) {
        Thread t = new Thread(null, r, name, 0, false);
        t.setDaemon(true);
        t.setContextClassLoader(Protector.class.getClassLoader());
        t.start();
    }

    void close() {
        closed = true;
        flush(true);
    }

    void log(String s) {
        if (loud) System.err.println("kestiro: " + s);
    }

    Config config() {
        return state.config;
    }

    long rulesVersion() {
        return state.rules.version;
    }

    // The connection ------------------------------------------------------------------------------------------------

    private void loadCache() {
        if (cache == null || !Files.exists(cache)) return;
        try {
            apply(Json.map(Json.parse(new String(Files.readAllBytes(cache), StandardCharsets.UTF_8))));
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            log("the saved settings were not used: " + e.getMessage());
        }
    }

    private void saveCache(Map<String, Object> kept) {
        if (cache == null) return;
        try {
            Files.createDirectories(cache.getParent());
            Path tmp = cache.resolveSibling(cache.getFileName() + ".new");
            Files.write(tmp, Json.write(kept).getBytes(StandardCharsets.UTF_8));
            try {
                Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException e) {
                // Windows: the folder decides who may read it.
            }
            Files.move(tmp, cache, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            log("the settings could not be saved: " + e.getMessage());
        }
    }

    /** Checks and takes over new settings and rules. An older version is never accepted. */
    synchronized void apply(Map<String, Object> answer) throws GeneralSecurityException {
        Rules rules = state.rules;
        Config config = state.config;
        if (answer.get("rules") != null) {
            Rules r = Config.openRules(Json.map(answer.get("rules")), ruleKeys);
            if (r.version > rules.version) rules = r;
        }
        if (answer.get("config") != null) {
            Config c = Config.openConfig(Json.map(answer.get("config")), settingsKey);
            if (!c.app.isEmpty() && !c.app.equals(tokenId)) throw new GeneralSecurityException("the settings are for another app");
            if (c.version >= config.version) config = c;
        }
        state = new State(rules, config);
    }

    private static final class Answer {
        int status;
        String text = "";
    }

    private Answer ask(String method, String path, String body, int timeout) throws IOException {
        HttpURLConnection c = (HttpURLConnection) URI.create(url + path).toURL().openConnection(Proxy.NO_PROXY);
        c.setConnectTimeout(5000);
        c.setReadTimeout(timeout);
        c.setInstanceFollowRedirects(false);
        c.setRequestMethod(method);
        c.setRequestProperty("Authorization", "Bearer " + tokenId + "." + tokenSecret);
        c.setRequestProperty("Kestiro-Library", "java/" + VERSION);
        if (body != null) {
            c.setRequestProperty("Content-Type", "application/json");
            c.setDoOutput(true);
            c.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
        }
        Answer a = new Answer();
        a.status = c.getResponseCode();
        try (InputStream in = a.status >= 400 ? c.getErrorStream() : c.getInputStream()) {
            if (in != null) a.text = new String(in.readNBytes(8 << 20), StandardCharsets.UTF_8);
        }
        return a;
    }

    /** Keeps one waiting request open to Kestiro, so a new mode or Stop agents arrives at once. */
    private void follow() {
        long wait = 1000;
        boolean first = true;
        Map<String, Object> kept = new LinkedHashMap<>();
        while (!closed) {
            try {
                String q = first ? "after=0&wait=0" : "after=" + state.config.version + "&wait=25";
                Answer r = ask("GET", "/v1/app/config?" + q + "&rules_after=" + state.rules.version, null, 40000);
                if (r.status == 200) {
                    Map<String, Object> a = Json.map(Json.parse(r.text));
                    apply(a);
                    if (a.get("config") != null) kept.put("config", a.get("config"));
                    if (a.get("rules") != null) kept.put("rules", a.get("rules"));
                    saveCache(kept);
                } else if (r.status != 204) {
                    throw new IOException("answer " + r.status);
                }
                first = false;
                wait = 1000;
                lastOk = System.nanoTime();
            } catch (IOException | GeneralSecurityException | RuntimeException e) {
                if (closed) return;
                log("could not read the settings: " + e.getMessage());
                try {
                    Thread.sleep(wait);
                } catch (InterruptedException x) {
                    return;
                }
                wait = Math.min(2 * wait, 15000);
            }
        }
    }

    private final List<Map<String, Object>> batch = new ArrayList<>();
    private long lastStats;

    private void send() {
        try {
            while (!closed) {
                Map<String, Object> e = events.poll(500, TimeUnit.MILLISECONDS);
                synchronized (batch) {
                    if (e != null) batch.add(e);
                }
                if (!flush(false)) Thread.sleep(500);
            }
        } catch (InterruptedException e) {
            log("the sender was stopped");
        }
    }

    /** Posts events in small batches. Events wait in memory while Kestiro is away; when the queue is full, new ones are counted and dropped. */
    private boolean flush(boolean last) {
        if (!connected) return true;
        synchronized (batch) {
            boolean stats = last || System.nanoTime() - lastStats > 15_000_000_000L || lastStats == 0;
            events.drainTo(batch, Math.max(0, 200 - batch.size()));
            if (batch.isEmpty() && !stats) return true;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("library", "java/" + VERSION);
            m.put("pid", ProcessHandle.current().pid());
            m.put("program", Text.clip(System.getProperty("sun.java.command", "java").split(" ", 2)[0].replaceAll(".*[/\\\\]", ""), 100));
            m.put("dropped", dropped.sum());
            m.put("requests", requests.sum());
            m.put("calls", callCount.sum());
            m.put("blocked", blocked.sum());
            m.put("micros", micros.sum());
            m.put("events", batch);
            try {
                if (ask("POST", "/v1/app/events", Json.write(m), last ? 2000 : 5000).status >= 500) return false;
            } catch (IOException e) {
                return false;
            }
            batch.clear();
            lastStats = System.nanoTime();
            return true;
        }
    }

    // Decisions -----------------------------------------------------------------------------------------------------

    /** Blocking falls back to watching when Kestiro has been away longer than the customer allows. */
    private boolean lost(Config c) {
        return connected && c.onLoss.equals("monitor") && System.nanoTime() - lastOk > c.lossAfter * 1_000_000_000L;
    }

    private String eventId() {
        byte[] b = new byte[9];
        random.nextBytes(b);
        StringBuilder s = new StringBuilder("evt_");
        for (byte x : b) s.append(String.format("%02x", x));
        return s.toString();
    }

    private static String sample(Hit h) {
        String n = Text.lower(h.name);
        for (String s : HIDDEN) if (n.contains(s)) return "[hidden]";
        return h.sample;
    }

    /** Records hits and returns the event of the first one that blocks. */
    private Map<String, Object> decide(State st, Request rq, String call, List<Hit> hits) {
        Map<String, Object> stop = null;
        boolean lost = lost(st.config);
        for (Hit h : hits) {
            String m = !h.tempRule.isEmpty() ? h.monitorOnly ? "monitor" : "block" : st.config.modeFor(rq.method, rq.path, call, h.rule, h.category);
            if (m.equals("off")) continue;
            boolean block = m.equals("block") && !h.monitorOnly && !lost;
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("id", eventId());
            e.put("at", Instant.now().toString());
            e.put("rule", h.rule);
            e.put("category", h.category);
            e.put("severity", h.severity);
            e.put("title", h.title);
            e.put("action", block ? "blocked" : "logged");
            e.put("mode", m);
            e.put("call", call);
            e.put("method", rq.method);
            e.put("host", rq.host);
            e.put("path", rq.path);
            e.put("where", h.where);
            e.put("param", h.name);
            e.put("sample", sample(h));
            e.put("client_ip", rq.clientIp);
            e.put("user_agent", Text.clip(rq.userAgent, 300));
            e.put("agent_id", rq.agentId);
            e.put("session_id", rq.sessionId);
            e.put("user", rq.user);
            e.put("credential", rq.credential);
            e.put("request_id", rq.id);
            e.put("temp_rule", h.tempRule);
            // One request often opens the same file or sends the same statement twice. That is one event.
            Map<String, Object> same = rq.remember(h, e);
            if (same != null) {
                if (stop == null && "blocked".equals(same.get("action"))) stop = same;
                continue;
            }
            if (block) {
                blocked.increment();
                if (stop == null) stop = e;
            }
            if (connected && !events.offer(e)) dropped.increment();
        }
        return stop;
    }

    boolean agentStopped(Request rq) {
        Config c = state.config;
        return !rq.agentId.isEmpty() && (c.stopped || c.stoppedAgents.contains(rq.agentId));
    }

    /** Checks the values of a request and returns the event that stops it, or null. */
    Map<String, Object> request(Request rq, List<Input> inputs, boolean count) {
        State st = state;
        if (st.config.off) return null;
        long start = System.nanoTime();
        List<Hit> hits = new ArrayList<>(st.config.hasTemp() ? st.config.matchTemp(st.rules, rq.method, rq.path, inputs, Instant.now()) : Collections.emptyList());
        hits.addAll(st.rules.scan(inputs));
        Map<String, Object> stop = hits.isEmpty() ? null : decide(st, rq, "", hits);
        if (count) requests.increment();
        micros.add((System.nanoTime() - start) / 1000);
        return stop;
    }

    /** Looks at one dangerous call made while a request is handled and returns the event that stops it, or null. */
    Map<String, Object> call(Request rq, Call c) {
        State st = state;
        if (st.config.off) return null;
        long start = System.nanoTime();
        c.allowHosts = st.config.allowHosts;
        Hit h = st.calls.check(rq.inputs(), c);
        Map<String, Object> stop = h == null ? null : decide(st, rq, c.kind, Collections.singletonList(h));
        callCount.increment();
        micros.add((System.nanoTime() - start) / 1000);
        return stop;
    }

    /** Reports whether a request value named this host. */
    static boolean chose(Request rq, String host) {
        String h = Text.lower(host);
        for (Input in : rq.inputs()) if (in.value.length() > 1 && Calls.hostFrom(Text.lower(in.value), h)) return true;
        return false;
    }
}
