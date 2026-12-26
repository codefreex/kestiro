// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.protect;

import io.kestiro.protect.boot.Bridge;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.RunnableFuture;
import java.util.function.Supplier;

/** Stands behind every added check. Each one does nothing unless a request is being handled. */
final class Hooks extends Bridge {
    static volatile Hooks installed;

    private static final class Now {
        final Request rq;
        boolean busy;

        Now(Request rq) {
            this.rq = rq;
        }
    }

    private static final ThreadLocal<Now> NOW = new ThreadLocal<>();
    private static final String PLATFORM = System.getProperty("os.name", "").startsWith("Windows") ? "windows" : "";

    final Protector protector;

    Hooks(Protector p) {
        protector = p;
    }

    static Request current() {
        Now n = NOW.get();
        return n == null ? null : n.rq;
    }

    private void fault(Throwable e) {
        // A fault in this library must never break the app.
        protector.log("a check failed: " + e);
    }

    // Requests ------------------------------------------------------------------------------------------------------

    @Override
    public boolean handling() {
        return NOW.get() != null;
    }

    /** Returns true when the request must not reach the app. */
    @Override
    public boolean enter(Object req, Object res) {
        if (NOW.get() != null || protector.config().off) return false;
        try {
            Servlets s = Servlets.of(req);
            if (s == null) return false;
            Request rq = s.known(req);
            boolean fresh = rq == null;
            if (fresh) rq = s.open(req);
            NOW.set(new Now(rq));
            if (!fresh) return false; // a second pass: an error page or an answer that is finished later
            if (protector.agentStopped(rq)) {
                s.refuse(res, "text/plain; charset=utf-8", "Stop agents is on. This agent's request was not run.");
                NOW.remove();
                return true;
            }
            rq.stop = protector.request(rq, rq.inputs(), true);
            if (rq.stop == null) return false;
            NOW.remove();
            return s.refuse(req, res, Json.str(rq.stop.get("id")));
        } catch (ReflectiveOperationException | IOException | RuntimeException | LinkageError e) {
            NOW.remove();
            fault(e);
            return false;
        }
    }

    /** Returns true when the error the app is ending with was answered here. */
    @Override
    public boolean leave(Object req, Object res) {
        Now n = NOW.get();
        if (n == null) return false;
        NOW.remove();
        if (n.rq.stop == null) return false;
        try {
            Servlets s = Servlets.of(req);
            return s != null && s.refuse(req, res, Json.str(n.rq.stop.get("id")));
        } catch (ReflectiveOperationException | IOException | RuntimeException e) {
            fault(e);
            return false;
        }
    }

    @Override
    public void body(byte[] b, int off, int n) {
        Now now = NOW.get();
        if (now == null || now.busy) return;
        Map<String, Object> stop = null;
        now.busy = true;
        try {
            if (now.rq.body(b, off, n, protector.config().maxBody)) stop = protector.request(now.rq, fromBody(now.rq), false);
        } catch (RuntimeException e) {
            fault(e);
        } finally {
            now.busy = false;
        }
        refuse(now, stop);
    }

    private static List<Input> fromBody(Request rq) {
        List<Input> out = new ArrayList<>();
        for (Input in : rq.inputs()) {
            if (!in.where.equals("header") && !in.where.equals("cookie") && !in.where.equals("query") && !in.where.equals("path")) out.add(in);
        }
        return out;
    }

    @Override
    public void field(String name, Object value) {
        Now n = NOW.get();
        if (n != null && value instanceof String) n.rq.field(name, (String) value);
    }

    // Calls ---------------------------------------------------------------------------------------------------------

    private static void refuse(Now n, Map<String, Object> stop) {
        if (stop == null) return;
        n.rq.stop = stop;
        throw new KestiroBlocked(Json.str(stop.get("id")));
    }

    private static Now idle() {
        Now n = NOW.get();
        return n == null || n.busy ? null : n;
    }

    private void check(Now n, Call c) {
        Map<String, Object> stop = null;
        n.busy = true;
        try {
            stop = protector.call(n.rq, c);
        } catch (RuntimeException | StackOverflowError e) {
            fault(e);
        } finally {
            n.busy = false;
        }
        refuse(n, stop);
    }

    @Override
    public void sql(Object target, String sql) {
        Now n = idle();
        if (n == null || sql == null || sql == n.rq.lastSql) return;
        n.rq.lastSql = sql;
        Call c = new Call("sql", sql);
        String t = target.getClass().getName();
        c.dialect = t.startsWith("org.postgresql.") || t.startsWith("com.impossibl.postgres.") ? "postgres"
            : t.startsWith("com.mysql.") || t.startsWith("org.mariadb.") ? "mysql"
            : t.startsWith("org.sqlite.") ? "sqlite"
            : t.startsWith("com.microsoft.sqlserver.") || t.startsWith("net.sourceforge.jtds.") ? "mssql" : "";
        try {
            check(n, c);
        } catch (KestiroBlocked e) {
            n.rq.lastSql = null; // the same statement is refused every time
            throw e;
        }
    }

    @Override
    public void program(List<String> command) {
        Now n = idle();
        if (n == null || command == null || command.isEmpty()) return;
        Call c = new Call("shell", "");
        c.platform = PLATFORM;
        c.args = new ArrayList<>();
        for (String a : command) c.args.add(a == null ? "" : a);
        check(n, c);
    }

    @Override
    public void file(Object path) {
        Now n = idle();
        if (n != null && path != null) check(n, new Call("file", path.toString()));
    }

    @Override
    public void url(String url) {
        Now n = idle();
        if (n != null && url != null) check(n, new Call("web", url));
    }

    /** Looks at the address a new connection really goes to, before anything is sent. */
    @Override
    public void connect(Object address) {
        Now n = idle();
        if (n == null || !(address instanceof InetSocketAddress)) return;
        InetSocketAddress a = (InetSocketAddress) address;
        String host = a.getHostString();
        if (host == null || host.isEmpty()) return;
        Call c = new Call("web", "http://" + (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + a.getPort() + "/");
        if (a.getAddress() != null) c.resolved = Collections.singletonList(a.getAddress().getHostAddress());
        check(n, c);
    }

    @Override
    public void lookup(String name) {
        Now n = idle();
        if (n == null || name == null || !name.contains("://") && !Rules.SCHEME.matcher(Text.lower(name)).find()) return;
        if (Text.lower(name).startsWith("java:")) return;
        Call c = new Call("web", name);
        c.format = "jndi";
        check(n, c);
    }

    @Override
    public void template(Object text) {
        Now n = idle();
        if (n == null || text == null) return;
        if (text instanceof StringReader) {
            try {
                StringReader r = (StringReader) text;
                r.mark(0);
                StringWriter w = new StringWriter();
                r.transferTo(w);
                r.reset();
                text = w.toString();
            } catch (IOException e) {
                return; // closed already
            }
        }
        if (text instanceof CharSequence) check(n, new Call("template", text.toString()));
    }

    @Override
    public void javaClass(String name) {
        Now n = idle();
        if (n == null || name == null) return;
        while (name.startsWith("[")) name = name.substring(1);
        if (name.startsWith("L") && name.endsWith(";")) name = name.substring(1, name.length() - 1);
        Call c = new Call("deserialize", name);
        c.format = "java";
        check(n, c);
    }

    @Override
    public void yaml(Object text) {
        Now n = idle();
        if (n == null || !(text instanceof String)) return;
        Call c = new Call("deserialize", (String) text);
        c.format = "yaml";
        check(n, c);
    }

    // Work the request hands to other threads ------------------------------------------------------------------------

    /** Work that sorts itself, or that newTaskFor has prepared, is left as it is. */
    @Override
    public Runnable wrap(Runnable r) {
        Now n = NOW.get();
        if (n == null || r == null || r instanceof Comparable || r instanceof RunnableFuture || r instanceof Carried) return r;
        return new Carried(n.rq, r);
    }

    private static final class Carried implements Runnable {
        private final Request rq;
        private final Runnable r;

        Carried(Request rq, Runnable r) {
            this.rq = rq;
            this.r = r;
        }

        @Override
        public void run() {
            Now before = NOW.get();
            NOW.set(new Now(rq));
            try {
                r.run();
            } finally {
                back(before);
            }
        }

        @Override
        public boolean equals(Object o) {
            return o == this || r.equals(o instanceof Carried ? ((Carried) o).r : o);
        }

        @Override
        public int hashCode() {
            return r.hashCode();
        }
    }

    private static void back(Now n) {
        if (n == null) NOW.remove();
        else NOW.set(n);
    }

    @Override
    public <T> Supplier<T> wrap(Supplier<T> s) {
        Now n = NOW.get();
        if (n == null || s == null) return s;
        return () -> {
            Now before = NOW.get();
            NOW.set(new Now(n.rq));
            try {
                return s.get();
            } finally {
                back(before);
            }
        };
    }

    @Override
    public <T> Callable<T> wrap(Callable<T> c) {
        Now n = NOW.get();
        if (n == null || c == null) return c;
        return () -> {
            Now before = NOW.get();
            NOW.set(new Now(n.rq));
            try {
                return c.call();
            } finally {
                back(before);
            }
        };
    }
}
