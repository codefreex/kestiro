// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.session;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * Without a database server: SQLite in memory. mvn test runs it. The proof folder runs every library
 * against real servers.
 */
public final class SessionCheck {
    public static void main(String[] args) throws Exception {
        statementsAreTheSharedOnes();
        sessionIdIsChecked();
        onlyTheAgentsWorkIsMarked();
        withoutKestiroTheWorkJustRuns();
        System.out.println("ok      4 checks");
    }

    private static void same(Object want, Object got) {
        if (!want.equals(got)) {
            throw new AssertionError("got " + got + ", want " + want);
        }
    }

    private static void refused(String part, AgentSession.Body<?> f) {
        try {
            f.call();
        } catch (Exception e) {
            if (String.valueOf(e.getMessage()).contains(part)) {
                return;
            }
            throw new AssertionError(e);
        }
        throw new AssertionError("nothing was thrown, want: " + part);
    }

    private static void statementsAreTheSharedOnes() throws Exception {
        String shared = Files.readString(Path.of("..", "statements.json"));
        for (String engine : List.of("postgresql", "mysql", "sqlite")) {
            List<String> all = new ArrayList<>(Statements.MARK.get(engine));
            all.addAll(Statements.CLEAR.get(engine));
            all.add(Statements.RECORDING.get(engine));
            for (String q : all) {
                same(true, shared.contains('"' + q + '"'));
            }
        }
        refused("not available for oracle", () -> AgentSession.markStatements("oracle", "ses_1"));
    }

    private static void sessionIdIsChecked() {
        for (String bad : new String[] {"a'b", "a b", "", null, "a\n", "x".repeat(129), "'; DROP TABLE work; --"}) {
            refused("Kestiro: a session id", () -> AgentSession.markStatements("mysql", bad));
        }
        same(true, AgentSession.markStatements("MariaDB", "ses_1").get(0).endsWith("'ses_1'"));
    }

    private static void execute(Connection c, String... all) throws SQLException {
        for (String q : all) {
            try (Statement st = c.createStatement()) {
                st.execute(q);
            }
        }
    }

    private static int add(Connection c, String kind) throws SQLException {
        execute(c, "INSERT INTO work(kind) VALUES ('" + kind + "')");
        return 1;
    }

    /** What Kestiro sets up on SQLite, reduced to what the mark touches. */
    private static Connection database(boolean withKestiro) throws SQLException {
        Connection c = DriverManager.getConnection("jdbc:sqlite::memory:");
        execute(c, "CREATE TABLE work(id INTEGER PRIMARY KEY, kind TEXT)", "CREATE TABLE history(id INTEGER, session TEXT, actor TEXT, txid INTEGER)");
        if (withKestiro) {
            execute(c, "CREATE TABLE kestiro_session(id INTEGER PRIMARY KEY CHECK (id = 1), session_id TEXT, actor TEXT, txid INTEGER NOT NULL DEFAULT 0)",
                    "INSERT INTO kestiro_session(id) VALUES (1)",
                    "CREATE TRIGGER work_ai AFTER INSERT ON work BEGIN INSERT INTO history SELECT NEW.id, session_id, actor, txid FROM kestiro_session; END");
        }
        return c;
    }

    private static void onlyTheAgentsWorkIsMarked() throws Exception {
        try (Connection db = database(true)) {
            same(true, AgentSession.recording(db));
            same(7, AgentSession.run(db, "ses_a", c -> {
                add(c, "agent");
                AgentSession.run(c, "ses_b", inner -> add(inner, "inner"));
                refused("no", () -> AgentSession.run(c, "ses_c", inner -> {
                    add(inner, "lost");
                    throw new IllegalStateException("no");
                }));
                add(c, "agent");
                return 7;
            }));
            add(db, "person");
            refused("stop", () -> AgentSession.run(db, "ses_a", c -> {
                add(c, "lost");
                throw new IllegalStateException("stop");
            }));
            add(db, "person");
            db.setAutoCommit(false);
            add(db, "person");
            AgentSession.run(db, "ses_d", c -> add(c, "agent"));
            add(db, "person");
            db.commit();
            db.setAutoCommit(true);
            List<String> got = new ArrayList<>();
            try (Statement st = db.createStatement();
                    ResultSet r = st.executeQuery("SELECT session, actor, txid FROM history ORDER BY id")) {
                while (r.next()) {
                    got.add(r.getString(1) + " " + r.getString(2) + " " + r.getInt(3));
                }
            }
            same(List.of("ses_a agent 1", "ses_b agent 1", "ses_a agent 1", "null null 1", "null null 1", "null null 1", "ses_d agent 2", "null null 2"), got);
        }
    }

    private static void withoutKestiroTheWorkJustRuns() throws Exception {
        try (Connection db = database(false)) {
            same(false, AgentSession.recording(db));
            same(1, AgentSession.run(db, "ses_a", c -> add(c, "agent")));
        }
    }
}
