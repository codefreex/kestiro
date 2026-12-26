// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.session;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/**
 * Marks the work of an AI agent in a database, so that Kestiro Recovery can tell it from the work of
 * people and undo only the agent's changes.
 *
 * <pre>{@code
 * AgentSession.run(dataSource, "ses_42", connection -> {
 *     try (var st = connection.createStatement()) {
 *         return st.executeUpdate("UPDATE orders SET status = 'refunded' WHERE id = 7");
 *     }
 * });
 * }</pre>
 *
 * Works with the JDBC drivers of PostgreSQL, MySQL, MariaDB and SQLite, and with everything that uses
 * their connections (jOOQ, MyBatis, JdbcTemplate). For JPA see {@link JpaAgentSession}, for Spring see
 * {@link SpringAgentSession}.
 */
public final class AgentSession {
    /** Work with a connection that may fail. */
    @FunctionalInterface
    public interface Work<T> {
        T apply(Connection connection) throws Exception;
    }

    @FunctionalInterface
    interface Body<T> {
        T call() throws Exception;
    }

    private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}");
    private static final Pattern NOT_RECORDED = Pattern.compile("no such table: (main\\.)?kestiro_session");

    private AgentSession() {}

    /**
     * Runs work in one transaction on a connection of its own, marked as the agent's, and returns what
     * it returns. When it throws, everything in it is undone. A null session id takes the one Kestiro
     * Guard gave this program (KESTIRO_GUARD_SESSION).
     */
    public static <T> T run(DataSource source, String sessionId, Work<T> work) throws Exception {
        sessionId(sessionId);
        try (Connection c = source.getConnection()) {
            if (c.getAutoCommit()) {
                return run(c, sessionId, work);
            }
            c.rollback(); // the pool gives connections out like this: nothing is open
            return commit(c, sessionId, work);
        }
    }

    /**
     * Runs work in one transaction on this connection. When the connection does not commit by itself
     * (setAutoCommit(false)), its transaction is the caller's: the work becomes a part of it, only that
     * part is the agent's, and the caller commits.
     */
    public static <T> T run(Connection c, String sessionId, Work<T> work) throws Exception {
        sessionId(sessionId);
        if (c.getAutoCommit()) {
            c.setAutoCommit(false);
            try {
                return commit(c, sessionId, work);
            } finally {
                if (!c.isClosed()) {
                    c.setAutoCommit(true);
                }
            }
        }
        Savepoint point = c.setSavepoint();
        try {
            T result = marked(c, sessionId, false, () -> work.apply(c));
            c.releaseSavepoint(point);
            return result;
        } catch (Throwable e) {
            try {
                c.rollback(point);
            } catch (SQLException again) {
                e.addSuppressed(again);
            }
            throw e;
        }
    }

    private static <T> T commit(Connection c, String sessionId, Work<T> work) throws Exception {
        try {
            T result = marked(c, sessionId, true, () -> work.apply(c));
            c.commit();
            return result;
        } catch (Throwable e) {
            try {
                c.rollback();
            } catch (SQLException again) {
                e.addSuppressed(again);
            }
            throw e;
        }
    }

    /** Whether Kestiro records changes in this database (kestiro recover capture). */
    public static boolean recording(Connection c) throws SQLException {
        try (Statement st = c.createStatement();
                ResultSet r = st.executeQuery(Statements.RECORDING.get(engine(c)))) {
            return r.next() && r.getLong(1) > 0;
        }
    }

    /**
     * The statements that mark the open transaction, for libraries this package does not know. engine
     * is postgresql, mysql, mariadb or sqlite.
     */
    public static List<String> markStatements(String engine, String sessionId) {
        String id = sessionId(sessionId);
        List<String> out = new ArrayList<>();
        for (String q : Statements.MARK.get(engine(engine))) {
            out.add(q.replace("SESSION", id));
        }
        return out;
    }

    /** The statements that end the mark. Run them before the transaction ends. */
    public static List<String> clearStatements(String engine) {
        return Statements.CLEAR.get(engine(engine));
    }

    static String sessionId(String id) {
        String s = id == null || id.isEmpty() ? System.getenv("KESTIRO_GUARD_SESSION") : id;
        if (s == null || s.isEmpty()) {
            throw new IllegalArgumentException("Kestiro: a session id is required. Pass one, or set KESTIRO_GUARD_SESSION.");
        }
        if (!ID.matcher(s).matches()) {
            throw new IllegalArgumentException("Kestiro: a session id has letters, digits and . _ : @ / + = - only, and at most 128 of them.");
        }
        return s;
    }

    private static String engine(String name) {
        switch (name.toLowerCase(Locale.ROOT)) {
            case "postgresql":
            case "postgres":
                return "postgresql";
            case "mysql":
            case "mariadb":
                return "mysql";
            case "sqlite":
                return "sqlite";
            default:
                throw new IllegalArgumentException("Kestiro: change history is not available for " + name + ". It works with PostgreSQL, MySQL, MariaDB and SQLite.");
        }
    }

    private static String engine(Connection c) throws SQLException {
        return engine(c.getMetaData().getDatabaseProductName());
    }

    /**
     * Runs work between the mark and its end, in the open transaction. last says that the transaction
     * ends right after: PostgreSQL then ends the mark itself, so triggers that wait for the commit are
     * the agent's too.
     */
    static <T> T marked(Connection c, String sessionId, boolean last, Body<T> work) throws Exception {
        String engine = engine(c);
        boolean on = true;
        try {
            for (String q : markStatements(engine, sessionId)) {
                execute(c, q);
            }
        } catch (SQLException e) {
            // SQLite keeps the mark in Kestiro's own table: without it nothing is recorded, and the
            // work just runs.
            if (!engine.equals("sqlite") || !NOT_RECORDED.matcher(String.valueOf(e.getMessage())).find()) {
                throw e;
            }
            on = false;
        }
        try {
            T result = work.call();
            if (on && !(last && engine.equals("postgresql"))) {
                for (String q : Statements.CLEAR.get(engine)) {
                    execute(c, q);
                }
            }
            return result;
        } catch (Throwable e) {
            if (engine.equals("mysql")) { // the only mark that outlives the transaction, which is about to be undone
                try {
                    execute(c, Statements.CLEAR.get(engine).get(0));
                } catch (SQLException again) {
                    c.abort(Runnable::run);
                }
            }
            throw e;
        }
    }

    private static void execute(Connection c, String q) throws SQLException {
        try (Statement st = c.createStatement()) {
            st.execute(q);
        }
    }
}
