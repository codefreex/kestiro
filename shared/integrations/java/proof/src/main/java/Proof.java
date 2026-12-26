// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

import io.kestiro.session.AgentSession;
import io.kestiro.session.JpaAgentSession;
import io.kestiro.session.SpringAgentSession;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.net.URI;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.sql.DataSource;
import org.hibernate.cfg.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.orm.jpa.EntityManagerFactoryUtils;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.vendor.HibernateJpaDialect;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Runs the same steps with every library this package knows, against real databases that Kestiro
 * records. The caller (cli/pkg/rewind/helpers_test.go) then checks the recorded changes and undoes the
 * agents' work. The drivers of MySQL and MariaDB are used when they are on the class path; see
 * ../../README.md.
 */
public final class Proof {
    @Entity(name = "Work")
    @Table(name = "work")
    public static class WorkRow {
        @Id
        @GeneratedValue(strategy = GenerationType.IDENTITY)
        Integer id;

        @Column(length = 80)
        String who;

        @Column(length = 20)
        String kind;

        Integer n;

        protected WorkRow() {}

        WorkRow(String who, String kind, int n) {
            this.who = who;
            this.kind = kind;
            this.n = n;
        }
    }

    interface Step {
        void run() throws Exception;
    }

    interface Runner {
        void run(String id, Step work) throws Exception;
    }

    interface Add {
        void row(String kind, int n) throws Exception;
    }

    static final class Failed extends RuntimeException {}

    static void steps(String who, Runner agent, Add add, Step update, Add person) throws Exception {
        String ses = "proof." + who.replace('/', '.');
        agent.run(ses, () -> {
            add.row("agent", 1);
            agent.run(ses + ".inner", () -> add.row("inner", 1));
            add.row("agent", 2);
        });
        try {
            agent.run(ses, () -> {
                add.row("lost", 1);
                throw new Failed();
            });
            throw new IllegalStateException("the failure was hidden");
        } catch (Failed e) {
            // as it should be
        }
        person.row("person", 1);
        agent.run(ses, update);
        person.row("person", 1);
        System.out.println("proof " + who);
    }

    static void execute(Connection c, String q) throws SQLException {
        try (Statement st = c.createStatement()) {
            st.execute(q);
        }
    }

    static String insert(String who, String kind, int n) {
        return "INSERT INTO work(who, kind, n) VALUES ('" + who + "', '" + kind + "', " + n + ")";
    }

    static String change(String who) {
        return "UPDATE work SET n = 99 WHERE who = '" + who + "' AND kind = 'person'";
    }

    static void unchecked(Step s) {
        try {
            s.run();
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static void jdbc(String who, DataSource source, Connection c) throws Exception {
        if (!AgentSession.recording(c)) {
            throw new IllegalStateException("recording is not on");
        }
        boolean[] inside = {false};
        steps(who, (id, work) -> {
            if (inside[0]) {
                AgentSession.run(c, id, x -> {
                    work.run();
                    return null;
                });
                return;
            }
            inside[0] = true;
            try {
                AgentSession.run(source, id, x -> {
                    work.run();
                    return null;
                });
            } finally {
                inside[0] = false;
            }
        }, (kind, n) -> execute(c, insert(who, kind, n)), () -> execute(c, change(who)), (kind, n) -> execute(c, insert(who, kind, n)));
    }

    static void spring(String who, DataSource source) throws Exception {
        var manager = new DataSourceTransactionManager(source);
        var jdbc = new JdbcTemplate(source);
        // An application's own @Transactional service joins the agent's transaction.
        var service = new TransactionTemplate(manager);
        Add add = (kind, n) -> service.executeWithoutResult(s -> jdbc.update("INSERT INTO work(who, kind, n) VALUES (?, ?, ?)", who, kind, n));
        steps(who, (id, work) -> SpringAgentSession.run(manager, source, id, () -> {
            unchecked(work);
            return null;
        }), add, () -> jdbc.update("UPDATE work SET n = 99 WHERE who = ? AND kind = 'person'", who), add);
    }

    static EntityManagerFactory factory(DataSource source, String dialect) {
        var cfg = new Configuration().addAnnotatedClass(WorkRow.class);
        cfg.getProperties().put("hibernate.connection.datasource", source);
        if (dialect != null) {
            cfg.setProperty("hibernate.dialect", dialect);
        }
        return cfg.buildSessionFactory();
    }

    static void jpa(String who, EntityManagerFactory f) throws Exception {
        EntityManager[] em = {f.createEntityManager()};
        steps(who, (id, work) -> {
            try {
                JpaAgentSession.run(em[0], id, x -> {
                    unchecked(work);
                    return null;
                });
            } catch (Failed e) {
                em[0].close(); // as JPA asks after a failure
                em[0] = f.createEntityManager();
                throw e;
            }
        }, (kind, n) -> em[0].persist(new WorkRow(who, kind, n)), () -> {
            for (WorkRow w : em[0].createQuery("FROM Work WHERE who = :w AND kind = 'person'", WorkRow.class).setParameter("w", who).getResultList()) {
                w.n = 99; // written when Hibernate decides to
            }
        }, (kind, n) -> {
            em[0].getTransaction().begin();
            em[0].persist(new WorkRow(who, kind, n));
            em[0].getTransaction().commit();
        });
        em[0].close();
    }

    static void springJpa(String who, DataSource source, EntityManagerFactory f) throws Exception {
        var manager = new JpaTransactionManager(f);
        manager.setDataSource(source);
        manager.setJpaDialect(new HibernateJpaDialect());
        var service = new TransactionTemplate(manager);
        Add add = (kind, n) -> service.executeWithoutResult(s -> EntityManagerFactoryUtils.getTransactionalEntityManager(f).persist(new WorkRow(who, kind, n)));
        steps(who, (id, work) -> SpringAgentSession.run(manager, source, id, () -> {
            unchecked(work);
            return null;
        }), add, () -> {
            var em = EntityManagerFactoryUtils.getTransactionalEntityManager(f);
            for (WorkRow w : em.createQuery("FROM Work WHERE who = :w AND kind = 'person'", WorkRow.class).setParameter("w", who).getResultList()) {
                w.n = 99;
            }
        }, add);
    }

    public static void main(String[] args) {
        java.util.logging.LogManager.getLogManager().reset();
        Map<String, String> databases = new LinkedHashMap<>();
        for (String[] e : new String[][] {{"postgresql", "PROOF_PG"}, {"mysql", "PROOF_MYSQL"}, {"mariadb", "PROOF_MARIADB"}, {"sqlite", "PROOF_SQLITE"}}) {
            String url = System.getenv(e[1]);
            if (url != null && !url.isEmpty()) {
                databases.put(e[0], url);
            }
        }
        databases.forEach(Proof::all);
    }

    static void all(String engine, String url) {
        String address = "jdbc:sqlite:" + url;
        String user = null;
        String password = null;
        if (!engine.equals("sqlite")) {
            URI u = URI.create(url);
            String[] login = u.getUserInfo().split(":", 2);
            user = login[0];
            password = login[1];
            // The test servers sign their own certificates.
            String tls = engine.equals("mysql") ? "?sslMode=REQUIRED" : engine.equals("mariadb") ? "?sslMode=trust" : "?sslmode=require";
            address = "jdbc:" + engine + "://" + u.getHost() + ":" + u.getPort() + u.getPath() + tls;
        }
        try {
            DriverManager.getDriver(address);
        } catch (SQLException e) {
            System.out.println("not installed: the driver for " + engine);
            return;
        }
        String dialect = engine.equals("sqlite") ? "org.hibernate.community.dialect.SQLiteDialect" : null;
        String only = System.getenv().getOrDefault("PROOF_ONLY", "");
        for (String lib : new String[] {"jdbc", "spring-jdbc", "hibernate", "spring-jpa"}) {
            String who = "java/" + lib + "/" + engine;
            if (!who.contains(only)) {
                continue;
            }
            // One connection for people and agents.
            var source = new SingleConnectionDataSource(address, user, password, true);
            try {
                switch (lib) {
                    case "jdbc" -> jdbc(who, source, source.getConnection());
                    case "spring-jdbc" -> spring(who, source);
                    default -> {
                        try (var f = factory(source, dialect)) {
                            if (lib.equals("hibernate")) {
                                jpa(who, f);
                            } else {
                                springJpa(who, source, f);
                            }
                        }
                    }
                }
            } catch (Throwable e) {
                var b = new StringBuilder("failed " + who + ": " + e);
                for (int i = 0; i < Math.min(8, e.getStackTrace().length); i++) {
                    b.append(" | ").append(e.getStackTrace()[i]);
                }
                for (Throwable t = e.getCause(); t != null; t = t.getCause()) {
                    b.append(" | because of ").append(t);
                }
                System.out.println(b);
            } finally {
                source.destroy();
            }
        }
    }
}
