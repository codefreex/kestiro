// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.session;

import java.sql.Connection;
import java.util.function.Supplier;
import javax.sql.DataSource;
import org.springframework.jdbc.datasource.DataSourceUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Marks an agent's work done with Spring's transactions; see {@link AgentSession}. Everything that joins
 * the current transaction is the agent's: {@code @Transactional} services, Spring Data repositories,
 * JdbcTemplate, jOOQ and MyBatis. Work with REQUIRES_NEW runs on a connection of its own and is not.
 */
public final class SpringAgentSession {
    private SpringAgentSession() {}

    /**
     * Runs work in one transaction that is marked as the agent's. When it throws, everything in it is
     * undone. In a transaction that is open already, the work becomes a part of it.
     */
    public static <T> T run(PlatformTransactionManager manager, DataSource source, String sessionId, Supplier<T> work) {
        AgentSession.sessionId(sessionId);
        return new TransactionTemplate(manager).execute(status -> {
            status.flush(); // earlier changes that were not written yet are not the agent's
            Connection c = DataSourceUtils.getConnection(source);
            try {
                if (!DataSourceUtils.isConnectionTransactional(c, source)) {
                    throw new IllegalStateException("Kestiro: this transaction manager does not use this data source, so the work cannot be marked.");
                }
                return AgentSession.marked(c, sessionId, false, () -> {
                    T result = work.get();
                    status.flush(); // and these are
                    return result;
                });
            } catch (RuntimeException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            } finally {
                DataSourceUtils.releaseConnection(c, source);
            }
        });
    }
}
