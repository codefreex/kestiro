// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
package io.kestiro.session;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityTransaction;
import java.sql.SQLException;
import java.util.function.Function;
import org.hibernate.Session;

/** Marks an agent's work done with JPA (Hibernate); see {@link AgentSession}. */
public final class JpaAgentSession {
    private JpaAgentSession() {}

    /**
     * Runs work in one transaction that is marked as the agent's. When it throws, everything in it is
     * undone. In a transaction that is open already, the work becomes a part of it: only that part is
     * the agent's, and the caller commits.
     */
    public static <T> T run(EntityManager em, String sessionId, Function<EntityManager, T> work) {
        AgentSession.sessionId(sessionId);
        EntityTransaction tx = em.getTransaction();
        boolean own = !tx.isActive();
        if (own) {
            tx.begin();
        }
        try {
            em.flush(); // earlier changes that were not written yet are not the agent's
            T result = em.unwrap(Session.class).doReturningWork(connection -> {
                try {
                    return AgentSession.marked(connection, sessionId, false, () -> {
                        T r = work.apply(em);
                        em.flush(); // and these are
                        return r;
                    });
                } catch (SQLException | RuntimeException e) {
                    throw e;
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            if (own) {
                tx.commit();
            }
            return result;
        } catch (Throwable e) {
            if (own && tx.isActive()) {
                tx.rollback();
            } else if (tx.isActive()) {
                tx.setRollbackOnly();
            }
            throw e;
        }
    }
}
