# kestiro-session for Java

Marks the database work of an AI agent, so that Kestiro Recovery can tell it from the work of people
and undo only the agent's changes. For programs that connect to the database themselves; behind the
Guard database proxy (`kestiro guard db-proxy`) the proxy does the marking, and this library keeps
working but adds nothing.

First let Kestiro record changes in the database, once: `kestiro recover capture --help`.

## Install

The package is not in a public registry yet. Put it in your local Maven repository from this folder:

```sh
mvn install
```

```xml
<dependency>
  <groupId>io.kestiro</groupId>
  <artifactId>kestiro-session</artifactId>
  <version>0.1.0</version>
</dependency>
```

Java 17 or later. Hibernate and Spring are only needed for the classes that carry their names.

## Use

```java
AgentSession.run(dataSource, "ses_42", connection -> {
    try (var st = connection.createStatement()) {
        return st.executeUpdate("UPDATE orders SET status = 'refunded' WHERE id = 7");
    }
});
```

| For | Use |
| --- | --- |
| a JDBC `DataSource` or `Connection`, also with jOOQ or MyBatis | `AgentSession.run` |
| JPA with Hibernate (tested with 7.1) | `JpaAgentSession.run(entityManager, sessionId, em -> ...)` |
| Spring: `@Transactional` services, Spring Data, JdbcTemplate | `SpringAgentSession.run(transactionManager, dataSource, sessionId, () -> ...)` |

For another library, run `AgentSession.markStatements` at the start of the transaction and
`AgentSession.clearStatements` before it ends.

## Good to know

- The session id may be left out: a program that Kestiro Guard started has it in
  `KESTIRO_GUARD_SESSION`. An id has letters, digits and `. _ : @ / + = -`, at most 128 of them.
- Work that is not marked is recorded as made by a person.
- When the work fails, all of it is undone, and the error reaches the caller.
- Inside a transaction that is open already, the work becomes a part of it: only that part is the
  agent's, and the caller commits.
- Spring: work with `REQUIRES_NEW` uses a connection of its own and is not marked.
- The mark is only as honest as the program that sets it. An agent that can run any SQL can also change
  its own mark; the database proxy prevents that.
- Works with PostgreSQL 14 to 18, MySQL 8.4 and 9, MariaDB 10.11 and later, and SQLite.

## Tests

```sh
mvn test
```

Tests with every library against real servers: see [the folder above](../README.md).
