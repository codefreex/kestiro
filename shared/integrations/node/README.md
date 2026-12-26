# @kestiro/session for Node.js

Marks the database work of an AI agent, so that Kestiro Recovery can tell it from the work of people
and undo only the agent's changes. For programs that connect to the database themselves; behind the
Guard database proxy (`kestiro guard db-proxy`) the proxy does the marking, and this library keeps
working but adds nothing.

First let Kestiro record changes in the database, once: `kestiro recover capture --help`.

## Install

The package is not in a public registry yet. Install it from this folder, with the path to
where you keep it:

```sh
npm install /path/to/integrations/node
```

Node.js 18 or later, no dependencies.

## Use

```js
const { agentTransaction } = require("@kestiro/session");

await agentTransaction(pool, "ses_42", async (tx) => {
  await tx.query("UPDATE orders SET status = 'refunded' WHERE id = 7");
});
```

Use what the work gets (`tx`) for every statement in it.

| The first argument | The work gets |
| --- | --- |
| `pg` pool or client | the client |
| `mysql2` and `mariadb` pool or connection | the connection |
| Knex | the transaction |
| Prisma client | the transaction client |
| TypeORM data source or entity manager | the entity manager |
| Sequelize | the transaction, for `{ transaction: tx }` |
| Drizzle | the transaction |
| `better-sqlite3`, `node:sqlite` | the database; the work cannot be async |

For another library, run `markStatements(engine, sessionId)` at the start of the transaction and
`clearStatements(engine)` before it ends.

## Good to know

- The session id may be left out: a program that Kestiro Guard started has it in
  `KESTIRO_GUARD_SESSION`. An id has letters, digits and `. _ : @ / + = -`, at most 128 of them.
- Work that is not marked is recorded as made by a person.
- When the work fails, all of it is undone, and the error reaches the caller.
- Inside a transaction that is open already, the work becomes a part of it: only that part is the
  agent's, and the caller commits.
- When Prisma ends a slow MySQL transaction by itself, the client is disconnected and connects again, so
  that the mark cannot stay behind.
- The mark is only as honest as the program that sets it. An agent that can run any SQL can also change
  its own mark; the database proxy prevents that.
- Works with PostgreSQL 14 to 18, MySQL 8.4 and 9, MariaDB 10.11 and later, and SQLite.

## Tests

```sh
npm test
```

Tests with every library against real servers: see [the folder above](../README.md).
