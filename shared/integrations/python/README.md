# kestiro-session for Python

Marks the database work of an AI agent, so that Kestiro Recovery can tell it from the work of people
and undo only the agent's changes. For programs that connect to the database themselves; behind the
Guard database proxy (`kestiro guard db-proxy`) the proxy does the marking, and this library keeps
working but adds nothing.

First let Kestiro record changes in the database, once: `kestiro recover capture --help`.

## Install

The package is not in a public registry yet. Install it from this folder, with the path to
where you keep it:

```sh
pip install /path/to/integrations/python
```

Python 3.9 or later, no dependencies.

## Use

```python
from kestiro_session import agent_transaction

with agent_transaction(connection, "ses_42") as tx:
    tx.execute("UPDATE orders SET status = 'refunded' WHERE id = 7")
```

| The first argument | `tx` is |
| --- | --- |
| a connection of psycopg, psycopg2, PyMySQL, mysqlclient, mysql-connector-python or sqlite3 | a cursor or the connection, as the driver has it |
| an SQLAlchemy Engine, Connection or Session | the Connection or Session |
| an async SQLAlchemy engine, connection or session, psycopg's async connection, an asyncpg pool or connection | the same, with `async with` |
| `django.db.connection` | the connection; use your models as usual |

For another library, run `mark_statements(engine, session_id)` at the start of the transaction and
`clear_statements(engine)` before it ends.

## Good to know

- The session id may be left out: a program that Kestiro Guard started has it in
  `KESTIRO_GUARD_SESSION`. An id has letters, digits and `. _ : @ / + = -`, at most 128 of them.
- Work that is not marked is recorded as made by a person.
- When the work fails, all of it is undone, and the error reaches the caller.
- Inside a transaction that is open already, the work becomes a part of it: only that part is the
  agent's, and the caller commits.
- mysqlclient does not say whether a transaction is open. Do not start the work inside a transaction that
  you opened yourself with it.
- An SQLAlchemy connection that commits every statement by itself (AUTOCOMMIT) is refused.
- The mark is only as honest as the program that sets it. An agent that can run any SQL can also change
  its own mark; the database proxy prevents that.
- Works with PostgreSQL 14 to 18, MySQL 8.4 and 9, MariaDB 10.11 and later, and SQLite.

## Tests

```sh
pip install . && python -m unittest discover -s tests
```

Tests with every library against real servers: see [the folder above](../README.md).
