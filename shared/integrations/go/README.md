# session for Go

Marks the database work of an AI agent, so that Kestiro Recovery can tell it from the work of people
and undo only the agent's changes. For programs that connect to the database themselves; behind the
Guard database proxy (`kestiro guard db-proxy`) the proxy does the marking, and this library keeps
working but adds nothing.

First let Kestiro record changes in the database, once: `kestiro recover capture --help`.

## Install

The module path is `github.com/codefreex/kestiro/integrations/go`. Until it is published, point to
this folder, with the path to where you keep it:

```
require github.com/codefreex/kestiro/integrations/go v0.1.0
replace github.com/codefreex/kestiro/integrations/go => /path/to/integrations/go
```

Go 1.22 or later, no dependencies. The package for GORM is a module of its own.

## Use

```go
import session "github.com/codefreex/kestiro/integrations/go"

err := session.Run(ctx, db, "ses_42", func(tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE orders SET status = 'refunded' WHERE id = 7`)
	return err
})
```

| For | Use |
| --- | --- |
| `*sql.DB`, `*sql.Conn` with pgx, lib/pq, go-sql-driver/mysql or an SQLite driver | `session.Run` |
| a driver that is wrapped, for example for tracing | `session.RunOn`, with the kind of database |
| a part of an open `*sql.Tx` | `session.Within` |
| `*pgxpool.Pool`, `*pgx.Conn`, `pgx.Tx` | `session.RunPgx` |
| GORM | `gormsession.Run` |

For another library, run `session.MarkStatements` at the start of the transaction and
`session.ClearStatements` before it ends.

## Good to know

- The session id may be left out: a program that Kestiro Guard started has it in
  `KESTIRO_GUARD_SESSION`. An id has letters, digits and `. _ : @ / + = -`, at most 128 of them.
- Work that is not marked is recorded as made by a person.
- When the work fails, all of it is undone, and the error reaches the caller.
- Inside a transaction that is open already, the work becomes a part of it: only that part is the
  agent's, and the caller commits.
- An error from `Within` leaves the transaction to you: roll it back.
- The mark is only as honest as the program that sets it. An agent that can run any SQL can also change
  its own mark; the database proxy prevents that.
- Works with PostgreSQL 14 to 18, MySQL 8.4 and 9, MariaDB 10.11 and later, and SQLite.

## Tests

```sh
go test .
```

Tests with every library against real servers: see [the folder above](../README.md).
