# kestiro recover capture

Start recording a database's change history

```text
Installs triggers that record every row change with the row before and after and the agent
session that made it. Run it again after schema changes so new columns are recorded.

On PostgreSQL, schema changes (DROP, ALTER and others) and TRUNCATE by agents are held until a person
approves them once, and the table is saved before an approved one runs, so it can be undone. On MySQL and
MariaDB the Guard database proxy does this (kestiro guard db-proxy --engine mysql).

Changes count as a person's work unless they are marked as an agent's. On PostgreSQL, MySQL and MariaDB
the Guard database proxy marks them; a program that connects without it marks them itself with a Kestiro
session helper library (see the integrations folder). SQLite has no proxy: its changes count as a person's
work unless the program marks them with the session helper library.

The first database is named main. Give every other one a name of its own with --name. A name is never
taken over by another database: when a database was moved or renamed, say so with --move.

Examples:
  kestiro recover capture --postgres "$DATABASE_URL" --tables orders,customers
  kestiro recover capture --mysql "mysql://app:secret@db.internal/shop?tls=true"
  kestiro recover capture --sqlite ./app.db --keep 14d
  kestiro recover capture --sqlite ./data/app.db --name main --move
  kestiro recover capture --postgres "$DATABASE_URL" --check "stock never negative=SELECT id FROM products WHERE stock < 0"
  kestiro recover capture --postgres "$DATABASE_URL" --money "orders:amount=total_cents,currency=currency,customer=customer_id,status=status,paid=paid|captured"

Usage:
  kestiro recover capture [flags]

Flags:
      --append-only strings          table that only takes new entries; rows the agent added are marked void (TABLE:COLUMN=VALUE) or kept (TABLE)
      --check stringArray            check run after every recovery: NAME=SQL listing rows that break it (repeatable)
      --env string                   environment of this database: production (default), staging or lab
      --hold-schema-changes string   hold schema changes and truncates for approval: agents (default), all or off
      --keep string                  undo window: how long change history is kept (default 30d)
      --method string                how changes are recorded: triggers (default), log (PostgreSQL only: read the database's own log) or auto (log where it is possible)
      --money stringArray            money columns of a table: TABLE:amount=COL,unit=minor|major,currency=COL,customer=COL,status=COL,paid=a|b (repeatable)
      --move                         the database that --name stands for was moved or renamed: record it at the place given now
      --mysql string                 MySQL or MariaDB connection URL: mysql://user:password@host:3306/database?tls=true
      --name string                  a short name for this database (default: the name it already has, otherwise main)
      --personal-data strings        extra columns that hold personal data
      --postgres string              PostgreSQL connection URL
      --sqlite string                SQLite database file
      --stop                         stop recording (the given --tables, or all)
      --tables string                comma-separated tables to record (default: every table with a primary key)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro recover](kestiro_recover.md).
