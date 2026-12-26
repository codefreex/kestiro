# kestiro-session for Ruby

Marks the database work of an AI agent, so that Kestiro Recovery can tell it from the work of people
and undo only the agent's changes. For programs that connect to the database themselves; behind the
Guard database proxy (`kestiro guard db-proxy`) the proxy does the marking, and this library keeps
working but adds nothing.

First let Kestiro record changes in the database, once: `kestiro recover capture --help`.

## Install

The gem is not in a public registry yet. Use it from this folder, in your Gemfile:

```ruby
gem "kestiro-session", path: "/path/to/integrations/ruby"
```

Ruby 3.1 or later, no dependencies.

## Use

```ruby
require "kestiro/session"

Kestiro::Session.run(ActiveRecord::Base, "ses_42") do
  Order.find(7).update!(status: "refunded")
end
```

The first argument is an ActiveRecord class (the one that connects to the database), a Sequel database,
or a connection of the pg, mysql2, trilogy or sqlite3 gem.

For another library, run `Kestiro::Session.mark_statements` at the start of the transaction and
`Kestiro::Session.clear_statements` before it ends.

## Good to know

- The session id may be left out: a program that Kestiro Guard started has it in
  `KESTIRO_GUARD_SESSION`. An id has letters, digits and `. _ : @ / + = -`, at most 128 of them.
- Work that is not marked is recorded as made by a person.
- When the work fails, all of it is undone, and the error reaches the caller.
- Inside a transaction that is open already, the work becomes a part of it: only that part is the
  agent's, and the caller commits.
- mysql2 and trilogy do not say whether a transaction is open. Do not start the work inside a transaction
  that you opened yourself with them.
- `after_commit` callbacks run after the transaction, so what they write is not marked.
- The mark is only as honest as the program that sets it. An agent that can run any SQL can also change
  its own mark; the database proxy prevents that.
- Works with PostgreSQL 14 to 18, MySQL 8.4 and 9, MariaDB 10.11 and later, and SQLite.

## Tests

```sh
ruby test/session_test.rb
```

Tests with every library against real servers: see [the folder above](../README.md).
