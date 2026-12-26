# kestiro/session for PHP

Marks the database work of an AI agent, so that Kestiro Recovery can tell it from the work of people
and undo only the agent's changes. For programs that connect to the database themselves; behind the
Guard database proxy (`kestiro guard db-proxy`) the proxy does the marking, and this library keeps
working but adds nothing.

First let Kestiro record changes in the database, once: `kestiro recover capture --help`.

## Install

The package is not in a public registry yet. Install it from this folder, with the path to
where you keep it:

```json
{
  "repositories": [{ "type": "path", "url": "/path/to/integrations/php" }],
  "require": { "kestiro/session": "*" }
}
```

PHP 8.1 or later, no dependencies.

## Use

```php
use Kestiro\Session\AgentSession;

AgentSession::transaction($pdo, 'ses_42', function (PDO $db) {
    $db->exec("UPDATE orders SET status = 'refunded' WHERE id = 7");
});
```

The first argument is a PDO or mysqli connection, a Laravel connection (`DB::connection()`; Eloquent
models then work as usual), a Doctrine DBAL connection or EntityManager, or WordPress's `$wpdb`.

For another library, run `AgentSession::markStatements($engine, $sessionId)` at the start of the
transaction and `AgentSession::clearStatements($engine)` before it ends.

## Good to know

- The session id may be left out: a program that Kestiro Guard started has it in
  `KESTIRO_GUARD_SESSION`. An id has letters, digits and `. _ : @ / + = -`, at most 128 of them.
- Work that is not marked is recorded as made by a person.
- When the work fails, all of it is undone, and the error reaches the caller.
- Inside a transaction that is open already, the work becomes a part of it: only that part is the
  agent's, and the caller commits.
- mysqli and `$wpdb` do not say whether a transaction is open. Do not start the work inside a transaction
  that you opened yourself with them.
- WordPress runs most of its code without a transaction. Give `$wpdb` the whole piece of work of the agent.
- The mark is only as honest as the program that sets it. An agent that can run any SQL can also change
  its own mark; the database proxy prevents that.
- Works with PostgreSQL 14 to 18, MySQL 8.4 and 9, MariaDB 10.11 and later, and SQLite.

## Tests

```sh
php tests/run.php
```

Tests with every library against real servers: see [the folder above](../README.md).
