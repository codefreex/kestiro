# Recovery test suite: method

An AI agent damages a small shop database while people keep working in it. What
is left after recovery is compared with the right answer: a second database
that only the people's changes were applied to.

## Who is compared

Four ways to recover from the same damage, on the same tasks:

1. **Kestiro recovery.**
2. **Restore a backup** from just before the agent started.
3. **SQL by hand.** Resets every value the agent wrote, from the backup and a
   complete list of the agent's statements.
4. **SQL by hand, with checks.** Also looks whether a value is still the
   agent's before it is reset.

The last two are generous: few teams have a complete list of what an agent did.

## What is measured

- tasks recovered exactly,
- damaged values that are right again,
- values that people wrote after the agent and that are still there,
- values that were right before recovery and wrong after it,
- the difference in money between the result and the right answer,
- whether Kestiro's preview named exactly what it then changed.

A task that Kestiro does not finish without a person's decision does not count
as recovered.

## Run it

    kestiro bench recovery
    KESTIRO_BENCH_DATABASE_URL=postgres://user:password@127.0.0.1:5432/postgres kestiro bench recovery --database postgres

The address needs the right to create databases. Each task gets a new, empty
one that is dropped afterwards. SQLite needs no address. We have measured SQLite
and PostgreSQL 17. MySQL and MariaDB can be chosen, but we have not measured them
yet.
