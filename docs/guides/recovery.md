# Recovery

Undo what an agent did to your files, your database or your store, and keep what people changed later.

Recovery works from a record that is made while the agent works. It cannot bring back what was never recorded, so set it up before you need it.

It is not a backup. Keep your backups, and check them with [`kestiro backups`](../reference/kestiro_backups.md).

## Files

When the [checks for coding agents](guard.md) are installed, Kestiro keeps a copy before each action. The copies stay for 14 days.

```sh
kestiro undo --preview
kestiro undo
```

This brings back files, folders, Git branches and stashes, also after `git reset --hard` or `rm -rf`. What people changed later stays. Nothing is written until you approve, and the undo can itself be undone.

A SQLite database in the folder is left as it is, together with its `-wal`, `-shm` and `-journal` files. An older copy of the whole file would also take away what other people saved in it. The preview names each database it leaves out. Rows that an agent changed can be undone when the database itself is recorded: see [Databases](#databases). A database that is gone is put back when its copies fit together. Check it before you use it.

When the agent deleted a database and there is a new one with the same name, the new file stays. The old one comes back beside it under a new name, for example `shop-before-agent.db`, and the preview names it. Compare the two. If the old one has to take its place, stop the programs that use them and rename the files yourself.

Kestiro cannot always tell that a database was replaced. The preview then shows the command that puts the copy from before the agent beside it:

```sh
kestiro undo --session <id> --choose files/shop.db=original
```

If somebody else saved in the database between two actions of the agent, and the agent then deleted it, the copy from right before that comes back, so nothing they saved is lost. It still holds what the agent changed before, and the preview says so.

## Databases

Kestiro records each row that is added, changed or deleted, with the row before and after. It works with PostgreSQL, MySQL, MariaDB and SQLite.

Start the record once, then start your agent with its database behind [Guard](guard.md):

```sh
kestiro recover capture --postgres "$DATABASE_URL" --tables orders,customers
kestiro guard run --agent billing-bot --postgres db.example.com:5432 -- python agent.py
```

The second command gives the agent a `PGHOST`, `PGPORT` and `DATABASE_URL` that lead through Guard. Name the server that your `DATABASE_URL` names. This is how Kestiro knows which rows the agent changed. **Only those can be undone.** A change over any other connection counts as the work of a person, and a recovery leaves it as it is.

For MySQL and MariaDB use `--mysql` in both commands: an address such as `mysql://user:password@db.example.com:3306/shop` in the first one, and `db.example.com:3306` in the second.

`kestiro recover verify` checks that the record works. The history is kept for 30 days unless you set another time with `--keep`.

If the password in an address has `@`, `:`, `/`, `?` or `#` in it, write them as `%40`, `%3A`, `%2F`, `%3F` and `%23`. When Kestiro cannot be sure where the password ends, it shows only the kind of database and not the address.

The first database is named `main`. Give every other one its own name with `--name`. Kestiro never points a name at another database by itself. If a database was moved or renamed, say so, and its history stays with it:

```sh
kestiro recover capture --sqlite ./data/app.db --name main --move
```

### SQLite needs a helper

A SQLite database is a file, so there is no connection that Guard could check. Your program has to mark the work of the agent itself. **Without the mark, every change counts as the work of a person and cannot be undone here**, also when the agent was started with `kestiro guard run`, or when a coding agent changes the file with a script of its own.

Start the record with the file of the database. The file has to be there already; Kestiro never creates it. The full path is saved, so the other commands work from any folder.

```sh
kestiro recover capture --sqlite ./app.db
```

Then put the agent's work into the [session helper](https://github.com/codefreex/kestiro/blob/main/shared/integrations/README.md). There is one for Node.js, Python, PHP, Go, Java, .NET and Ruby. In Python:

```python
import sqlite3
from kestiro_session import agent_transaction

connection = sqlite3.connect("app.db")
with agent_transaction(connection, "refunds-42") as tx:
    tx.execute("UPDATE orders SET status = 'refunded' WHERE id = 7")
```

`refunds-42` is a name that you choose for this piece of work. See what a recovery would do with `kestiro recover preview refunds-42`. In a program that `kestiro guard run` started, you can leave the name out: the helper then takes the session of Guard.

The helper also works with PostgreSQL, MySQL and MariaDB, for programs that do not go through Guard.

### When something went wrong

1. Stop the agent: `kestiro guard kill --agent <name>`.
2. Find its session: `kestiro recover sessions`.
3. See what a recovery would do: `kestiro recover preview <session>`.
4. Apply it: `kestiro recover apply <session> --approve`.

The preview shows which rows go back, which later changes stay, and where the two disagree. Your approval is for exactly that plan. If the data changes in between, you have to look again.

A recovery is written in one step for each database and checked afterwards. If a check fails, everything goes back. A finished recovery can be undone too: `kestiro recover undo`.

## Stores and other services

There is a change history for WooCommerce and Shopify stores, WordPress sites, Stripe accounts and object storage. See [`kestiro recover store`](../reference/kestiro_recover_store.md).

## Money

A recovery never moves money. Refunds and charges become tasks for a person: `kestiro recover tasks`.

## In Kestiro Cloud

The page **Recovery** shows the databases that are recorded and the recoveries that wait for approval. A recovery is prepared on the computer that made the record, and applied there after somebody approves it.
