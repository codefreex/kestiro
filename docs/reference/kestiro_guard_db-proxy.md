# kestiro guard db-proxy

Guard an agent's PostgreSQL, MySQL or MariaDB access

```text
Runs a database proxy. Point the agent's database settings at it instead of the real server.
Use --engine mysql for MySQL and MariaDB.

Every statement is checked by Guard and recorded in the agent's session. Statements that change every row of
a table (UPDATE or DELETE without WHERE, or with one that is always true) and schema changes (CREATE, ALTER,
DROP, TRUNCATE, GRANT) wait for a person's approval. Policies can match sql.op and sql.rows_estimate, the
database planner's estimate of the rows an UPDATE or DELETE touches. It can be far too low for a table that
was filled a moment ago. When the planner cannot tell, the statement counts as over every limit on rows.

Statements wait for approval while your policy enforces. While it only watches (kestiro guard status says which), they
run and Kestiro records what it would have held.

Each transaction is tagged with the agent's session, so change history can tell the agent's changes from
people's. The agent gets a new session when it comes back after a pause (--session-idle) and after a recovery,
so one incident can be undone without undoing all the work before it. An approved DROP, ALTER or TRUNCATE saves the tables first, so it can be undone; this needs change
history on that database (kestiro recover capture). Stopping the agent rolls back its open transactions; a hard stop closes its
connections. Sign-in passes through to the server, so Kestiro never needs the database password.

PostgreSQL: because sign-in passes through, SCRAM sign-in cannot work with both hops encrypted. While the connection to
the server is encrypted, the proxy accepts clients without encryption unless you give --tls-cert (then set
channel_binding=disable in the client's connection settings). Use sslmode=prefer or disable for the proxy.

MySQL and MariaDB: MariaDB clients from version 11.4 check the server's certificate by default. For the hop to
the proxy, give --tls-cert, or start the client with --ssl-verify-server-cert=0.

With --tokens, each connection can name its agent with kestiro_token=<access token> in its connection
settings (a connection attribute for MySQL) instead of --agent.

Usage:
  kestiro guard db-proxy --upstream <host:port> --agent <name> [flags]

Examples:
  kestiro guard db-proxy --upstream db.internal:5432 --agent billing-bot
  psql "host=127.0.0.1 port=6432 dbname=shop user=app"
  kestiro guard db-proxy --engine mysql --upstream db.internal:3306 --agent billing-bot
  mysql -h 127.0.0.1 -P 3307 -u app -p shop

Flags:
      --agent string             the agent that uses this address
      --approval-wait duration   how long a held statement waits for approval (default 30s)
      --engine string            the kind of server: postgres, mysql or mariadb (default "postgres")
      --env string               where the agent runs: lab, staging or production
      --listen string            address the agent connects to (default 127.0.0.1:6432, or 127.0.0.1:3307 for MySQL)
      --name string              server name used in policies and sessions (default: the kind of server)
      --no-estimate              do not ask the planner how many rows UPDATE and DELETE touch
      --session-idle duration    start a new session when the agent comes back after a pause this long (0: one session until the proxy stops) (default 30m0s)
      --team string              the agent's team
      --tls-cert string          certificate offered to clients that ask for encryption (needed for addresses other than this machine)
      --tls-key string           key for --tls-cert
      --tokens                   let connections name their agent with kestiro_token=<access token>
      --upstream string          the real database server, host:port
      --upstream-tls string      encryption to the server: disable, prefer, require or verify-full (default "prefer")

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

Part of [kestiro guard](kestiro_guard.md).
