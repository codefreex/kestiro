# Integrations

| Folder | What |
| --- | --- |
| [github-action](github-action/README.md) | Kestiro in GitHub Actions |
| [node](node/README.md), [python](python/README.md), [php](php/README.md), [go](go/README.md), [java](java/README.md), [dotnet](dotnet/README.md), [ruby](ruby/README.md) | Session helpers: mark the database work of an AI agent, so Kestiro Recovery can undo exactly that work |

## Session helpers

All of them run the same few statements around the agent's work, kept in
[statements.json](statements.json): settings that end with the transaction on PostgreSQL, variables that
are cleared before it ends on MySQL and MariaDB, and a row in Kestiro's own table on SQLite. A test in
`pkg/dbproxy` checks that every language has them word for word. To support a language that is not
here, run them yourself: put the session id where `SESSION` is, after checking it against `session_id`.

The Guard database proxy knows these statements. It answers them itself and uses the session it signed the
agent in with, so a program works the same with and without the proxy.

## Testing the session helpers against real servers

Every `proof` folder has a program that runs the same steps with every library of that language: the
agent's work, a session inside a session, work that fails, and a person's work on the same connection. It
gets the databases in `PROOF_PG`, `PROOF_MYSQL`, `PROOF_MARIADB` (addresses such as
`postgres://user:password@host:5432/name`) and `PROOF_SQLITE` (a file). A Go test starts the programs,
checks who every recorded change belongs to, undoes the agents' work, and checks that the people's rows are
as people left them:

```sh
export KESTIRO_TEST_POSTGRES_URL='postgres://postgres:password@127.0.0.1:5432/%s?sslmode=require'
export KESTIRO_TEST_MYSQL_URL='mysql://root:password@127.0.0.1:3306/%s?sslmode=require'
export KESTIRO_TEST_HELPERS='node=/path/to/run-node.sh ruby=/path/to/run-ruby.sh'
go test ./pkg/rewind -run TestREQ_REC002_HelperLibraries -v
```

`%s` stands for the database that the test makes and removes. Each script installs what its proof needs
and starts it, for example `cd integrations/node/proof && npm install --silent && node proof.mjs`.

Some drivers have licences that this repository does not take as dependencies (GPL and LGPL): `mariadb`
for Node.js, psycopg, psycopg2, mysqlclient and mysql-connector-python for Python, the JDBC drivers of
MySQL and MariaDB, and MySql.Data for .NET. The proofs do not list them. They use them when you install
them next to the rest, and say `not installed` otherwise.
