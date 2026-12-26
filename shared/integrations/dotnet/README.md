# Kestiro.Session for .NET

Marks the database work of an AI agent, so that Kestiro Recovery can tell it from the work of people
and undo only the agent's changes. For programs that connect to the database themselves; behind the
Guard database proxy (`kestiro guard db-proxy`) the proxy does the marking, and this library keeps
working but adds nothing.

First let Kestiro record changes in the database, once: `kestiro recover capture --help`.

## Install

The packages are not in a public registry yet. Refer to the projects in this folder, or make the
packages with `dotnet pack`:

```xml
<ProjectReference Include="/path/to/integrations/dotnet/Kestiro.Session/Kestiro.Session.csproj" />
<ProjectReference Include="/path/to/integrations/dotnet/Kestiro.Session.EntityFrameworkCore/Kestiro.Session.EntityFrameworkCore.csproj" />
```

.NET 8 or later. The second one is only for Entity Framework Core.

## Use

```csharp
using Kestiro.Session;

await AgentSession.RunAsync(connection, "ses_42", tx =>
    connection.ExecuteAsync("UPDATE orders SET status = 'refunded' WHERE id = 7", transaction: tx));
```

`connection` is one of Npgsql, MySqlConnector, MySql.Data or Microsoft.Data.Sqlite. Give `tx` to every
command, also with Dapper. `AgentSession.RunAsync(tx, ...)` marks a part of an open transaction, and
`AgentSession.Run` does not wait in the background.

```csharp
using Kestiro.Session.EntityFrameworkCore;

await db.RunAsAgentAsync("ses_42", async () =>
{
    var order = await db.Orders.FindAsync(7);
    order!.Status = "refunded"; // saved at the end of the work
});
```

For another library, run `AgentSession.MarkStatements` at the start of the transaction and
`AgentSession.ClearStatements` before it ends.

## Good to know

- The session id may be left out: a program that Kestiro Guard started has it in
  `KESTIRO_GUARD_SESSION`. An id has letters, digits and `. _ : @ / + = -`, at most 128 of them.
- Work that is not marked is recorded as made by a person.
- When the work fails, all of it is undone, and the error reaches the caller.
- Inside a transaction that is open already, the work becomes a part of it: only that part is the
  agent's, and the caller commits.
- Entity Framework Core: with a provider that tries again after a lost connection, the work can run more
  than once. When the work fails, the context forgets the entities it knew.
- MySQL needs no `Allow User Variables` in the connection settings.
- The mark is only as honest as the program that sets it. An agent that can run any SQL can also change
  its own mark; the database proxy prevents that.
- Works with PostgreSQL 14 to 18, MySQL 8.4 and 9, MariaDB 10.11 and later, and SQLite.

## Tests

```sh
cd proof && dotnet run -- check
```

Tests with every library against real servers: see [the folder above](../README.md).
