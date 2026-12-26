// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Runs the same steps with every library this package knows, against real databases that Kestiro
// records. The caller (cli/pkg/rewind/helpers_test.go) then checks the recorded changes and undoes the
// agents' work. Oracle's MySQL provider is used when it is there; see ../../README.md.

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Dapper;
using Kestiro.Session;
using Kestiro.Session.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using MySqlConnector;
using Npgsql;

if (args.Length > 0 && args[0] == "check")
{
    return await Check.All();
}

var databases = new Dictionary<string, string?>
{
    ["postgresql"] = Environment.GetEnvironmentVariable("PROOF_PG"),
    ["mysql"] = Environment.GetEnvironmentVariable("PROOF_MYSQL"),
    ["mariadb"] = Environment.GetEnvironmentVariable("PROOF_MARIADB"),
    ["sqlite"] = Environment.GetEnvironmentVariable("PROOF_SQLITE"),
};
foreach (var (engine, url) in databases.Where(d => !string.IsNullOrEmpty(d.Value)))
{
    var address = Address(engine, url!);
    await Proof("ado", engine, who => Ado(who, Connection(engine, address)));
    await Proof("ado-sync", engine, who => AdoSync(who, Connection(engine, address)));
    await Proof("dapper", engine, who => WithDapper(who, Connection(engine, address)));
    await Proof("efcore", engine, who => Ef(who, new Shop(engine, address, false)));
    if (engine != "sqlite")
    {
        await Proof("efcore-retry", engine, who => Ef(who, new Shop(engine, address, true)));
    }
    if (engine is "mysql" or "mariadb")
    {
        var oracle = Type.GetType("MySql.Data.MySqlClient.MySqlConnection, MySql.Data");
        if (oracle == null)
        {
            Console.WriteLine("not installed: MySql.Data");
        }
        else
        {
            await Proof("mysql-data", engine, who => Ado(who, (DbConnection)Activator.CreateInstance(oracle, address)!));
        }
    }
}
return 0;

static async Task Proof(string lib, string engine, Func<string, Task> run)
{
    var who = "dotnet/" + lib + "/" + engine;
    if (!who.Contains(Environment.GetEnvironmentVariable("PROOF_ONLY") ?? ""))
    {
        return;
    }
    try
    {
        await run(who);
    }
    catch (Exception e)
    {
        Console.WriteLine("failed " + who + ": " + e.ToString().Replace("\r", "").Replace("\n", " | "));
    }
}

// The test servers sign their own certificates.
static string Address(string engine, string url)
{
    if (engine == "sqlite")
    {
        return "Data Source=" + url;
    }
    var u = new Uri(url);
    var login = u.UserInfo.Split(':', 2);
    var name = u.AbsolutePath[1..];
    return engine == "postgresql"
        ? $"Host={u.Host};Port={u.Port};Username={login[0]};Password={login[1]};Database={name};SSL Mode=Require;Maximum Pool Size=1"
        : $"Server={u.Host};Port={u.Port};User ID={login[0]};Password={login[1]};Database={name};SslMode=Required;Maximum Pool Size=1";
}

static DbConnection Connection(string engine, string address) => engine switch
{
    "postgresql" => new NpgsqlConnection(address),
    "sqlite" => new SqliteConnection(address),
    _ => new MySqlConnection(address),
};

static string Insert(string who, string kind, int n) => $"INSERT INTO work(who, kind, n) VALUES ('{who}', '{kind}', {n})";

static string Change(string who) => $"UPDATE work SET n = 99 WHERE who = '{who}' AND kind = 'person'";

static async Task Fails(Func<Task> work)
{
    try
    {
        await work();
    }
    catch (FailedException)
    {
        return;
    }
    throw new InvalidOperationException("the failure was hidden");
}

static async Task Ado(string who, DbConnection db)
{
    async Task Execute(DbTransaction? tx, string q)
    {
        await using var c = db.CreateCommand();
        c.Transaction = tx;
        c.CommandText = q;
        await c.ExecuteNonQueryAsync();
    }
    await using (db)
    {
        await db.OpenAsync();
        if (!await AgentSession.RecordingAsync(db))
        {
            throw new InvalidOperationException("recording is not on");
        }
        var ses = "proof." + who.Replace('/', '.');
        await AgentSession.RunAsync(db, ses, async tx =>
        {
            await Execute(tx, Insert(who, "agent", 1));
            await AgentSession.RunAsync(tx, ses + ".inner", inner => Execute(inner, Insert(who, "inner", 1)));
            await Execute(tx, Insert(who, "agent", 2));
        });
        await Fails(() => AgentSession.RunAsync(db, ses, async tx =>
        {
            await Execute(tx, Insert(who, "lost", 1));
            throw new FailedException();
        }));
        await Execute(null, Insert(who, "person", 1));
        await AgentSession.RunAsync(db, ses, tx => Execute(tx, Change(who)));
        await Execute(null, Insert(who, "person", 1));
    }
    Console.WriteLine("proof " + who);
}

static async Task AdoSync(string who, DbConnection db)
{
    int Execute(DbTransaction? tx, string q)
    {
        using var c = db.CreateCommand();
        c.Transaction = tx;
        c.CommandText = q;
        return c.ExecuteNonQuery();
    }
    using (db)
    {
        // The connection is closed: the helper opens and closes it, and a pool of one gives the same
        // one out again.
        var ses = "proof." + who.Replace('/', '.');
        AgentSession.Run(db, ses, tx => Execute(tx, Insert(who, "agent", 1)) + AgentSession.Run(tx, ses + ".inner", inner => Execute(inner, Insert(who, "inner", 1))) + Execute(tx, Insert(who, "agent", 2)));
        await Fails(() => Task.FromResult(AgentSession.Run(db, ses, tx => Execute(tx, Insert(who, "lost", 1)) > 0 ? throw new FailedException() : 0)));
        db.Open();
        Execute(null, Insert(who, "person", 1));
        db.Close();
        AgentSession.Run(db, ses, tx => Execute(tx, Change(who)));
        db.Open();
        Execute(null, Insert(who, "person", 1));
    }
    Console.WriteLine("proof " + who);
}

static async Task WithDapper(string who, DbConnection db)
{
    const string insert = "INSERT INTO work(who, kind, n) VALUES (@who, @kind, @n)";
    await using (db)
    {
        await db.OpenAsync();
        var ses = "proof." + who.Replace('/', '.');
        await AgentSession.RunAsync(db, ses, async tx =>
        {
            await db.ExecuteAsync(insert, new { who, kind = "agent", n = 1 }, tx);
            await AgentSession.RunAsync(tx, ses + ".inner", inner => db.ExecuteAsync(insert, new { who, kind = "inner", n = 1 }, inner));
            await db.ExecuteAsync(insert, new { who, kind = "agent", n = 2 }, tx);
        });
        using var given = new CancellationTokenSource();
        try
        {
            await AgentSession.RunAsync(db, ses, async tx =>
            {
                await db.ExecuteAsync(insert, new { who, kind = "lost", n = 1 }, tx);
                given.Cancel();
            }, given.Token);
            throw new InvalidOperationException("the failure was hidden");
        }
        catch (OperationCanceledException)
        {
            // as it should be
        }
        await db.ExecuteAsync(insert, new { who, kind = "person", n = 1 });
        await AgentSession.RunAsync(db, ses, tx => db.ExecuteAsync("UPDATE work SET n = 99 WHERE who = @who AND kind = 'person'", new { who }, tx));
        await db.ExecuteAsync(insert, new { who, kind = "person", n = 1 });
    }
    Console.WriteLine("proof " + who);
}

static async Task Ef(string who, Shop db)
{
    await using (db)
    {
        var ses = "proof." + who.Replace('/', '.');
        await db.RunAsAgentAsync(ses, async () =>
        {
            db.Work.Add(new Work { Who = who, Kind = "agent", N = 1 }); // saved when the inner session starts
            await db.RunAsAgentAsync(ses + ".inner", () =>
            {
                db.Work.Add(new Work { Who = who, Kind = "inner", N = 1 });
                return Task.CompletedTask;
            });
            db.Work.Add(new Work { Who = who, Kind = "agent", N = 2 });
            await db.SaveChangesAsync();
        });
        await Fails(() => db.RunAsAgentAsync(ses, async () =>
        {
            db.Work.Add(new Work { Who = who, Kind = "lost", N = 1 });
            await db.SaveChangesAsync();
            db.Work.Add(new Work { Who = who, Kind = "lost", N = 2 }); // never saved, and it must stay so
            throw new FailedException();
        }));
        db.Work.Add(new Work { Who = who, Kind = "person", N = 1 });
        await db.SaveChangesAsync();
        await db.RunAsAgentAsync(ses, async () =>
        {
            foreach (var w in await db.Work.Where(w => w.Who == who && w.Kind == "person").ToListAsync())
            {
                w.N = 99;
            }
        });
        db.Work.Add(new Work { Who = who, Kind = "person", N = 1 });
        await db.SaveChangesAsync();
    }
    Console.WriteLine("proof " + who);
}

sealed class FailedException : Exception
{
}

[Table("work")]
sealed class Work
{
    [Key, Column("id")]
    public int Id { get; set; }

    [Column("who")]
    public string Who { get; set; } = "";

    [Column("kind")]
    public string Kind { get; set; } = "";

    [Column("n")]
    public int N { get; set; }
}

sealed class Shop : DbContext
{
    private readonly string engine;
    private readonly string address;
    private readonly bool retry;

    public Shop(string engine, string address, bool retry)
    {
        this.engine = engine;
        this.address = address;
        this.retry = retry;
    }

    public DbSet<Work> Work => Set<Work>();

    protected override void OnConfiguring(DbContextOptionsBuilder o)
    {
        switch (engine)
        {
            case "postgresql":
                o.UseNpgsql(address, x => { if (retry) { x.EnableRetryOnFailure(); } });
                break;
            case "sqlite":
                o.UseSqlite(address);
                break;
            default:
                o.UseMySql(address, engine == "mysql" ? new MySqlServerVersion("8.4.0") : new MariaDbServerVersion("10.11.0"), x => { if (retry) { x.EnableRetryOnFailure(); } });
                break;
        }
    }
}

/// <summary>Without a database server: SQLite in memory.</summary>
static class Check
{
    internal static async Task<int> All()
    {
        var failed = 0;
        foreach (var (name, run) in new (string, Func<Task>)[]
        {
            ("statements are the shared ones", StatementsAreTheSharedOnes),
            ("session id is checked", SessionIdIsChecked),
            ("only the agent's work is marked", OnlyTheAgentsWorkIsMarked),
            ("without Kestiro the work just runs", WithoutKestiroTheWorkJustRuns),
        })
        {
            try
            {
                await run();
                Console.WriteLine("ok      " + name);
            }
            catch (Exception e)
            {
                failed++;
                Console.WriteLine("failed  " + name + ": " + e);
            }
        }
        return failed;
    }

    private static void Same<T>(T want, T got)
    {
        if (!EqualityComparer<T>.Default.Equals(want, got))
        {
            throw new InvalidOperationException($"got {got}, want {want}");
        }
    }

    private static async Task Refused(string part, Func<Task> work)
    {
        try
        {
            await work();
        }
        catch (Exception e) when (e.Message.Contains(part))
        {
            return;
        }
        throw new InvalidOperationException("nothing was thrown, want: " + part);
    }

    private static async Task StatementsAreTheSharedOnes()
    {
        var file = Path.Combine("..", "..", "statements.json");
        var shared = await File.ReadAllTextAsync(file);
        foreach (var engine in new[] { "postgresql", "mysql", "sqlite" })
        {
            foreach (var q in AgentSession.MarkStatements(engine, "SESSION").Concat(AgentSession.ClearStatements(engine)))
            {
                var text = engine == "mysql" ? q["/*!50000 ".Length..^" */".Length] : q;
                Same(true, shared.Contains('"' + text + '"'));
            }
        }
        await Refused("not available for oracle", () => Task.FromResult(AgentSession.MarkStatements("oracle", "ses_1")));
    }

    private static async Task SessionIdIsChecked()
    {
        foreach (var bad in new[] { "a'b", "a b", "", null, "a\n", new string('x', 129), "'; DROP TABLE work; --" })
        {
            await Refused("Kestiro: a session id", () => Task.FromResult(AgentSession.MarkStatements("mysql", bad)));
        }
        Same(true, AgentSession.MarkStatements("MariaDB", "ses_1")[0].EndsWith("'ses_1' */"));
    }

    // What Kestiro sets up on SQLite, reduced to what the mark touches.
    private static SqliteConnection Database(bool withKestiro)
    {
        var db = new SqliteConnection("Data Source=:memory:");
        db.Open();
        db.Execute("CREATE TABLE work(id INTEGER PRIMARY KEY, kind TEXT); CREATE TABLE history(id INTEGER, session TEXT, actor TEXT, txid INTEGER)");
        if (withKestiro)
        {
            db.Execute("CREATE TABLE kestiro_session(id INTEGER PRIMARY KEY CHECK (id = 1), session_id TEXT, actor TEXT, txid INTEGER NOT NULL DEFAULT 0); INSERT INTO kestiro_session(id) VALUES (1); CREATE TRIGGER work_ai AFTER INSERT ON work BEGIN INSERT INTO history SELECT NEW.id, session_id, actor, txid FROM kestiro_session; END");
        }
        return db;
    }

    private static async Task OnlyTheAgentsWorkIsMarked()
    {
        using var db = Database(true);
        int Add(DbTransaction? tx, string kind) => db.Execute("INSERT INTO work(kind) VALUES (@kind)", new { kind }, tx);
        Same(true, await AgentSession.RecordingAsync(db));
        Same(7, AgentSession.Run(db, "ses_a", tx =>
        {
            Add(tx, "agent");
            AgentSession.Run(tx, "ses_b", inner => Add(inner, "inner"));
            Refused("no", () => Task.FromResult(AgentSession.Run<int>(tx, "ses_c", inner =>
            {
                Add(inner, "lost");
                throw new InvalidOperationException("no");
            }))).GetAwaiter().GetResult();
            Add(tx, "agent");
            return 7;
        }));
        Add(null, "person");
        await Refused("stop", () => AgentSession.RunAsync(db, "ses_a", tx =>
        {
            Add(tx, "lost");
            throw new InvalidOperationException("stop");
        }));
        Add(null, "person");
        using (var own = db.BeginTransaction())
        {
            Add(own, "person");
            await AgentSession.RunAsync(own, "ses_d", tx => Task.FromResult(Add(tx, "agent")));
            Add(own, "person");
            own.Commit();
        }
        var got = string.Join(", ", db.Query<string>("SELECT ifnull(session, 'none') || ' ' || ifnull(actor, 'none') || ' ' || txid FROM history ORDER BY id"));
        Same("ses_a agent 1, ses_b agent 1, ses_a agent 1, none none 1, none none 1, none none 1, ses_d agent 2, none none 2", got);
    }

    private static async Task WithoutKestiroTheWorkJustRuns()
    {
        using var db = Database(false);
        Same(false, await AgentSession.RecordingAsync(db));
        Same(1, AgentSession.Run(db, "ses_a", tx => db.Execute("INSERT INTO work(kind) VALUES ('agent')", transaction: tx)));
    }
}
