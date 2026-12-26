// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Kestiro.Session
{
    /// <summary>
    /// Marks the work of an AI agent in a database, so that Kestiro Recovery can tell it from the work
    /// of people and undo only the agent's changes. Works with the ADO.NET providers of PostgreSQL,
    /// MySQL, MariaDB and SQLite, and with what uses them (Dapper). For Entity Framework Core see the
    /// package Kestiro.Session.EntityFrameworkCore.
    /// </summary>
    /// <example>
    /// await AgentSession.RunAsync(connection, "ses_42", tx =>
    ///     connection.ExecuteAsync("UPDATE orders SET status = 'refunded' WHERE id = 7", transaction: tx));
    /// </example>
    public static class AgentSession
    {
        private static readonly Regex Id = new Regex(@"\A[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}\z", RegexOptions.CultureInvariant);
        private static readonly Regex NotRecorded = new Regex(@"no such table: (main\.)?kestiro_session");
        private static int points;

        /// <summary>
        /// Runs work in one transaction that is marked as the agent's, and returns what it returns. When
        /// it throws, everything in it is undone. A null session id takes the one Kestiro Guard gave this
        /// program (KESTIRO_GUARD_SESSION). Give the transaction to every command.
        /// </summary>
        public static Task<T> RunAsync<T>(DbConnection connection, string? sessionId, Func<DbTransaction, Task<T>> work, CancellationToken cancel = default) =>
            Own(connection, sessionId, async tx => await work(tx).ConfigureAwait(false), true, cancel).AsTask();

        /// <summary>See the other RunAsync; for work that returns nothing.</summary>
        public static Task RunAsync(DbConnection connection, string? sessionId, Func<DbTransaction, Task> work, CancellationToken cancel = default) =>
            Own(connection, sessionId, async tx =>
            {
                await work(tx).ConfigureAwait(false);
                return 0;
            }, true, cancel).AsTask();

        /// <summary>RunAsync without waiting in the background.</summary>
        public static T Run<T>(DbConnection connection, string? sessionId, Func<DbTransaction, T> work) =>
            Own(connection, sessionId, tx => new ValueTask<T>(work(tx)), false, default).GetAwaiter().GetResult();

        /// <summary>
        /// Marks a part of a transaction that is open already: only this part is the agent's. When work
        /// throws, this part is undone. The caller commits.
        /// </summary>
        public static Task<T> RunAsync<T>(DbTransaction transaction, string? sessionId, Func<DbTransaction, Task<T>> work) =>
            Part(transaction, sessionId, async tx => await work(tx).ConfigureAwait(false), true).AsTask();

        /// <summary>See the other RunAsync; for work that returns nothing.</summary>
        public static Task RunAsync(DbTransaction transaction, string? sessionId, Func<DbTransaction, Task> work) =>
            Part(transaction, sessionId, async tx =>
            {
                await work(tx).ConfigureAwait(false);
                return 0;
            }, true).AsTask();

        /// <summary>RunAsync without waiting in the background.</summary>
        public static T Run<T>(DbTransaction transaction, string? sessionId, Func<DbTransaction, T> work) =>
            Part(transaction, sessionId, tx => new ValueTask<T>(work(tx)), false).GetAwaiter().GetResult();

        /// <summary>
        /// For libraries that open and end the transaction themselves: runs work between the mark and its
        /// end. last says that the transaction ends right after: PostgreSQL then ends the mark itself, so
        /// triggers that wait for the commit are the agent's too.
        /// </summary>
        public static Task<T> MarkedAsync<T>(DbTransaction transaction, string? sessionId, bool last, Func<Task<T>> work) =>
            Marked(transaction, sessionId, last, async () => await work().ConfigureAwait(false), true).AsTask();

        /// <summary>Whether Kestiro records changes in this database (kestiro recover capture).</summary>
        public static async Task<bool> RecordingAsync(DbConnection connection)
        {
            using (var command = connection.CreateCommand())
            {
                command.CommandText = Statements.Recording[Engine(connection)];
                return Convert.ToInt64(await command.ExecuteScalarAsync().ConfigureAwait(false), CultureInfo.InvariantCulture) > 0;
            }
        }

        /// <summary>
        /// The statements that mark the open transaction, for libraries this package does not know. engine
        /// is postgresql, mysql, mariadb or sqlite.
        /// </summary>
        public static IReadOnlyList<string> MarkStatements(string engine, string? sessionId = null)
        {
            var id = SessionId(sessionId);
            return Text(Statements.Mark, engine).Select(q => q.Replace("SESSION", id)).ToArray();
        }

        /// <summary>The statements that end the mark. Run them before the transaction ends.</summary>
        public static IReadOnlyList<string> ClearStatements(string engine) => Text(Statements.Clear, engine).ToArray();

        private static IEnumerable<string> Text(Dictionary<string, string[]> all, string engine)
        {
            switch (engine.ToLowerInvariant())
            {
                case "postgresql":
                case "postgres":
                    return all["postgresql"];
                case "mysql":
                case "mariadb":
                    // MySQL runs the text of such a comment; providers do not look for parameters in it.
                    return all["mysql"].Select(q => "/*!50000 " + q + " */");
                case "sqlite":
                    return all["sqlite"];
                default:
                    throw new ArgumentException("Kestiro: change history is not available for " + engine + ". It works with PostgreSQL, MySQL, MariaDB and SQLite.");
            }
        }

        private static string SessionId(string? id)
        {
            var s = string.IsNullOrEmpty(id) ? Environment.GetEnvironmentVariable("KESTIRO_GUARD_SESSION") : id;
            if (string.IsNullOrEmpty(s))
            {
                throw new ArgumentException("Kestiro: a session id is required. Pass one, or set KESTIRO_GUARD_SESSION.");
            }
            if (!Id.IsMatch(s!))
            {
                throw new ArgumentException("Kestiro: a session id has letters, digits and . _ : @ / + = - only, and at most 128 of them.");
            }
            return s!;
        }

        private static string Engine(DbConnection connection)
        {
            var name = connection.GetType().FullName ?? "";
            if (name.StartsWith("Npgsql.", StringComparison.Ordinal))
            {
                return "postgresql";
            }
            if (name.IndexOf("MySql", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return "mysql";
            }
            if (name.IndexOf("Sqlite", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return "sqlite";
            }
            throw new ArgumentException("Kestiro: the connection " + name + " is not known. Pass the provider's own connection, or run MarkStatements and ClearStatements in your transaction.");
        }

        private static async ValueTask<T> Own<T>(DbConnection connection, string? sessionId, Func<DbTransaction, ValueTask<T>> work, bool wait, CancellationToken cancel)
        {
            SessionId(sessionId);
            Engine(connection);
            var opened = connection.State == ConnectionState.Closed;
            if (opened && wait)
            {
                await connection.OpenAsync(cancel).ConfigureAwait(false);
            }
            else if (opened)
            {
                connection.Open();
            }
            try
            {
                var tx = wait ? await connection.BeginTransactionAsync(cancel).ConfigureAwait(false) : connection.BeginTransaction();
                try
                {
                    // Dispose undoes a transaction that was not committed.
                    var result = await Marked(tx, sessionId, true, () => work(tx), wait).ConfigureAwait(false);
                    cancel.ThrowIfCancellationRequested();
                    if (wait)
                    {
                        await tx.CommitAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    else
                    {
                        tx.Commit();
                    }
                    return result;
                }
                finally
                {
                    if (wait)
                    {
                        await tx.DisposeAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        tx.Dispose();
                    }
                }
            }
            finally
            {
                if (opened)
                {
                    connection.Close();
                }
            }
        }

        private static async ValueTask<T> Part<T>(DbTransaction tx, string? sessionId, Func<DbTransaction, ValueTask<T>> work, bool wait)
        {
            SessionId(sessionId);
            var point = "kestiro_" + Interlocked.Increment(ref points).ToString(CultureInfo.InvariantCulture);
            await Execute(tx, "SAVEPOINT " + point, wait).ConfigureAwait(false);
            T result;
            try
            {
                result = await Marked(tx, sessionId, false, () => work(tx), wait).ConfigureAwait(false);
            }
            catch
            {
                await Execute(tx, "ROLLBACK TO SAVEPOINT " + point, wait).ConfigureAwait(false);
                throw;
            }
            await Execute(tx, "RELEASE SAVEPOINT " + point, wait).ConfigureAwait(false);
            return result;
        }

        private static async ValueTask<T> Marked<T>(DbTransaction tx, string? sessionId, bool last, Func<ValueTask<T>> work, bool wait)
        {
            var connection = tx.Connection ?? throw new ArgumentException("Kestiro: this transaction has ended.");
            var engine = Engine(connection);
            var on = true;
            try
            {
                foreach (var q in MarkStatements(engine, sessionId))
                {
                    await Execute(tx, q, wait).ConfigureAwait(false);
                }
            }
            catch (DbException e) when (engine == "sqlite" && NotRecorded.IsMatch(e.Message))
            {
                on = false; // Kestiro keeps the mark in its own table: without it nothing is recorded, and the work just runs
            }
            try
            {
                var result = await work().ConfigureAwait(false);
                if (on && !(last && engine == "postgresql"))
                {
                    foreach (var q in ClearStatements(engine))
                    {
                        await Execute(tx, q, wait).ConfigureAwait(false);
                    }
                }
                return result;
            }
            catch when (engine == "mysql")
            {
                // The only mark that outlives the transaction, which is about to be undone.
                try
                {
                    await Execute(tx, ClearStatements(engine)[0], wait).ConfigureAwait(false);
                }
                catch (Exception e) when (e is DbException || e is InvalidOperationException)
                {
                    connection.Close();
                }
                throw;
            }
        }

        private static async ValueTask Execute(DbTransaction tx, string q, bool wait)
        {
            using (var command = tx.Connection!.CreateCommand())
            {
                command.Transaction = tx;
                command.CommandText = q;
                if (wait)
                {
                    await command.ExecuteNonQueryAsync().ConfigureAwait(false);
                }
                else
                {
                    command.ExecuteNonQuery();
                }
            }
        }
    }
}
