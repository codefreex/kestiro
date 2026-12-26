// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Kestiro.Session.EntityFrameworkCore
{
    /// <summary>Marks an agent's work done with Entity Framework Core; see <see cref="AgentSession"/>.</summary>
    public static class DbContextAgentSession
    {
        private static int points;

        /// <summary>
        /// Runs work in one transaction that is marked as the agent's, saves its changes, and returns
        /// what it returns. When it throws, everything in it is undone, and the context forgets the
        /// entities it knew. In a transaction that is open already (Database.BeginTransaction), the work
        /// becomes a part of it: only that part is the agent's, and the caller commits. With a provider
        /// that tries again after a lost connection, work can run more than once. A null session id takes
        /// the one Kestiro Guard gave this program (KESTIRO_GUARD_SESSION).
        /// </summary>
        public static async Task<T> RunAsAgentAsync<T>(this DbContext db, string? sessionId, Func<Task<T>> work, CancellationToken cancel = default)
        {
            AgentSession.MarkStatements("postgresql", sessionId); // refuses a bad id before anything runs
            var open = db.Database.CurrentTransaction;
            if (open == null)
            {
                return await db.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
                {
                    var tx = await db.Database.BeginTransactionAsync(cancel).ConfigureAwait(false);
                    await using (tx.ConfigureAwait(false))
                    {
                        var result = await Marked(db, tx, sessionId, true, work, cancel).ConfigureAwait(false);
                        await tx.CommitAsync(CancellationToken.None).ConfigureAwait(false);
                        return result;
                    }
                }).ConfigureAwait(false);
            }
            var point = "kestiro_ef_" + Interlocked.Increment(ref points).ToString(CultureInfo.InvariantCulture);
            await open.CreateSavepointAsync(point, cancel).ConfigureAwait(false);
            T value;
            try
            {
                value = await Marked(db, open, sessionId, false, work, cancel).ConfigureAwait(false);
            }
            catch
            {
                await open.RollbackToSavepointAsync(point, CancellationToken.None).ConfigureAwait(false);
                throw;
            }
            await open.ReleaseSavepointAsync(point, CancellationToken.None).ConfigureAwait(false);
            return value;
        }

        /// <summary>See the other RunAsAgentAsync; for work that returns nothing.</summary>
        public static Task RunAsAgentAsync(this DbContext db, string? sessionId, Func<Task> work, CancellationToken cancel = default) =>
            db.RunAsAgentAsync(sessionId, async () =>
            {
                await work().ConfigureAwait(false);
                return 0;
            }, cancel);

        private static async Task<T> Marked<T>(DbContext db, IDbContextTransaction tx, string? sessionId, bool last, Func<Task<T>> work, CancellationToken cancel)
        {
            await db.SaveChangesAsync(cancel).ConfigureAwait(false); // earlier changes that were not saved yet are not the agent's
            try
            {
                return await AgentSession.MarkedAsync(tx.GetDbTransaction(), sessionId, last, async () =>
                {
                    var result = await work().ConfigureAwait(false);
                    await db.SaveChangesAsync(cancel).ConfigureAwait(false); // and these are
                    cancel.ThrowIfCancellationRequested();
                    return result;
                }).ConfigureAwait(false);
            }
            catch
            {
                db.ChangeTracker.Clear(); // what it knows is not in the database, and must not be saved later as somebody else's
                throw;
            }
        }
    }
}
