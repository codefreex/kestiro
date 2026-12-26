<?php

// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

declare(strict_types=1);

namespace Kestiro\Session;

/**
 * Marks the work of an AI agent in a database, so that Kestiro Recovery can
 * tell it from the work of people and undo only the agent's changes.
 *
 *     AgentSession::transaction($db, 'ses_42', function ($db) {
 *         $db->exec("UPDATE orders SET status = 'refunded' WHERE id = 7");
 *     });
 *
 * $db is a PDO or mysqli connection, a Laravel connection (DB::connection()),
 * a Doctrine DBAL connection or EntityManager, or WordPress's $wpdb.
 */
final class AgentSession
{
    private const ENGINES = [
        'pgsql' => 'postgresql', 'postgres' => 'postgresql', 'postgresql' => 'postgresql',
        'mysql' => 'mysql', 'mariadb' => 'mysql',
        'sqlite' => 'sqlite',
    ];

    /** @var \WeakMap<object, int>|null connections inside transaction() */
    private static ?\WeakMap $depths = null;

    /**
     * Runs $work in one database transaction that is marked as the agent's
     * and returns what it returns. $work gets the object to use for its
     * statements. When it throws, everything in it is undone. In a
     * transaction that is open already, the work becomes a part of it: only
     * that part is the agent's, and the caller commits.
     *
     * @param string|null $sessionId null takes the one Kestiro Guard gave this program
     */
    public static function transaction(object $db, ?string $sessionId, callable $work): mixed
    {
        $id = self::sessionId($sessionId);
        if (method_exists($db, 'connection') && !method_exists($db, 'transactionLevel') && is_a($db, 'Illuminate\Database\DatabaseManager')) {
            $db = $db->connection();
        }

        return match (true) {
            $db instanceof \PDO => self::pdo($db, $id, $work),
            is_a($db, 'mysqli') => self::plain($db, $id, $work, static function (string $q) use ($db): void {
                if ($db->query($q) === false) {
                    throw new \RuntimeException('Kestiro: ' . $db->error);
                }
            }, static fn () => $db->close()),
            is_a($db, 'wpdb') => self::plain($db, $id, $work, static function (string $q) use ($db): void {
                if ($db->query($q) === false) {
                    throw new \RuntimeException('Kestiro: ' . $db->last_error);
                }
            }, static fn () => $db->close()),
            is_a($db, 'Illuminate\Database\Connection') => self::laravel($db, $id, $work),
            is_a($db, 'Doctrine\ORM\EntityManagerInterface') => self::entityManager($db, $id, $work),
            is_a($db, 'Doctrine\DBAL\Connection') => self::dbal($db, $id, $work),
            default => throw self::unknown(),
        };
    }

    /** Whether Kestiro records changes in this database (kestiro recover capture). */
    public static function recording(object $db): bool
    {
        if (is_a($db, 'Illuminate\Database\DatabaseManager')) {
            $db = $db->connection();
        }
        if (is_a($db, 'Doctrine\ORM\EntityManagerInterface')) {
            $db = $db->getConnection();
        }

        return (int) match (true) {
            $db instanceof \PDO => $db->query(Statements::RECORDING[self::engine((string) $db->getAttribute(\PDO::ATTR_DRIVER_NAME))])->fetchColumn(),
            is_a($db, 'mysqli') => $db->query(Statements::RECORDING['mysql'])->fetch_row()[0],
            is_a($db, 'wpdb') => $db->get_var(Statements::RECORDING['mysql']),
            is_a($db, 'Illuminate\Database\Connection') => $db->scalar(Statements::RECORDING[self::engine($db->getDriverName())]),
            is_a($db, 'Doctrine\DBAL\Connection') => $db->fetchOne(Statements::RECORDING[self::platform($db)]),
            default => throw self::unknown(),
        } > 0;
    }

    /**
     * The statements that mark the open transaction, for libraries this package does not know.
     *
     * @return list<string>
     */
    public static function markStatements(string $engine, ?string $sessionId = null): array
    {
        $id = self::sessionId($sessionId);

        return array_map(static fn (string $q): string => str_replace('SESSION', $id, $q), Statements::MARK[self::engine($engine)]);
    }

    /**
     * The statements that end the mark. Run them before the transaction ends.
     *
     * @return list<string>
     */
    public static function clearStatements(string $engine): array
    {
        return Statements::CLEAR[self::engine($engine)];
    }

    private static function sessionId(?string $id): string
    {
        $s = (string) ($id ?? getenv('KESTIRO_GUARD_SESSION'));
        if ($s === '') {
            throw new \InvalidArgumentException('Kestiro: a session id is required. Pass one, or set KESTIRO_GUARD_SESSION.');
        }
        if (preg_match('~\A[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}\z~', $s) !== 1) {
            throw new \InvalidArgumentException('Kestiro: a session id has letters, digits and . _ : @ / + = - only, and at most 128 of them.');
        }

        return $s;
    }

    private static function engine(string $name): string
    {
        return self::ENGINES[strtolower($name)]
            ?? throw new \InvalidArgumentException("Kestiro: change history is not available for $name. It works with PostgreSQL, MySQL, MariaDB and SQLite.");
    }

    private static function unknown(): \InvalidArgumentException
    {
        return new \InvalidArgumentException('Kestiro: this database object is not known. Use PDO, mysqli, a Laravel or Doctrine connection, an EntityManager or $wpdb, or run markStatements and clearStatements yourself.');
    }

    /**
     * Runs $work between the mark and its end. $ends says that the
     * transaction ends right after: PostgreSQL then ends the mark itself, so
     * triggers that wait for the commit are the agent's too.
     */
    private static function marked(callable $run, string $engine, string $id, bool $ends, callable $work, ?callable $drop = null): mixed
    {
        $on = true;
        try {
            array_map($run, self::markStatements($engine, $id));
        } catch (\Throwable $e) {
            // SQLite keeps the mark in Kestiro's own table: without it
            // nothing is recorded, and the work just runs.
            if ($engine !== 'sqlite' || preg_match('/no such table: (main\.)?kestiro_session/', $e->getMessage()) !== 1) {
                throw $e;
            }
            $on = false;
        }
        try {
            $result = $work();
            if ($on && !($ends && $engine === 'postgresql')) {
                array_map($run, Statements::CLEAR[$engine]);
            }

            return $result;
        } catch (\Throwable $e) {
            // The transaction is about to be undone. Only MySQL variables outlive that.
            if ($engine === 'mysql') {
                try {
                    array_map($run, Statements::CLEAR[$engine]);
                } catch (\Throwable) {
                    if ($drop !== null) {
                        try {
                            $drop();
                        } catch (\Throwable) {
                            // it is gone already
                        }
                    }
                }
            }
            throw $e;
        }
    }

    private static function pdo(\PDO $db, string $id, callable $work): mixed
    {
        $engine = self::engine((string) $db->getAttribute(\PDO::ATTR_DRIVER_NAME));
        $run = static function (string $q) use ($db): void {
            if ($db->exec($q) === false) { // when the connection does not throw
                throw new \RuntimeException('Kestiro: ' . ($db->errorInfo()[2] ?? 'the statement failed'));
            }
        };
        $inner = $db->inTransaction();
        $depth = self::enter($db);
        try {
            $inner ? $run("SAVEPOINT kestiro_$depth") : $db->beginTransaction();
            try {
                $result = self::marked($run, $engine, $id, !$inner, static fn () => $work($db));
                $inner ? $run("RELEASE SAVEPOINT kestiro_$depth") : $db->commit();

                return $result;
            } catch (\Throwable $e) {
                try {
                    $inner ? $run("ROLLBACK TO SAVEPOINT kestiro_$depth") : $db->rollBack();
                } catch (\Throwable) {
                    // the connection is gone, and the transaction with it
                }
                throw $e;
            }
        } finally {
            self::leave($db);
        }
    }

    /** mysqli and wpdb. They do not say whether a transaction is open. */
    private static function plain(object $db, string $id, callable $work, callable $run, callable $drop): mixed
    {
        $depth = self::enter($db);
        try {
            $run($depth > 1 ? "SAVEPOINT kestiro_$depth" : 'START TRANSACTION');
            try {
                $result = self::marked($run, 'mysql', $id, false, static fn () => $work($db), $drop);
                $run($depth > 1 ? "RELEASE SAVEPOINT kestiro_$depth" : 'COMMIT');

                return $result;
            } catch (\Throwable $e) {
                try {
                    $run($depth > 1 ? "ROLLBACK TO SAVEPOINT kestiro_$depth" : 'ROLLBACK');
                } catch (\Throwable) {
                    // the connection is gone, and the transaction with it
                }
                throw $e;
            }
        } finally {
            self::leave($db);
        }
    }

    private static function enter(object $db): int
    {
        self::$depths ??= new \WeakMap();

        return self::$depths[$db] = (self::$depths[$db] ?? 0) + 1;
    }

    private static function leave(object $db): void
    {
        self::$depths[$db]--;
    }

    private static function laravel(object $db, string $id, callable $work): mixed
    {
        $engine = self::engine($db->getDriverName());
        $outermost = $db->transactionLevel() === 0;

        return $db->transaction(static fn () => self::marked(static fn (string $q) => $db->unprepared($q), $engine, $id, $outermost, static fn () => $work($db), static fn () => $db->disconnect()));
    }

    private static function platform(object $db): string
    {
        $class = $db->getDatabasePlatform()::class;
        foreach (['PostgreSQL' => 'postgresql', 'MySQL' => 'mysql', 'MariaD' => 'mysql', 'SQLite' => 'sqlite'] as $part => $engine) {
            if (stripos($class, $part) !== false) {
                return $engine;
            }
        }

        return self::engine($class);
    }

    private static function dbal(object $db, string $id, callable $work): mixed
    {
        $engine = self::platform($db);
        $outermost = $db->getTransactionNestingLevel() === 0;

        return $db->transactional(static fn () => self::marked(static fn (string $q) => $db->executeStatement($q), $engine, $id, $outermost, static fn () => $work($db), static fn () => $db->close()));
    }

    private static function entityManager(object $em, string $id, callable $work): mixed
    {
        $db = $em->getConnection();
        $engine = self::platform($db);
        $outermost = $db->getTransactionNestingLevel() === 0;

        return $em->wrapInTransaction(static function () use ($em, $db, $engine, $id, $outermost, $work): mixed {
            $em->flush(); // earlier changes that were not written yet are not the agent's

            return self::marked(static fn (string $q) => $db->executeStatement($q), $engine, $id, $outermost, static function () use ($em, $work): mixed {
                $result = $work($em);
                $em->flush(); // and these are

                return $result;
            }, static fn () => $db->close());
        });
    }
}
