<?php

// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
//
// php tests/run.php: without a database server, with SQLite when PHP has it.
// The proof folder runs every library against real servers.

declare(strict_types=1);

use Kestiro\Session\AgentSession;

require __DIR__ . '/../src/Statements.php';
require __DIR__ . '/../src/AgentSession.php';

$failed = 0;
function check(string $name, callable $test): void
{
    global $failed;
    try {
        $test();
        echo "ok      $name\n";
    } catch (\Throwable $e) {
        $failed++;
        echo "FAILED  $name: {$e->getMessage()} ({$e->getFile()}:{$e->getLine()})\n";
    }
}
function same(mixed $want, mixed $got): void
{
    if ($want !== $got) {
        throw new \RuntimeException('got ' . json_encode($got) . ', want ' . json_encode($want));
    }
}
function throws(string $part, callable $f): void
{
    try {
        $f();
    } catch (\Throwable $e) {
        if (str_contains($e->getMessage(), $part)) {
            return;
        }
        throw $e;
    }
    throw new \RuntimeException("nothing was thrown, want: $part");
}

check('the statements are the shared ones', function (): void {
    $shared = json_decode((string) file_get_contents(__DIR__ . '/../../statements.json'), true);
    foreach (['postgresql', 'mysql', 'sqlite'] as $engine) {
        same(array_map(fn ($q) => str_replace('SESSION', 'ses_1', $q), $shared[$engine]['mark']), AgentSession::markStatements($engine, 'ses_1'));
        same($shared[$engine]['clear'], AgentSession::clearStatements($engine));
    }
    throws('not available for oracle', fn () => AgentSession::markStatements('oracle', 'ses_1'));
});

check('a session id is checked, and comes from Guard when none is given', function (): void {
    putenv('KESTIRO_GUARD_SESSION');
    foreach (["a'b", 'a b', '', null, "a\n", str_repeat('x', 129), "'; DROP TABLE work; --"] as $bad) {
        throws('Kestiro: a session id', fn () => AgentSession::markStatements('mysql', $bad));
    }
    putenv('KESTIRO_GUARD_SESSION=ses_env');
    same(true, str_ends_with(AgentSession::markStatements('mysql')[0], "'ses_env'"));
    putenv('KESTIRO_GUARD_SESSION');
});

check('an unknown object is refused', fn () => throws('is not known', fn () => AgentSession::transaction(new \stdClass(), 'ses_a', fn () => 1)));

if (!in_array('sqlite', \PDO::getAvailableDrivers(), true)) {
    echo "skipped the SQLite checks: this PHP has no pdo_sqlite\n";
    exit($failed ? 1 : 0);
}

/** What Kestiro sets up on SQLite, reduced to what the mark touches. */
function database(bool $withKestiro = true): \PDO
{
    $db = new \PDO('sqlite::memory:');
    $db->exec('CREATE TABLE work(id INTEGER PRIMARY KEY, kind TEXT); CREATE TABLE history(id INTEGER, session TEXT, actor TEXT, txid INTEGER)');
    if ($withKestiro) {
        $db->exec('CREATE TABLE kestiro_session(id INTEGER PRIMARY KEY CHECK (id = 1), session_id TEXT, actor TEXT, txid INTEGER NOT NULL DEFAULT 0);
            INSERT INTO kestiro_session(id) VALUES (1);
            CREATE TRIGGER work_ai AFTER INSERT ON work BEGIN INSERT INTO history SELECT NEW.id, session_id, actor, txid FROM kestiro_session; END');
    }

    return $db;
}
$add = fn (\PDO $db, string $kind) => $db->exec("INSERT INTO work(kind) VALUES ('$kind')");

check("only the agent's work is marked", function () use ($add): void {
    $db = database();
    same(true, AgentSession::recording($db));
    same(7, AgentSession::transaction($db, 'ses_a', function (\PDO $tx) use ($add): int {
        $add($tx, 'agent');
        AgentSession::transaction($tx, 'ses_b', fn () => $add($tx, 'inner'));
        throws('no', fn () => AgentSession::transaction($tx, 'ses_c', function () use ($add, $tx): void {
            $add($tx, 'lost');
            throw new \RuntimeException('no');
        }));
        $add($tx, 'agent');

        return 7;
    }));
    $add($db, 'person');
    throws('stop', fn () => AgentSession::transaction($db, 'ses_a', function () use ($add, $db): void {
        $add($db, 'lost');
        throw new \RuntimeException('stop');
    }));
    $add($db, 'person');
    $db->beginTransaction();
    $add($db, 'person');
    AgentSession::transaction($db, 'ses_d', fn () => $add($db, 'agent'));
    $add($db, 'person');
    $db->commit();
    $got = array_map(fn ($r) => implode(' ', array_map(fn ($v) => $v ?? '-', $r)), $db->query('SELECT session, actor, txid FROM history ORDER BY id')->fetchAll(\PDO::FETCH_NUM));
    same(['ses_a agent 1', 'ses_b agent 1', 'ses_a agent 1', '- - 1', '- - 1', '- - 1', 'ses_d agent 2', '- - 2'], $got);
});

check('without Kestiro the work just runs', function () use ($add): void {
    $db = database(false);
    same(false, AgentSession::recording($db));
    AgentSession::transaction($db, 'ses_a', fn () => $add($db, 'agent'));
    same(1, (int) $db->query('SELECT COUNT(*) FROM work')->fetchColumn());
});

exit($failed ? 1 : 0);
