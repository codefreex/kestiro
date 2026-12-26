# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Without a database server: SQLite, which comes with Python. The proof
folder runs every library against real servers."""

import json
import os
import pathlib
import sqlite3
import unittest
from unittest import mock

from kestiro_session import agent_transaction, clear_statements, mark_statements, recording

STATEMENTS = json.loads((pathlib.Path(__file__).parents[2] / "statements.json").read_text("utf-8"))


def database(with_kestiro=True):
    """What Kestiro sets up on SQLite, reduced to what the mark touches."""
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE work(id INTEGER PRIMARY KEY, kind TEXT); CREATE TABLE history(id INTEGER, session TEXT, actor TEXT, txid INTEGER)")
    if with_kestiro:
        db.executescript(
            """CREATE TABLE kestiro_session(id INTEGER PRIMARY KEY CHECK (id = 1), session_id TEXT, actor TEXT, txid INTEGER NOT NULL DEFAULT 0);
            INSERT INTO kestiro_session(id) VALUES (1);
            CREATE TRIGGER work_ai AFTER INSERT ON work BEGIN INSERT INTO history SELECT NEW.id, session_id, actor, txid FROM kestiro_session; END"""
        )
    return db


def add(db, kind):
    db.execute("INSERT INTO work(kind) VALUES (?)", (kind,))


class SessionTest(unittest.TestCase):
    def test_statements_are_the_shared_ones(self):
        for engine in ("postgresql", "mysql", "sqlite"):
            self.assertEqual(mark_statements(engine, "ses_1"), [q.replace("SESSION", "ses_1") for q in STATEMENTS[engine]["mark"]])
            self.assertEqual(clear_statements(engine), STATEMENTS[engine]["clear"])
        with self.assertRaisesRegex(ValueError, "not available for oracle"):
            mark_statements("oracle", "ses_1")

    def test_session_id_is_checked(self):
        for bad in ("a'b", "a b", "", None, "a\n", "x" * 129, "'; DROP TABLE work; --"):
            with self.subTest(bad), mock.patch.dict(os.environ, {"KESTIRO_GUARD_SESSION": ""}), self.assertRaises(ValueError):
                mark_statements("mysql", bad)
        with mock.patch.dict(os.environ, {"KESTIRO_GUARD_SESSION": "ses_env"}):
            self.assertTrue(mark_statements("mysql")[0].endswith("'ses_env'"))

    def test_only_the_agents_work_is_marked(self):
        db = database()
        self.assertTrue(recording(db))
        with agent_transaction(db, "ses_a") as tx:
            add(tx, "agent")
            with agent_transaction(tx, "ses_b"):
                add(tx, "inner")
            with self.assertRaisesRegex(RuntimeError, "no"):
                with agent_transaction(tx, "ses_c"):
                    add(tx, "lost")
                    raise RuntimeError("no")
            add(tx, "agent")
        add(db, "person")
        db.commit()
        with self.assertRaisesRegex(RuntimeError, "stop"):
            with agent_transaction(db, "ses_a"):
                add(db, "lost")
                raise RuntimeError("stop")
        add(db, "person")  # opens a transaction of the caller's own
        with agent_transaction(db, "ses_d"):
            add(db, "agent")
        add(db, "person")
        self.assertTrue(db.in_transaction)
        db.commit()
        got = db.execute("SELECT session, actor, txid FROM history ORDER BY id").fetchall()
        self.assertEqual(got, [("ses_a", "agent", 1), ("ses_b", "agent", 1), ("ses_a", "agent", 1), (None, None, 1), (None, None, 1), ("ses_d", "agent", 2), (None, None, 2)])
        self.assertEqual(db.execute("SELECT COUNT(*) FROM work WHERE kind = 'lost'").fetchone()[0], 0)

    def test_without_kestiro_the_work_just_runs(self):
        db = database(with_kestiro=False)
        self.assertFalse(recording(db))
        with agent_transaction(db, "ses_a"):
            add(db, "agent")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM work").fetchone()[0], 1)
        self.assertFalse(db.in_transaction)

    def test_unknown_objects_are_refused(self):
        for bad in (object(), None, 5):
            with self.assertRaisesRegex(TypeError, "is not known"):
                with agent_transaction(bad, "ses_a"):
                    pass


if __name__ == "__main__":
    unittest.main()
