# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Marks the work of an AI agent in a database, so that Kestiro Recovery can
tell it from the work of people and undo only the agent's changes.

    from kestiro_session import agent_transaction

    with agent_transaction(db, "ses_42") as tx:
        tx.execute("UPDATE orders SET status = 'refunded' WHERE id = 7")

``db`` is a connection of psycopg, psycopg2, asyncpg, PyMySQL, mysqlclient,
mysql-connector-python or sqlite3, an Engine, Connection or Session of
SQLAlchemy (also the async ones, with ``async with``), or a Django
connection (``django.db.connection``).
"""

from __future__ import annotations

import os
import re
from contextlib import asynccontextmanager, contextmanager
from typing import Any, AsyncIterator, Callable, Iterator, List, Optional

from ._statements import CLEAR, MARK, RECORDING

__all__ = ["agent_transaction", "recording", "recording_async", "mark_statements", "clear_statements"]
__version__ = "0.1.0"

_ENGINES = {
    "postgresql": "postgresql", "postgres": "postgresql", "psycopg": "postgresql", "psycopg2": "postgresql", "asyncpg": "postgresql",
    "mysql": "mysql", "mariadb": "mysql", "pymysql": "mysql", "MySQLdb": "mysql",
    "sqlite": "sqlite", "sqlite3": "sqlite", "pysqlite3": "sqlite",
}
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}")
_UNKNOWN = (
    "Kestiro: this database object is not known. Use a connection of psycopg, psycopg2, asyncpg, PyMySQL, mysqlclient, "
    "mysql-connector-python or sqlite3, SQLAlchemy or Django, or run mark_statements and clear_statements yourself."
)


def _session_id(value: Optional[str]) -> str:
    """The session id: the one given, or the one Kestiro Guard gave this program."""
    s = value if value else os.environ.get("KESTIRO_GUARD_SESSION", "")
    if not s:
        raise ValueError("Kestiro: a session id is required. Pass one, or set KESTIRO_GUARD_SESSION.")
    if not isinstance(s, str) or not _ID.fullmatch(s):
        raise ValueError("Kestiro: a session id has letters, digits and . _ : @ / + = - only, and at most 128 of them.")
    return s


def _engine(name: str) -> str:
    try:
        return _ENGINES[name]
    except KeyError:
        raise ValueError(f"Kestiro: change history is not available for {name}. It works with PostgreSQL, MySQL, MariaDB and SQLite.") from None


def mark_statements(engine: str, session_id: Optional[str] = None) -> List[str]:
    """The statements that mark the open transaction, for libraries this package does not know."""
    s = _session_id(session_id)
    return [q.replace("SESSION", s) for q in MARK[_engine(engine)]]


def clear_statements(engine: str) -> List[str]:
    """The statements that end the mark. Run them before the transaction ends."""
    return list(CLEAR[_engine(engine)])


class _Mark:
    """The mark on one open transaction. run runs one statement in it."""

    def __init__(self, engine: str, session_id: str) -> None:
        self.engine, self.session_id, self.on = engine, session_id, True

    def _missing(self, err: BaseException) -> bool:
        # SQLite keeps the mark in Kestiro's own table: without it nothing
        # is recorded, and the work just runs.
        return self.engine == "sqlite" and re.search(r"no such table: (main\.)?kestiro_session", str(err)) is not None

    def start(self, run: Callable[[str], Any]) -> None:
        try:
            for q in mark_statements(self.engine, self.session_id):
                run(q)
        except Exception as err:
            if not self._missing(err):
                raise
            self.on = False

    def end(self, run: Callable[[str], Any], last: bool) -> None:
        """last: the transaction ends right after. PostgreSQL then ends the
        mark itself, so triggers that wait for the commit are the agent's too."""
        if self.on and not (last and self.engine == "postgresql"):
            for q in CLEAR[self.engine]:
                run(q)

    def failed(self, run: Callable[[str], Any], broken: Callable[[], Any]) -> None:
        """The transaction is about to be undone. Only MySQL variables outlive that."""
        if self.engine == "mysql":
            try:
                self.end(run, False)
            except Exception:
                broken()

    async def astart(self, run: Callable[[str], Any]) -> None:
        try:
            for q in mark_statements(self.engine, self.session_id):
                await run(q)
        except Exception as err:
            if not self._missing(err):
                raise
            self.on = False

    async def aend(self, run: Callable[[str], Any], last: bool) -> None:
        if self.on and not (last and self.engine == "postgresql"):
            for q in CLEAR[self.engine]:
                await run(q)


def _root(db: Any) -> str:
    """The top package of a connection's class or of one it extends."""
    for c in type(db).__mro__:
        name = (c.__module__ or "").split(".")[0]
        if name in _ENGINES:
            return name
    return ""


def _runner(conn: Any) -> Callable[[str], Any]:
    def run(q: str) -> None:
        cur = conn.cursor()
        try:
            cur.execute(q)
        finally:
            cur.close()

    return run


# ---------------------------------------------------------------------------
# Plain connections

_depths: "dict[int, int]" = {}  # connections inside agent_transaction


def _in_transaction(conn: Any, root: str) -> bool:
    if root == "psycopg2":
        return conn.get_transaction_status() != 0
    if hasattr(conn, "in_transaction"):  # sqlite3, mysql-connector-python
        return bool(conn.in_transaction)
    if isinstance(getattr(conn, "server_status", None), int):  # PyMySQL
        return bool(conn.server_status & 1)
    return id(conn) in _depths  # mysqlclient does not say


@contextmanager
def _plain(conn: Any, root: str, session_id: str) -> Iterator[Any]:
    engine = _engine(root)
    run = _runner(conn)
    inner = _in_transaction(conn, root)
    by_driver = root == "psycopg2" and not conn.autocommit
    depth = _depths.get(id(conn), 0) + 1
    point = f"kestiro_{depth}"
    if inner:
        run(f"SAVEPOINT {point}")
    elif not by_driver:  # it begins one with the first statement itself
        run({"mysql": "START TRANSACTION", "sqlite": "BEGIN IMMEDIATE"}.get(engine, "BEGIN"))
    _depths[id(conn)] = depth
    mark = _Mark(engine, session_id)
    try:
        mark.start(run)
        yield conn
        mark.end(run, not inner)
        if inner:
            run(f"RELEASE SAVEPOINT {point}")
        elif by_driver:
            conn.commit()
        else:
            run("COMMIT")
    except BaseException:
        mark.failed(run, conn.close)
        try:
            if inner:
                run(f"ROLLBACK TO SAVEPOINT {point}")
            elif by_driver:
                conn.rollback()
            else:
                run("ROLLBACK")
        except Exception:
            pass  # the connection is gone, and the transaction with it
        raise
    finally:
        if depth > 1:
            _depths[id(conn)] = depth - 1
        else:
            _depths.pop(id(conn), None)


@contextmanager
def _psycopg(conn: Any, session_id: str) -> Iterator[Any]:
    outer = conn.info.transaction_status != 0
    mark, run = _Mark("postgresql", session_id), conn.execute
    with conn.transaction():
        mark.start(run)
        yield conn
        mark.end(run, not outer)


@asynccontextmanager
async def _apsycopg(conn: Any, session_id: str) -> AsyncIterator[Any]:
    outer = conn.info.transaction_status != 0
    mark, run = _Mark("postgresql", session_id), conn.execute
    async with conn.transaction():
        await mark.astart(run)
        yield conn
        await mark.aend(run, not outer)


@asynccontextmanager
async def _asyncpg(db: Any, session_id: str) -> AsyncIterator[Any]:
    if hasattr(db, "acquire") and not hasattr(db, "is_in_transaction"):
        async with db.acquire() as conn:
            async with _asyncpg(conn, session_id) as c:
                yield c
        return
    outer = db.is_in_transaction()
    mark = _Mark("postgresql", session_id)
    async with db.transaction():
        await mark.astart(db.execute)
        yield db
        await mark.aend(db.execute, not outer)


# ---------------------------------------------------------------------------
# Django


@contextmanager
def _django(conn: Any, session_id: str) -> Iterator[Any]:
    from django.db import transaction  # type: ignore[import-not-found]

    engine = _engine(conn.vendor)
    outer = conn.in_atomic_block
    with transaction.atomic(using=conn.alias):
        # The driver's own connection: it takes a statement in any state.
        run = _runner(conn.connection)
        mark = _Mark(engine, session_id)
        mark.start(run)
        try:
            yield conn
            mark.end(run, not outer)
        except BaseException:
            mark.failed(run, conn.connection.close)
            raise


# ---------------------------------------------------------------------------
# SQLAlchemy


def _check_isolation(conn: Any) -> None:
    level = conn.get_execution_options().get("isolation_level") or getattr(conn.dialect, "_on_connect_isolation_level", None)
    if str(level).upper() == "AUTOCOMMIT":
        raise ValueError("Kestiro: this connection commits every statement by itself, so an agent's work cannot be marked. Use a connection with transactions.")


@contextmanager
def _sa_marked(db: Any, conn: Any, outer: bool, session_id: str) -> Iterator[Any]:
    _check_isolation(conn)
    # The driver's own connection: it takes a statement also after a flush failed.
    raw = conn.connection.dbapi_connection if hasattr(conn.connection, "dbapi_connection") else conn.connection.connection
    run = _runner(raw)
    mark = _Mark(_engine(conn.dialect.name), session_id)
    mark.start(run)
    try:
        yield db
        if hasattr(db, "flush"):
            db.flush()  # what the session has not written yet is the agent's too
        mark.end(run, not outer)
    except BaseException:
        mark.failed(run, conn.invalidate)
        raise


@contextmanager
def _sqlalchemy(db: Any, session_id: str) -> Iterator[Any]:
    if not hasattr(db, "in_transaction"):  # an Engine
        with db.begin() as conn:
            with _sa_marked(conn, conn, False, session_id) as c:
                yield c
        return
    outer = db.in_transaction()
    with db.begin_nested() if outer else db.begin():  # begin_nested writes earlier changes first
        with _sa_marked(db, db.connection() if hasattr(db, "get_bind") else db, outer, session_id) as d:
            yield d


@asynccontextmanager
async def _asqlalchemy(db: Any, session_id: str) -> AsyncIterator[Any]:
    if hasattr(db, "sync_engine") and not hasattr(db, "in_transaction"):  # an AsyncEngine
        async with db.begin() as conn:
            async with _asa_marked(conn, conn, False, session_id) as c:
                yield c
        return
    outer = db.in_transaction()
    async with db.begin_nested() if outer else db.begin():
        async with _asa_marked(db, await db.connection() if hasattr(db, "sync_session") else db, outer, session_id) as d:
            yield d


@asynccontextmanager
async def _asa_marked(db: Any, conn: Any, outer: bool, session_id: str) -> AsyncIterator[Any]:
    from sqlalchemy.util import greenlet_spawn  # type: ignore[import-not-found]

    _check_isolation(conn.sync_connection)
    raw = (await conn.get_raw_connection()).dbapi_connection
    sync = _runner(raw)

    async def run(q: str) -> None:
        await greenlet_spawn(sync, q)

    mark = _Mark(_engine(conn.dialect.name), session_id)
    await mark.astart(run)
    try:
        yield db
        if hasattr(db, "flush"):
            await db.flush()
        await mark.aend(run, not outer)
    except BaseException:
        if mark.engine == "mysql":
            try:
                await mark.aend(run, False)
            except Exception:
                await conn.invalidate()
        raise


# ---------------------------------------------------------------------------


def _is_async(db: Any) -> bool:
    return any(hasattr(db, a) for a in ("sync_engine", "sync_connection", "sync_session")) or "Async" in type(db).__name__ or _root(db) == "asyncpg"


def _is_sqlalchemy(db: Any) -> bool:
    return hasattr(db, "begin") and (hasattr(db, "dialect") or hasattr(db, "get_bind"))


class agent_transaction:
    """Runs a block in one database transaction that is marked as the agent's.

    The block gets the object to work with. When it ends, the transaction is
    committed; when it raises, everything in it is undone. In a transaction
    that is open already, the block becomes a part of it: only that part is
    the agent's, and the caller commits.
    """

    def __init__(self, db: Any, session_id: Optional[str] = None) -> None:
        self._id = _session_id(session_id)
        self._db = db
        self._cm: Any = None

    def __enter__(self) -> Any:
        db = self._db
        if _is_async(db):
            raise TypeError("Kestiro: this is an async connection. Use: async with agent_transaction(...)")
        if hasattr(db, "in_atomic_block"):
            self._cm = _django(db, self._id)
        elif _is_sqlalchemy(db):
            self._cm = _sqlalchemy(db, self._id)
        elif _root(db) == "psycopg":
            self._cm = _psycopg(db, self._id)
        elif _root(db) and hasattr(db, "cursor"):
            self._cm = _plain(db, _root(db), self._id)
        else:
            raise TypeError(_UNKNOWN)
        return self._cm.__enter__()

    def __exit__(self, *exc: Any) -> Any:
        return self._cm.__exit__(*exc)

    async def __aenter__(self) -> Any:
        db = self._db
        if not _is_async(db):
            raise TypeError("Kestiro: this is not an async connection. Use: with agent_transaction(...)" if _root(db) or _is_sqlalchemy(db) else _UNKNOWN)
        if _root(db) == "asyncpg":
            self._cm = _asyncpg(db, self._id)
        elif _root(db) == "psycopg":
            self._cm = _apsycopg(db, self._id)
        else:
            self._cm = _asqlalchemy(db, self._id)
        return await self._cm.__aenter__()

    async def __aexit__(self, *exc: Any) -> Any:
        return await self._cm.__aexit__(*exc)


def recording(db: Any) -> bool:
    """Whether Kestiro records changes in this database (kestiro recover capture)."""
    if hasattr(db, "in_atomic_block"):
        with db.cursor() as cur:
            cur.execute(RECORDING[_engine(db.vendor)])
            return int(cur.fetchone()[0]) > 0
    if _is_sqlalchemy(db):
        if not hasattr(db, "in_transaction"):
            with db.connect() as conn:
                return recording(conn)
        conn = db.connection() if hasattr(db, "get_bind") else db
        return int(conn.exec_driver_sql(RECORDING[_engine(conn.dialect.name)]).scalar()) > 0
    root = _root(db)
    if not root or not hasattr(db, "cursor"):
        raise TypeError(_UNKNOWN)
    cur = db.cursor()
    try:
        cur.execute(RECORDING[_engine(root)])
        return int(cur.fetchone()[0]) > 0
    finally:
        cur.close()


async def recording_async(db: Any) -> bool:
    """The same for async connections."""
    root = _root(db)
    if root == "asyncpg":
        return int(await db.fetchval(RECORDING["postgresql"])) > 0
    if root == "psycopg":
        return int((await (await db.execute(RECORDING["postgresql"])).fetchone())[0]) > 0
    if not _is_async(db):
        raise TypeError(_UNKNOWN)
    if hasattr(db, "sync_engine") and not hasattr(db, "in_transaction"):
        async with db.connect() as conn:
            return await recording_async(conn)
    conn = await db.connection() if hasattr(db, "sync_session") else db
    return int((await conn.exec_driver_sql(RECORDING[_engine(conn.dialect.name)])).scalar()) > 0
