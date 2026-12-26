# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Runs the same steps with every library this package knows, against real
databases that Kestiro records. The caller
(cli/pkg/rewind/helpers_test.go) then checks the recorded changes and undoes
the agents' work."""

import asyncio
import importlib.util
import os
import pathlib
import ssl
import sys
import traceback
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "src"))
from kestiro_session import agent_transaction, recording, recording_async  # noqa: E402

URLS = {k: os.environ.get("PROOF_" + v) for k, v in {"postgresql": "PG", "mysql": "MYSQL", "mariadb": "MARIADB", "sqlite": "SQLITE"}.items()}
ONLY = os.environ.get("PROOF_ONLY", "")


class Failed(Exception):
    pass


def installed(name):
    """Drivers that this repository does not list are used when they are there; see ../../README.md."""
    try:
        there = importlib.util.find_spec(name) is not None
    except ModuleNotFoundError:
        there = False
    if not there:
        print("not installed: " + name, flush=True)
    return there


def insert(who, kind, n):
    return f"INSERT INTO work(who, kind, n) VALUES ('{who}', '{kind}', {n})"


def change(who, n):
    return f"UPDATE work SET n = {n} WHERE who = '{who}' AND kind = 'person'"


def steps(who, db, add, update, plain=None, commit=None):
    """add(tx, kind, n) and update(tx, n) use what agent_transaction gives."""
    ses = "proof." + who.replace("/", ".")
    assert recording(db)
    if commit:
        commit()  # reading opened a transaction
    with agent_transaction(db, ses) as tx:
        add(tx, "agent", 1)
        with agent_transaction(tx, ses + ".inner") as inner:
            add(inner, "inner", 1)
        add(tx, "agent", 2)
    try:
        with agent_transaction(db, ses) as tx:
            add(tx, "lost", 1)
            raise Failed
    except Failed:
        pass
    else:
        raise AssertionError("the failure was hidden")
    (plain or (lambda f: f(db)))(lambda tx: add(tx, "person", 1))
    if commit:
        commit()
    with agent_transaction(db, ses) as tx:
        update(tx, 99)
    (plain or (lambda f: f(db)))(lambda tx: add(tx, "person", 1))
    if commit:
        commit()
    print("proof " + who, flush=True)


async def asteps(who, db, add, update, plain, commit=None):
    ses = "proof." + who.replace("/", ".")
    assert await recording_async(db)
    if commit:
        await commit()
    async with agent_transaction(db, ses) as tx:
        await add(tx, "agent", 1)
        async with agent_transaction(tx, ses + ".inner") as inner:
            await add(inner, "inner", 1)
        await add(tx, "agent", 2)
    try:
        async with agent_transaction(db, ses) as tx:
            await add(tx, "lost", 1)
            raise Failed
    except Failed:
        pass
    else:
        raise AssertionError("the failure was hidden")
    await plain(lambda tx: add(tx, "person", 1))
    async with agent_transaction(db, ses) as tx:
        await update(tx, 99)
    await plain(lambda tx: add(tx, "person", 1))
    print("proof " + who, flush=True)


def by_cursor(who):
    def run(conn, q):
        cur = conn.cursor()
        cur.execute(q)
        cur.close()

    return lambda c, kind, n: run(c, insert(who, kind, n)), lambda c, n: run(c, change(who, n))


def drivers(engine, url):
    u = urlsplit(url)
    c = {"host": u.hostname, "port": u.port, "user": u.username, "password": unquote(u.password or "")}
    name = u.path[1:]
    if engine == "sqlite":
        import sqlite3

        yield "sqlite3", lambda: sqlite3.connect(url)
        yield "sqlite3-manual", lambda: sqlite3.connect(url, isolation_level=None)
        if sys.version_info >= (3, 12):
            yield "sqlite3-autocommit", lambda: sqlite3.connect(url, autocommit=True)
    elif engine == "postgresql":
        if installed("psycopg"):
            import psycopg

            yield "psycopg", lambda: psycopg.connect(url)
            yield "psycopg-autocommit", lambda: psycopg.connect(url, autocommit=True)
        if installed("psycopg2"):
            import psycopg2

            def auto():
                conn = psycopg2.connect(url)
                conn.autocommit = True
                return conn

            yield "psycopg2", lambda: psycopg2.connect(url)
            yield "psycopg2-autocommit", auto
    else:
        import pymysql

        tls = ssl.create_default_context()
        tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE  # the test servers sign their own certificates
        yield "pymysql", lambda: pymysql.connect(database=name, ssl=tls, **c)
        yield "pymysql-autocommit", lambda: pymysql.connect(database=name, ssl=tls, autocommit=True, **c)
        if installed("MySQLdb"):
            import MySQLdb

            yield "mysqlclient", lambda: MySQLdb.connect(database=name, ssl_mode="REQUIRED" if engine == "mysql" else "PREFERRED", **c)
        if installed("mysql.connector"):
            import mysql.connector

            yield "mysql-connector", lambda: mysql.connector.connect(database=name, **c)
            yield "mysql-connector-pure", lambda: mysql.connector.connect(database=name, use_pure=True, **c)


def with_drivers(engine, url):
    for lib, connect in drivers(engine, url):

        def one(who, connect=connect):
            conn = connect()
            add, update = by_cursor(who)
            steps(who, conn, add, update, commit=conn.commit)
            conn.close()

        yield lib, one


def with_sqlalchemy(engine, url):
    import sqlalchemy as sa
    from sqlalchemy import orm

    u = sa.engine.make_url("sqlite:///" + url if engine == "sqlite" else url).difference_update_query(["sslmode"])
    args = {}
    if engine == "postgresql":
        u = u.set(drivername="postgresql+psycopg")
        args = {"connect_args": {"sslmode": "require"}}
    elif engine != "sqlite":
        u = u.set(drivername=engine + "+pymysql")

    class Base(orm.DeclarativeBase):
        pass

    class Work(Base):
        __tablename__ = "work"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        who: orm.Mapped[str]
        kind: orm.Mapped[str]
        n: orm.Mapped[int]

    def make():
        return sa.create_engine(u, pool_size=1, max_overflow=0, **args)

    def core(who):
        def add(c, kind, n):
            c.execute(sa.insert(Work).values(who=who, kind=kind, n=n))

        def update(c, n):
            c.execute(sa.update(Work).where(Work.who == who, Work.kind == "person").values(n=n))

        return add, update

    def by_engine(who):
        eng = make()

        def plain(f):
            with eng.begin() as c:
                f(c)

        steps(who, eng, *core(who), plain=plain)
        eng.dispose()

    def by_connection(who):
        eng = make()
        with eng.connect() as conn:
            steps(who, conn, *core(who), commit=conn.commit)
        eng.dispose()

    def by_session(who):
        # The objects are written when the session decides to, not at add.
        eng = make()
        with orm.Session(eng) as s:

            def add(s, kind, n):
                s.add(Work(who=who, kind=kind, n=n))

            def update(s, n):
                for w in s.scalars(sa.select(Work).where(Work.who == who, Work.kind == "person")):
                    w.n = n

            steps(who, s, add, update, commit=s.commit)
            # A failed flush: the mark must not stay on the connection.
            try:
                with agent_transaction(s, "proof." + who.replace("/", ".") + ".flush") as tx:
                    first = tx.scalars(sa.select(Work.id)).first()
                    tx.execute(sa.insert(Work).values(who=who, kind="lost", n=1))
                    tx.execute(sa.insert(Work).values(id=first, who=who, kind="lost", n=1))
            except sa.exc.IntegrityError:
                pass
            else:
                raise AssertionError("no failure")
            s.rollback()
            add(s, "person", 1)
            s.commit()
        eng.dispose()

    if engine != "postgresql" or installed("psycopg"):
        yield "sqlalchemy-engine", by_engine
        yield "sqlalchemy-connection", by_connection
        yield "sqlalchemy-session", by_session
    if engine != "sqlite":
        yield "sqlalchemy-async", lambda who: asyncio.run(async_sqlalchemy(who, engine, u, Work))


async def async_sqlalchemy(who, engine, u, Work):
    import sqlalchemy as sa
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    tls = ssl.create_default_context()
    tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
    u = u.set(drivername="postgresql+asyncpg" if engine == "postgresql" else engine + "+asyncmy")
    eng = create_async_engine(u, pool_size=1, max_overflow=0, connect_args={"ssl": tls})
    change_all = sa.update(Work).where(Work.who == who, Work.kind == "person")

    async def add_row(c, kind, n):
        await c.execute(sa.insert(Work).values(who=who, kind=kind, n=n))

    async def by_engine(f):
        async with eng.begin() as c:
            await f(c)

    await asteps(who, eng, add_row, lambda c, n: c.execute(change_all.values(n=n)), by_engine)
    who += "-session"
    change_all = sa.update(Work).where(Work.who == who, Work.kind == "person")
    async with AsyncSession(eng) as s:

        async def add(s, kind, n):
            s.add(Work(who=who, kind=kind, n=n))

        async def plain(f):
            await f(s)
            await s.commit()

        await asteps(who, s, add, lambda s, n: s.execute(change_all.values(n=n)), plain, commit=s.commit)
    await eng.dispose()


def with_async_drivers(engine, url):
    if engine != "postgresql":
        return
    import asyncpg

    async def asyncpg_pool(who):
        pool = await asyncpg.create_pool(url, min_size=1, max_size=1)

        async def plain(f):
            async with pool.acquire() as c:
                await f(c)

        async def check():
            async with pool.acquire() as c:
                assert await recording_async(c)

        await check()
        ses = "proof." + who.replace("/", ".")
        async with agent_transaction(pool, ses) as tx:
            await tx.execute(insert(who, "agent", 1))
            async with agent_transaction(tx, ses + ".inner") as inner:
                await inner.execute(insert(who, "inner", 1))
            await tx.execute(insert(who, "agent", 2))
        await plain(lambda c: c.execute(insert(who, "person", 1)))
        async with agent_transaction(pool, ses) as tx:
            await tx.execute(change(who, 99))
        await plain(lambda c: c.execute(insert(who, "person", 1)))
        await pool.close()
        print("proof " + who, flush=True)

    async def one(who, conn):
        async def plain(f):
            await f(conn)
            if hasattr(conn, "commit"):
                await conn.commit()

        await asteps(who, conn, lambda c, kind, n: c.execute(insert(who, kind, n)), lambda c, n: c.execute(change(who, n)), plain, commit=getattr(conn, "commit", None))
        await conn.close()

    async def with_asyncpg(who):
        await one(who, await asyncpg.connect(url))

    async def with_psycopg(who):
        import psycopg

        await one(who, await psycopg.AsyncConnection.connect(url))

    yield "asyncpg-pool", lambda who: asyncio.run(asyncpg_pool(who))
    yield "asyncpg", lambda who: asyncio.run(with_asyncpg(who))
    if installed("psycopg"):
        yield "psycopg-async", lambda who: asyncio.run(with_psycopg(who))


def with_django(databases):
    import django
    from django.conf import settings
    from django.db import connections, models, transaction

    kinds = {"postgresql": "postgresql", "mysql": "mysql", "mariadb": "mysql", "sqlite": "sqlite3"}
    conf = {}
    for engine, url in databases.items():
        if engine == "sqlite":
            conf[engine] = {"ENGINE": "django.db.backends.sqlite3", "NAME": url}
            continue
        u = urlsplit(url)
        conf[engine] = {
            "ENGINE": "django.db.backends." + kinds[engine], "NAME": u.path[1:], "HOST": u.hostname, "PORT": u.port, "USER": u.username, "PASSWORD": unquote(u.password or ""),
            "OPTIONS": {"sslmode": "require"} if engine == "postgresql" else {},
        }
    conf["default"] = next(iter(conf.values()))
    settings.configure(DATABASES=conf, INSTALLED_APPS=[], DEFAULT_AUTO_FIELD="django.db.models.AutoField")
    django.setup()

    class Work(models.Model):
        who = models.CharField(max_length=80)
        kind = models.CharField(max_length=20)
        n = models.IntegerField()

        class Meta:
            app_label = "proof"
            db_table = "work"
            managed = False

    for engine in databases:
        if engine != "sqlite" and not installed("psycopg" if engine == "postgresql" else "MySQLdb"):
            continue

        def one(who, engine=engine):
            db = connections[engine]

            def add(c, kind, n):
                Work.objects.using(c.alias).create(who=who, kind=kind, n=n)

            def update(c, n):
                with transaction.atomic(using=c.alias):  # an application's own transaction inside
                    Work.objects.using(c.alias).filter(who=who, kind="person").update(n=n)

            steps(who, db, add, update)
            db.close()

        yield "django", engine, one


def main():
    databases = {k: v for k, v in URLS.items() if v}
    todo = []
    for engine, url in databases.items():
        for group in (with_drivers, with_sqlalchemy, with_async_drivers):
            todo += [(lib, engine, one) for lib, one in group(engine, url)]
    todo += list(with_django(databases))
    for lib, engine, one in todo:
        who = f"python/{lib}/{engine}"
        if ONLY and ONLY not in who:
            continue
        try:
            one(who)
        except BaseException:
            print(f"failed {who}: " + " | ".join(traceback.format_exc().strip().split("\n")[-9:]), flush=True)


main()
