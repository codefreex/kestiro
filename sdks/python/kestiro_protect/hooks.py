# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""The hooks sit in front of the calls an attacker wants to reach.

Files, programs and pickles are seen through Python's own audit events, so a
call cannot go around them. Database drivers, outgoing requests, template
engines and web frameworks are wrapped when they load.
"""

import functools
import importlib.abc
import os
import socket
import sys

from .core import current
from .web import call_asgi, call_wsgi


def _text(x):
    if isinstance(x, bytes):
        return x.decode("utf-8", "replace")
    if isinstance(x, str):
        return x
    if hasattr(x, "__fspath__"):
        return _text(os.fspath(x))
    return ""


def _wrap(owner, name, make):
    fn = getattr(owner, name, None)
    if fn is None or getattr(fn, "_kestiro", False):
        return
    w = functools.wraps(fn)(make(fn))
    w._kestiro = True
    setattr(owner, name, w)


def install(p):
    if getattr(sys, "_kestiro_protect", None) is not None:
        return
    sys._kestiro_protect = p

    # -------------------------------------------- files, programs, pickles
    def file_event(args):
        for x in args[:2]:
            t = _text(x)
            if t:
                p.check("file", t)

    def program(args):
        a = args[1] if len(args) > 1 and args[1] else args[0]
        if isinstance(a, (str, bytes)):
            p.check("shell", _text(a), platform="windows" if os.name == "nt" else "")
        else:
            p.check("shell", args=[_text(x) for x in a])

    events = {
        "open": lambda a: p.check("file", _text(a[0])) if not isinstance(a[0], int) else None,
        "os.listdir": lambda a: file_event(a[:1]), "os.scandir": lambda a: file_event(a[:1]), "os.remove": lambda a: file_event(a[:1]),
        "os.mkdir": lambda a: file_event(a[:1]), "os.rmdir": lambda a: file_event(a[:1]), "os.rename": file_event, "os.link": file_event,
        "os.symlink": file_event, "os.truncate": lambda a: file_event(a[:1]), "shutil.rmtree": lambda a: file_event(a[:1]),
        "shutil.copyfile": file_event, "shutil.copytree": file_event, "shutil.move": file_event,
        "os.system": lambda a: p.check("shell", _text(a[0]), platform="windows" if os.name == "nt" else ""),
        "subprocess.Popen": program, "os.exec": program, "os.posix_spawn": program,
        "pickle.find_class": lambda a: p.check("deserialize", "%s.%s" % (a[0], a[1]), format="pickle"),
    }

    def audit(event, args):
        handler = events.get(event)
        if handler is not None and args and current.get() is not None:
            handler(args)

    sys.addaudithook(audit)

    # -------------------------------------------------------- outgoing web
    def web(url, **more):
        if current.get() is not None:
            p.check("web", url, **more)

    def lookup(fn):
        def getaddrinfo(host, port, *args, **kw):
            result = fn(host, port, *args, **kw)
            if host and current.get() is not None:
                web("http://%s/" % _bracket(_text(host)), resolved=[r[4][0] for r in result if isinstance(r[4][0], str)])
            return result
        return getaddrinfo

    def _bracket(h):
        return "[%s]" % h if ":" in h and not h.startswith("[") else h

    _wrap(socket, "getaddrinfo", lookup)

    def http_client(m):
        def putrequest(fn):
            def wrapped(self, method, url, *args, **kw):
                if current.get() is not None:
                    host = _bracket(getattr(self, "_tunnel_host", None) or self.host)
                    port = getattr(self, "_tunnel_port", None) or self.port
                    web(url if "://" in url[:12] else "%s://%s:%s%s" % ("https" if isinstance(self, m.HTTPSConnection) else "http", host, port, url))
                return fn(self, method, url, *args, **kw)
            return wrapped

        def getresponse(fn):
            def wrapped(self, *args, **kw):
                r = fn(self, *args, **kw)
                if current.get() is not None and 300 <= r.status < 400:
                    p.redirected(self.host, r.getheader("location"))
                return r
            return wrapped

        _wrap(m.HTTPConnection, "putrequest", putrequest)
        _wrap(m.HTTPConnection, "getresponse", getresponse)

    def httpx(m):
        def sync(fn):
            def handle_request(self, request):
                web(str(request.url))
                r = fn(self, request)
                if 300 <= r.status_code < 400:
                    p.redirected(request.url.host, r.headers.get("location"))
                return r
            return handle_request

        def later(fn):
            async def handle_async_request(self, request):
                web(str(request.url))
                r = await fn(self, request)
                if 300 <= r.status_code < 400:
                    p.redirected(request.url.host, r.headers.get("location"))
                return r
            return handle_async_request

        _wrap(m.HTTPTransport, "handle_request", sync)
        _wrap(m.AsyncHTTPTransport, "handle_async_request", later)

    def aiohttp_connector(m):
        def connect(fn):
            async def wrapped(self, req, *args, **kw):
                web(str(req.url))
                return await fn(self, req, *args, **kw)
            return wrapped

        def resolve(fn):
            async def wrapped(self, host, port, *args, **kw):
                result = await fn(self, host, port, *args, **kw)
                web("http://%s/" % _bracket(host), resolved=[r["host"] for r in result])
                return result
            return wrapped

        _wrap(m.BaseConnector, "connect", connect)
        _wrap(m.TCPConnector, "_resolve_host", resolve)

    def aiohttp_response(m):
        def start(fn):
            async def wrapped(self, *args, **kw):
                r = await fn(self, *args, **kw)
                if 300 <= self.status < 400:
                    p.redirected(self.url.host or "", self.headers.get("location"))
                return r
            return wrapped
        _wrap(m.ClientResponse, "start", start)

    def loop(m):
        def getaddrinfo(fn):
            async def wrapped(self, host, port, **kw):
                result = await fn(self, host, port, **kw)
                if host and current.get() is not None:
                    web("http://%s/" % _bracket(_text(host)), resolved=[r[4][0] for r in result if isinstance(r[4][0], str)])
                return result
            return wrapped
        _wrap(m.BaseEventLoop, "getaddrinfo", getaddrinfo)

    # ------------------------------------------------------------ databases
    def statement(dialect, at=1):
        """Checks the text argument of a method that runs a statement."""
        def make(fn):
            def wrapped(*args, **kw):
                if current.get() is not None:
                    q = args[at] if len(args) > at else next((kw[k] for k in ("query", "sql", "operation", "statement") if k in kw), None)
                    if hasattr(q, "as_string"):  # psycopg composes this safely
                        try:
                            q = q.as_string(args[0])
                        except Exception:
                            q = None
                    q = _text(q) if isinstance(q, (str, bytes)) else ""
                    if q:
                        p.check("sql", q, dialect=dialect)
                return fn(*args, **kw)
            return wrapped
        return make

    def methods(owner, names, dialect):
        for n in names:
            _wrap(owner, n, statement(dialect))

    kinds = {}

    def checked(base, names, dialect):
        """A subclass of a driver's own class with its statements checked."""
        if getattr(base, "_kestiro", False):
            return base
        if (base, dialect) not in kinds:
            body = {"_kestiro": True}
            for n in names:
                if hasattr(base, n):
                    body[n] = functools.wraps(getattr(base, n))(statement(dialect)(getattr(base, n)))
            kinds[base, dialect] = type(base.__name__, (base,), body)
        return kinds[base, dialect]

    cursor_names = ("execute", "executemany", "executescript", "callproc")

    def sqlite(m):
        def connection(base):
            made = checked(base, ("execute", "executemany", "executescript"), "sqlite")
            if "cursor" not in made.__dict__:
                def cursor(self, factory=m.Cursor):
                    return base.cursor(self, checked(factory, cursor_names, "sqlite") if isinstance(factory, type) else factory)
                made.cursor = cursor
            return made

        def connect(fn):
            def wrapped(*args, **kw):
                if len(args) < 6:
                    factory = kw.get("factory", m.Connection)
                    if isinstance(factory, type):
                        kw["factory"] = connection(factory)
                return fn(*args, **kw)
            return wrapped
        _wrap(m, "connect", connect)
        if "sqlite3" in sys.modules and m is not sys.modules["sqlite3"]:
            sys.modules["sqlite3"].connect = m.connect

    def psycopg2(m):
        def connect(fn):
            def wrapped(dsn=None, connection_factory=None, cursor_factory=None, **kw):
                base = connection_factory or m.extensions.connection
                if isinstance(base, type):
                    made = checked(base, (), "postgres")
                    if "cursor" not in made.__dict__:
                        def cursor(self, *args, **k):
                            f = k.get("cursor_factory") or (args[1] if len(args) > 1 else None) or self.cursor_factory or m.extensions.cursor
                            if isinstance(f, type):
                                k["cursor_factory"], args = checked(f, cursor_names, "postgres"), args[:1]
                            return base.cursor(self, *args, **k)
                        made.cursor = cursor
                    connection_factory = made
                return fn(dsn, connection_factory, cursor_factory, **kw)
            return wrapped
        _wrap(m, "connect", connect)

    def aiosqlite(m):
        # The statement runs in another thread, which has no request.
        def execute(fn):
            async def wrapped(self, call, *args, **kw):
                if args and isinstance(args[0], str) and "execute" in getattr(call, "__name__", ""):
                    p.check("sql", args[0], dialect="sqlite")
                return await fn(self, call, *args, **kw)
            return wrapped
        _wrap(m.Connection, "_execute", execute)

    def sqlalchemy(m):
        watched = ("sqlite3", "psycopg2", "psycopg", "pymysql", "MySQLdb", "asyncpg", "aiosqlite", "mysql.connector")
        names = {"postgresql": "postgres", "mysql": "mysql", "mariadb": "mysql", "sqlite": "sqlite", "mssql": "mssql"}

        def before(conn, cursor, text, parameters, context, many):
            driver = getattr(conn.dialect.dbapi, "__name__", "")
            if current.get() is not None and not driver.startswith(watched):
                p.check("sql", text, dialect=names.get(conn.dialect.name, ""))
        import sqlalchemy.event
        sqlalchemy.event.listen(m.Engine, "before_cursor_execute", before)

    # ------------------------------------------------ templates and data
    def source(at, name):
        def make(fn):
            def wrapped(*args, **kw):
                if current.get() is not None:
                    s = args[at] if len(args) > at else kw.get(name)
                    if isinstance(s, (str, bytes)):
                        p.check("template", _text(s))
                return fn(*args, **kw)
            return wrapped
        return make

    def yaml(m):
        safe = tuple(getattr(m, n) for n in ("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader") if hasattr(m, n))

        def load(fn):
            def wrapped(stream, Loader=None, *args, **kw):
                if current.get() is not None and isinstance(stream, (str, bytes)) and not (isinstance(Loader, type) and issubclass(Loader, safe)):
                    p.check("deserialize", _text(stream), format="yaml")
                return fn(stream, Loader, *args, **kw) if Loader is not None else fn(stream, *args, **kw)
            return wrapped
        for n in ("load", "load_all"):
            _wrap(m, n, load)

    # ------------------------------------------------------- web frameworks
    def wsgi(owner, name):
        def make(fn):
            def wrapped(self, environ, start_response):
                return call_wsgi(p, functools.partial(fn, self), environ, start_response)
            return wrapped
        _wrap(owner, name, make)

    def asgi(owner):
        def make(fn):
            async def wrapped(self, scope, receive, send):
                return await call_asgi(p, functools.partial(fn, self), scope, receive, send)
            return wrapped
        _wrap(owner, "__call__", make)

    modules = {
        "http.client": http_client,
        "asyncio.base_events": loop,
        "httpx": httpx,
        "aiohttp.connector": aiohttp_connector,
        "aiohttp.client_reqrep": aiohttp_response,
        "sqlite3.dbapi2": sqlite,
        "psycopg2": psycopg2,
        "psycopg": lambda m: [methods(c, ("execute", "executemany", "stream"), "postgres") for c in (m.Cursor, m.AsyncCursor, m.ServerCursor, m.AsyncServerCursor)],
        "pymysql.cursors": lambda m: methods(m.Cursor, ("execute", "executemany"), "mysql"),
        "MySQLdb.cursors": lambda m: methods(m.BaseCursor, ("execute", "executemany"), "mysql"),
        "mysql.connector.cursor": lambda m: methods(m.MySQLCursor, ("execute", "executemany"), "mysql"),
        "mysql.connector.cursor_cext": lambda m: methods(m.CMySQLCursor, ("execute", "executemany"), "mysql"),
        "asyncpg.connection": lambda m: methods(m.Connection, ("execute", "executemany", "fetch", "fetchrow", "fetchval", "prepare"), "postgres"),
        "aiosqlite.core": aiosqlite,
        "sqlalchemy.engine": sqlalchemy,
        "jinja2.environment": lambda m: _wrap(m.Environment, "compile", source(1, "source")),
        "django.template.base": lambda m: _wrap(m.Template, "__init__", source(1, "template_string")),
        "mako.template": lambda m: _wrap(m.Template, "__init__", source(1, "text")),
        "yaml": yaml,
        "flask.app": lambda m: wsgi(m.Flask, "wsgi_app"),
        "django.core.handlers.wsgi": lambda m: wsgi(m.WSGIHandler, "__call__"),
        "django.core.handlers.asgi": lambda m: asgi(m.ASGIHandler),
        "starlette.applications": lambda m: asgi(m.Starlette),
    }

    def run(name, module):
        try:
            modules[name](module)
        except Exception as e:  # an unknown version must not break the app
            p.log("kestiro: %s is not watched: %r" % (name, e))

    class Loader(importlib.abc.Loader):
        def __init__(self, inner):
            self.inner = inner

        def create_module(self, spec):
            return self.inner.create_module(spec)

        def exec_module(self, module):
            module.__spec__.loader = module.__loader__ = self.inner
            self.inner.exec_module(module)
            run(module.__name__, module)

    class Finder(importlib.abc.MetaPathFinder):
        looking = False

        def find_spec(self, name, path=None, target=None):
            if name not in modules:
                return None
            for finder in sys.meta_path:
                if finder is self or not hasattr(finder, "find_spec"):
                    continue
                spec = finder.find_spec(name, path, target)
                if spec is not None:
                    if spec.loader is not None and hasattr(spec.loader, "exec_module"):
                        spec.loader = Loader(spec.loader)
                    return spec
            return None

    sys.meta_path.insert(0, Finder())
    for name in modules:
        if name in sys.modules:
            run(name, sys.modules[name])
