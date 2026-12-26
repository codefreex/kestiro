# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Wrappers for common AI helper libraries and for the clients their tools use.

Wrapping the tool list, or the client, is the only change an agent needs: each
call is then checked by Guard and recorded in the session.

Nothing here imports those libraries. The wrappers look at the shape of what
they are given, so they add no packages and work across versions.
"""

from __future__ import annotations

import copy
import email.utils
import functools
import inspect
import json
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from .client import Guard, GuardDenied, GuardError, GuardPending, GuardUnavailable

_REFUSED = (GuardDenied, GuardPending, GuardUnavailable)


def _args_of(value: Any) -> Dict[str, Any]:
    """The arguments of a call, which some libraries pass as JSON text."""
    if isinstance(value, str):
        try:
            v = json.loads(value)
            if isinstance(v, dict):
                return v
        except ValueError:
            pass
        return {"input": value}
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "model_dump"):
        return dict(value.model_dump())
    return {} if value is None else {"input": value}


def _name_of(tool: Any) -> str:
    if isinstance(tool, Mapping):
        return str(tool.get("name", "tool"))
    return str(getattr(tool, "name", None) or getattr(tool, "__name__", "tool"))


class _Tools:
    def __init__(self, guard: Guard, tools: Mapping[str, Mapping[str, Any]], on_refused: str):
        self.guard, self.options, self.on_refused = guard, tools, on_refused

    def run(self, name: str, fn: Callable[..., Any], args: Callable[..., Dict[str, Any]], refused: Callable[[str], Any] = lambda text: text) -> Callable[..., Any]:
        """fn, checked. args finds the call's arguments among fn's own."""
        o = dict(self.options.get(name) or {})
        facts = o.pop("facts", None)

        def ask(a: tuple, kw: dict) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            return args(*a, **kw), {**(dict(facts(*a, **kw)) if facts else {}), **o}

        def no(e: GuardError) -> Any:
            if self.on_refused == "raise":
                raise e
            return refused(f"{name} did not run. {e}")

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def later(*a: Any, **kw: Any) -> Any:
                found, extra = ask(a, kw)
                try:
                    return await self.guard.acall(name, lambda: fn(*a, **kw), found, **extra)
                except _REFUSED as e:
                    return no(e)

            return later

        @functools.wraps(fn)
        def now(*a: Any, **kw: Any) -> Any:
            found, extra = ask(a, kw)
            try:
                return self.guard.call(name, lambda: fn(*a, **kw), found, **extra)
            except _REFUSED as e:
                return no(e)

        return now

    def one(self, name: str, tool: Any) -> Any:
        # LangChain and LangGraph: every way to start a tool ends in _run or
        # _arun. A tool without an async form runs _run there, checked once.
        if hasattr(tool, "_run") and hasattr(tool, "invoke"):
            new = copy.copy(tool)
            kw = lambda *a, **k: {x: v for x, v in k.items() if x not in ("config", "run_manager")} or (_args_of(a[0]) if a else {})  # noqa: E731
            object.__setattr__(new, "_run", self.run(name, tool._run, kw))
            if getattr(tool, "coroutine", None) or type(tool)._arun is not _base_arun(tool):
                object.__setattr__(new, "_arun", self.run(name, tool._arun, kw))
            return new
        # OpenAI Agents SDK: on_invoke_tool(context, input).
        if hasattr(tool, "on_invoke_tool"):
            new = copy.copy(tool)
            fn = tool.on_invoke_tool

            async def invoke(context: Any, value: Any) -> Any:
                return await fn(context, value)

            new.on_invoke_tool = self.run(name, invoke, lambda context, value: _args_of(value))
            return new
        # Claude Agent SDK: a tool with a handler that takes the arguments.
        if hasattr(tool, "handler"):
            new = copy.copy(tool)
            new.handler = self.run(name, tool.handler, _args_of, lambda text: {"content": [{"type": "text", "text": text}], "isError": True})
            return new
        # Anthropic: the tool runner of the client library starts tools here.
        if hasattr(tool, "call") and hasattr(tool, "to_dict"):
            new = copy.copy(tool)
            new.call = self.run(name, tool.call, _args_of)
            return new
        if callable(tool):
            try:
                sig = inspect.signature(tool)
            except (TypeError, ValueError):
                sig = None

            def named(*a: Any, **k: Any) -> Dict[str, Any]:
                if sig is not None:
                    try:
                        b = sig.bind(*a, **k)
                        b.apply_defaults()
                        return dict(b.arguments)
                    except TypeError:
                        pass
                return {**{f"arg{i}": v for i, v in enumerate(a)}, **k}

            return self.run(name, tool, named)
        return tool  # a tool the model provider runs, such as web search


def _base_arun(tool: Any) -> Any:
    """The _arun of the library itself, which only starts _run in a thread."""
    for c in type(tool).__mro__:
        if c.__module__.startswith("langchain_core.") and "_arun" in vars(c):
            return vars(c)["_arun"]
    return None


def guard_tools(guard: Guard, tools: Any, options: Optional[Mapping[str, Mapping[str, Any]]] = None, on_refused: str = "message") -> Any:
    """Wraps the tools of an agent: a list, or a dict of tools by name.

    It knows the tools of the OpenAI Agents SDK, the Anthropic library, the
    Claude Agent SDK, LangChain and LangGraph, and plain functions::

        tools = guard_tools(guard, [refund, look_up_order])

    :param options: options for single tools by name: kind, server, facts
    :param on_refused: what the model gets when a call may not run. "message"
        gives it a short text, so it can go on without that call. "raise" ends
        the run with the error.
    """
    t = _Tools(guard, options or {}, on_refused)
    if isinstance(tools, Mapping):
        return {k: t.one(str(k), v) for k, v in tools.items()}
    return type(tools)(t.one(_name_of(x), x) for x in tools) if isinstance(tools, (list, tuple)) else [t.one(_name_of(x), x) for x in tools]


# --------------------------------------------------------------------- Stripe

# What Stripe lets us mark, so that a payment can be traced to the session.
_MARKED = frozenset(
    "refunds payment_intents charges customers subscriptions subscription_schedules invoices invoice_items transfers payouts topups products prices "
    "setup_intents checkout.sessions payment_links quotes".split())


class _View:
    """A view of a client in which some calls are changed."""

    def __init__(self, target: Any, change: Callable[[List[str], Callable[..., Any]], Optional[Callable[..., Any]]], path: List[str]):
        self.__dict__.update(_target=target, _change=change, _path=path)

    def __getattr__(self, name: str) -> Any:
        v = getattr(self._target, name)
        if name.startswith("_") or v is None or isinstance(v, (str, int, float, bool, bytes, list, tuple, dict, type)):
            return v
        path = [*self._path, name]
        if inspect.isroutine(v):
            return self._change(path, v) or v
        return _View(v, self._change, path)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._target, name, value)

    def __repr__(self) -> str:
        return f"<guarded {self._target!r}>"


def guard_stripe(guard: Guard, client: Any, mark: bool = True) -> Any:
    """Wraps a stripe.StripeClient. client.refunds.create(...) is checked as
    the call "stripe.refunds.create", with the amount it moves.

    :param mark: add kestiro_session_id to the metadata of what the agent
        creates or changes
    """

    def change(path: List[str], fn: Callable[..., Any]) -> Optional[Callable[..., Any]]:
        method = path[-1]
        path = path[1:] if path[0] == "v1" else path
        if len(path) == 1 and method not in ("raw_request", "raw_request_async"):
            return None  # works on this computer only
        read = bool(re.match("retrieve|list|search", method))

        def ask(a: tuple, kw: dict) -> Tuple[Dict[str, Any], Dict[str, Any], Callable[[], Any]]:
            params = kw.get("params")
            at = None
            if params is None:
                at = next((i for i, x in enumerate(a) if isinstance(x, Mapping)), None)
                params = a[at] if at is not None else {}
            ids = [x for x in a if isinstance(x, str)]
            args = {**({"id": "/".join(ids)} if ids else {}), **params, **{k: v for k, v in kw.items() if k not in ("params", "options")}}
            facts: Dict[str, Any] = {"server": "stripe", "kind": "read" if read or method.startswith("raw_") and a and str(a[0]).lower() == "get" else "write"}
            if not read and isinstance(params.get("amount"), int) and isinstance(params.get("currency"), str):
                facts["money"] = {"amount_minor": params["amount"], "currency": params["currency"]}

            def start() -> Any:
                b, k = list(a), dict(kw)
                if mark and guard.session_id and re.fullmatch("(?:create|update)(?:_async)?", method) and ".".join(path[:-1]) in _MARKED:
                    marked = {**params, "metadata": {**(params.get("metadata") or {}), "kestiro_session_id": guard.session_id}}
                    if at is not None:
                        b[at] = marked
                    else:
                        k["params"] = marked
                return fn(*b, **k)

            return args, facts, start

        tool = "stripe." + re.sub("_async$", "", ".".join(path))
        if method.endswith("_async"):
            async def later(*a: Any, **kw: Any) -> Any:
                args, facts, start = ask(a, kw)
                return await _keep_async(guard, tool, start, args, facts)

            return later

        def now(*a: Any, **kw: Any) -> Any:
            args, facts, start = ask(a, kw)
            return _keep(guard, tool, start, args, facts)

        return now

    return _View(client, change, [])


def _keep(guard: Guard, tool: str, fn: Callable[[], Any], args: Dict[str, Any], facts: Dict[str, Any], shown: Callable[[Any], Any] = lambda v: v) -> Any:
    """Runs a client's call. The agent's code gets the library's own object,
    unless Guard changed or held back what is in it."""
    kept: List[Any] = []

    def run() -> Any:
        kept.append(fn())
        return shown(kept[0])

    return _same(guard.call(tool, run, args, **facts), kept, shown)


async def _keep_async(guard: Guard, tool: str, fn: Callable[[], Any], args: Dict[str, Any], facts: Dict[str, Any], shown: Callable[[Any], Any] = lambda v: v) -> Any:
    kept: List[Any] = []

    async def run() -> Any:
        v = fn()
        kept.append(await v if inspect.isawaitable(v) else v)
        return shown(kept[0])

    return _same(await guard.acall(tool, run, args, **facts), kept, shown)


def _same(out: Any, kept: List[Any], shown: Callable[[Any], Any]) -> Any:
    from .client import _jsonable

    return kept[0] if kept and json.dumps(_jsonable(shown(kept[0])), sort_keys=True) == json.dumps(out, sort_keys=True, default=str) else out


# ------------------------------------------------------------------- Postgres

_COMMENT = re.compile(r"/\*.*?\*/|--[^\n]*", re.S)
_CHANGES = re.compile(r"\b(?:into|insert|update|delete|analy[sz]e)\b|;\s*\S", re.I)


def _sql_kind(sql: str) -> Tuple[str, str]:
    """The kind of a statement by its first word. What is not clearly a read
    is a write."""
    plain = _COMMENT.sub(" ", sql).strip()
    m = re.match("[a-zA-Z]+", plain)
    op = m.group().lower() if m else ""
    return op, "read" if op in ("select", "show", "explain", "table", "values") and not _CHANGES.search(plain) else "write"


class _Cursor:
    def __init__(self, guard: Guard, cursor: Any, mark: Callable[[Any], Callable[[], None]]):
        self.__dict__.update(_guard=guard, _cursor=cursor, _mark=mark)

    def __getattr__(self, name: str) -> Any:
        if name in ("copy", "copy_expert", "copy_from", "copy_to", "stream", "callproc"):
            raise GuardError(f"cursor.{name} cannot be checked by Kestiro Guard. Use execute.")
        return getattr(self._cursor, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._cursor, name, value)

    def __enter__(self) -> "_Cursor":
        self._cursor.__enter__()
        return self

    def __exit__(self, *a: Any) -> Any:
        return self._cursor.__exit__(*a)

    def __iter__(self) -> Any:
        return iter(self._cursor)

    def _run(self, method: str, query: Any, params: Any, a: tuple, kw: dict) -> Any:
        sql = query.decode() if isinstance(query, bytes) else query if isinstance(query, str) else query.as_string(self._cursor)
        op, kind = _sql_kind(sql)
        args = {"sql": sql, **({"values": params} if params is not None else {})}

        def run() -> Any:
            done = self._mark(self._cursor)
            try:
                getattr(self._cursor, method)(query, *(() if params is None else (params,)), *a, **kw)
            finally:
                done()
            return {"rows": self._cursor.rowcount}

        self._guard.call("postgres.query", run, args, server="postgres", kind=kind, sql={"op": op, "statement": sql})
        return self

    def execute(self, query: Any, params: Any = None, *a: Any, **kw: Any) -> Any:
        return self._run("execute", query, params, a, kw)

    def executemany(self, query: Any, params: Any, *a: Any, **kw: Any) -> Any:
        return self._run("executemany", query, list(params), a, kw)


class _Connection:
    def __init__(self, guard: Guard, conn: Any, actor: str):
        self.__dict__.update(_guard=guard, _conn=conn, _actor=actor)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._conn, name, value)

    def __enter__(self) -> "_Connection":
        self._conn.__enter__()
        return self

    def __exit__(self, *a: Any) -> Any:
        return self._conn.__exit__(*a)

    def _mark(self, cursor: Any) -> Callable[[], None]:
        # The mark ends with the transaction. Without a transaction it is
        # taken away after the statement. So a pooled connection never carries
        # it to the next user.
        sql, auto = "SELECT set_config('kestiro.session_id', %s, %s), set_config('kestiro.actor', %s, %s)", bool(self._conn.autocommit)
        cursor.execute(sql, (self._guard.session_id or "", not auto, self._actor, not auto))
        return (lambda: self._conn.cursor().execute(sql, ("", False, "", False))) if auto else (lambda: None)

    def cursor(self, *a: Any, **kw: Any) -> _Cursor:
        return _Cursor(self._guard, self._conn.cursor(*a, **kw), self._mark)

    def execute(self, query: Any, params: Any = None, **kw: Any) -> _Cursor:
        return self.cursor().execute(query, params, **kw)


def guard_postgres(guard: Guard, connection: Any, actor: str = "agent") -> Any:
    """Wraps a psycopg or psycopg2 connection. Each statement is checked as
    "postgres.query", and the database learns the session, so Recovery can
    tell which changes the agent made."""
    if inspect.iscoroutinefunction(getattr(connection, "commit", None)):
        raise GuardError("Async connections cannot be checked by Kestiro Guard yet. Use a plain connection, or put the queries in tools.")
    return _Connection(guard, connection, actor)


# --------------------------------------------------------------------- E-mail


def guard_smtp(guard: Guard, smtp: Any) -> Any:
    """Wraps an smtplib.SMTP connection. Each message is checked as
    "email.send", with everyone who would get it."""

    def change(path: List[str], fn: Callable[..., Any]) -> Optional[Callable[..., Any]]:
        if path == ["send_message"]:
            def send(msg: Any, from_addr: Any = None, to_addrs: Any = None, *a: Any, **kw: Any) -> Any:
                to = [to_addrs] if isinstance(to_addrs, str) else list(to_addrs or [])
                found = to or [x for _, x in email.utils.getaddresses([str(v) for h in ("To", "Cc", "Bcc") for v in msg.get_all(h, [])]) if x]
                body = msg.get_body(("plain", "html")) if hasattr(msg, "get_body") else None
                args = {"to": found, "subject": str(msg["Subject"] or ""), "text": body.get_content() if body is not None else "",
                        "attachments": [p.get_filename() or "" for p in msg.iter_attachments()] if hasattr(msg, "iter_attachments") else []}
                return guard.call("email.send", lambda: fn(msg, from_addr, to_addrs, *a, **kw), args, server="email", kind="write", recipients=found)

            return send
        if path == ["sendmail"]:
            def sendmail(from_addr: Any, to_addrs: Any, msg: Any, *a: Any, **kw: Any) -> Any:
                to = [to_addrs] if isinstance(to_addrs, str) else list(to_addrs)
                text = msg.decode("utf-8", "replace") if isinstance(msg, bytes) else msg
                return guard.call("email.send", lambda: fn(from_addr, to_addrs, msg, *a, **kw), {"to": to, "text": text}, server="email", kind="write", recipients=to)

            return sendmail
        return None

    return _View(smtp, change, [])
