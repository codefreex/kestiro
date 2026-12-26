# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Client of the local Kestiro Guard gateway (the /v1 decide API)."""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, TypeVar

HEADER_AGENT_TOKEN = "Kestiro-Agent-Token"
DEFAULT_URL = "http://127.0.0.1:7410"

F = TypeVar("F", bound=Callable[..., Any])


@dataclass
class DecideResponse:
    """The gateway's answer to a decide or result request."""

    status: str
    call_id: str = ""
    ticket_id: str = ""
    retry_after: int = 0
    user_message: str = ""
    output: Any = None
    decision: Dict[str, Any] = field(default_factory=dict)
    session_id: str = ""
    seq: int = 0
    has_output: bool = False

    @classmethod
    def from_json(cls, d: Mapping[str, Any]) -> "DecideResponse":
        return cls(
            status=str(d.get("status", "")),
            call_id=str(d.get("call_id", "") or ""),
            ticket_id=str(d.get("ticket_id", "") or ""),
            retry_after=int(d.get("retry_after", 0) or 0),
            user_message=str(d.get("user_message", "") or ""),
            output=d.get("output"),
            decision=dict(d.get("decision") or {}),
            session_id=str(d.get("session_id", "") or ""),
            seq=int(d.get("seq", 0) or 0),
            has_output="output" in d,
        )


@dataclass
class PendingApproval:
    """A call waiting for a person's approval."""

    tool: str
    ticket_id: str
    retry_after_seconds: int
    message: str


class GuardError(Exception):
    """Base class of every error the SDK raises."""

    def __init__(self, message: str, response: Optional[DecideResponse] = None):
        super().__init__(message)
        self.response = response


class GuardDenied(GuardError):
    """Guard refused the call; the tool did not run."""

    @property
    def decision(self) -> Dict[str, Any]:
        return self.response.decision if self.response else {}


class GuardPending(GuardError):
    """The call waits for a person's approval; the tool did not run yet."""

    def __init__(self, message: str, response: DecideResponse):
        super().__init__(message, response)
        self.ticket_id = response.ticket_id
        self.retry_after_seconds = response.retry_after or 5


class GuardUnavailable(GuardError):
    """Guard could not be reached or refused the request; the tool did not run."""


def _env(name: str) -> Optional[str]:
    v = os.environ.get(name)
    return v if v else None


class Guard:
    """Checks tool calls with a Kestiro Guard gateway.

    Arguments default to the environment that ``kestiro guard run`` sets.

    :param url: gateway address (KESTIRO_GUARD_URL, else http://127.0.0.1:7410)
    :param token: the agent's access token (KESTIRO_GUARD_TOKEN)
    :param session_id: session to record calls in (KESTIRO_GUARD_SESSION)
    :param server: server name the tools belong to, for policies
    :param wait_seconds: how long one request may wait at the gateway for a
        person to approve a held call (default: the gateway's setting)
    :param approval_timeout: keep asking until a held call is approved or
        refused, up to this many seconds (default 900). 0 raises GuardPending
        at once.
    :param on_pending: called once when a call starts waiting for approval
    :param timeout: HTTP timeout in seconds (plus any approval wait)
    """

    def __init__(
        self,
        url: Optional[str] = None,
        token: Optional[str] = None,
        session_id: Optional[str] = None,
        server: str = "sdk",
        wait_seconds: Optional[float] = None,
        approval_timeout: float = 900.0,
        on_pending: Optional[Callable[[PendingApproval], None]] = None,
        timeout: float = 30.0,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ):
        self.url = (url or _env("KESTIRO_GUARD_URL") or DEFAULT_URL).rstrip("/")
        self._token = token or _env("KESTIRO_GUARD_TOKEN") or ""
        self.session_id = session_id or _env("KESTIRO_GUARD_SESSION")
        self.server = server
        self.wait_seconds = wait_seconds
        self.approval_timeout = approval_timeout
        self.on_pending = on_pending
        self.timeout = timeout
        # No proxies: the gateway is local and the token must not leave.
        self._opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if not self._token:
            raise GuardError(
                "No Kestiro access token. Run the agent with `kestiro guard run`, or create a token with "
                "`kestiro guard tokens create --agent <name>` and pass it as token."
            )

    def __repr__(self) -> str:  # never show the token
        return f"Guard(url={self.url!r}, server={self.server!r}, session_id={self.session_id!r})"

    # -- HTTP -----------------------------------------------------------

    def _post(self, path: str, body: Mapping[str, Any], extra_wait: float = 0.0) -> Dict[str, Any]:
        # Strict JSON: the gateway refuses NaN and Infinity, which Python
        # writes by default.
        data = json.dumps(_jsonable(dict(body)), allow_nan=False).encode("utf-8")
        req = urllib.request.Request(
            self.url + path,
            data=data,
            method="POST",
            headers={"Content-Type": "application/json", HEADER_AGENT_TOKEN: self._token},
        )
        try:
            with self._opener.open(req, timeout=self.timeout + extra_wait) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            detail = f"{e.code} {e.reason}"
            try:
                p = json.loads(e.read() or b"{}")
                detail = p.get("detail") or p.get("title") or detail
            except (ValueError, OSError):
                pass
            raise GuardUnavailable(f"Kestiro Guard refused the request: {detail}") from None
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise GuardUnavailable(
                f"Kestiro Guard could not be reached at {self.url}, so the tool did not run ({reason})."
            ) from None
        try:
            out = json.loads(raw)
        except ValueError:
            raise GuardUnavailable("Kestiro Guard sent an answer that is not JSON.") from None
        if not isinstance(out, dict):
            raise GuardUnavailable("Kestiro Guard sent an answer that is not an object.")
        return out

    # -- API ------------------------------------------------------------

    def start_session(self, label: str = "") -> str:
        """Starts a new recorded session and uses it for the following calls."""
        r = self._post("/v1/sessions", {"label": label})
        self.session_id = r.get("session_id")
        return str(self.session_id)

    def decide(self, tool: str, args: Optional[Mapping[str, Any]] = None, **facts: Any) -> DecideResponse:
        """Asks Guard about one call (low level). Facts: kind, server, command,
        path, recipients, money, cost_usd, approval_id, wait_seconds."""
        body: Dict[str, Any] = {"tool": tool, "server": facts.pop("server", None) or self.server}
        if args is not None:
            body["args"] = _jsonable(dict(args))
        for k, v in facts.items():
            if v is not None:
                body[k] = _jsonable(v)
        if self.session_id and "session_id" not in body:
            body["session_id"] = self.session_id
        if self.wait_seconds is not None and "wait_seconds" not in body:
            body["wait_seconds"] = self.wait_seconds
        extra = float(body.get("wait_seconds", 60) or 0)
        r = DecideResponse.from_json(self._post("/v1/decide", body, extra))
        if r.session_id and not self.session_id:
            self.session_id = r.session_id
        return r

    def result(self, call_id: str, result: Any = None, error: Optional[str] = None) -> DecideResponse:
        """Hands a tool's result (or failure) back after status "forward" (low level)."""
        body: Dict[str, Any] = {"error": error} if error is not None else {"result": result}
        path = "/v1/calls/" + urllib.parse.quote(call_id, safe="") + "/result"
        return DecideResponse.from_json(self._post(path, body))

    def call(self, tool: str, fn: Callable[[], Any], args: Optional[Mapping[str, Any]] = None, **facts: Any) -> Any:
        """Runs fn as the tool call under Guard and returns what the agent should
        see: the result, with sensitive values masked when the policy says so,
        or a short note when Guard held the result back."""
        deadline = time.monotonic() + self.approval_timeout
        told = False
        while True:
            d = self.decide(tool, args, **facts)
            if d.status == "forward":
                if not d.call_id:
                    raise GuardUnavailable("Kestiro Guard let the call run but sent no call id.")
                try:
                    value = fn()
                except Exception as e:
                    try:
                        self.result(d.call_id, error=str(e))
                    except GuardError:
                        pass
                    raise
                return self._final(self.result(d.call_id, result=_jsonable(value)), value)
            if d.status in ("ok", "withheld"):
                return d.output
            if d.status == "denied":
                raise GuardDenied(d.user_message or f"Kestiro Guard did not let {tool} run.", d)
            if d.status == "pending_approval":
                p = PendingApproval(tool, d.ticket_id, d.retry_after or 5,
                                    d.user_message or f"{tool} is waiting for a person's approval.")
                if not told:
                    told = True
                    if self.on_pending:
                        self.on_pending(p)
                if d.ticket_id:
                    facts["approval_id"] = d.ticket_id
                wait = max(1, p.retry_after_seconds)
                if time.monotonic() + wait > deadline:
                    raise GuardPending(p.message, d)
                time.sleep(wait)
                continue
            raise GuardError(d.user_message or f"Kestiro Guard could not check {tool}.", d)

    async def acall(self, tool: str, fn: Callable[[], Any], args: Optional[Mapping[str, Any]] = None, **facts: Any) -> Any:
        """Async form of call: fn may be a coroutine function."""
        deadline = time.monotonic() + self.approval_timeout
        told = False
        while True:
            d = await asyncio.to_thread(self.decide, tool, args, **facts)
            if d.status == "forward":
                try:
                    value = fn()
                    if inspect.isawaitable(value):
                        value = await value
                except Exception as e:
                    try:
                        await asyncio.to_thread(self.result, d.call_id, None, str(e))
                    except GuardError:
                        pass
                    raise
                fin = await asyncio.to_thread(self.result, d.call_id, _jsonable(value))
                return self._final(fin, value)
            if d.status in ("ok", "withheld"):
                return d.output
            if d.status == "denied":
                raise GuardDenied(d.user_message or f"Kestiro Guard did not let {tool} run.", d)
            if d.status == "pending_approval":
                p = PendingApproval(tool, d.ticket_id, d.retry_after or 5,
                                    d.user_message or f"{tool} is waiting for a person's approval.")
                if not told:
                    told = True
                    if self.on_pending:
                        self.on_pending(p)
                if d.ticket_id:
                    facts["approval_id"] = d.ticket_id
                wait = max(1, p.retry_after_seconds)
                if time.monotonic() + wait > deadline:
                    raise GuardPending(p.message, d)
                await asyncio.sleep(wait)
                continue
            raise GuardError(d.user_message or f"Kestiro Guard could not check {tool}.", d)

    @staticmethod
    def _final(fin: DecideResponse, value: Any) -> Any:
        if fin.status == "ok":
            return fin.output if fin.has_output else value
        if fin.status == "withheld":
            return fin.output
        if fin.status == "denied":
            raise GuardDenied(fin.user_message or "Kestiro Guard held back the result.", fin)
        raise GuardError(fin.user_message or "Kestiro Guard could not record the result.", fin)

    def tool(
        self,
        name: Optional[str] = None,
        kind: Optional[str] = None,
        server: Optional[str] = None,
        facts: Optional[Callable[..., Mapping[str, Any]]] = None,
    ) -> Callable[[F], F]:
        """Decorator that checks every call of a tool function with Guard.

        The call's arguments are the function's arguments by name. ``facts``
        may return extra policy facts (money, recipients, path, command) from
        the same arguments. Works with plain and async functions.
        """

        def deco(fn: F) -> F:
            tool_name = name or fn.__name__
            sig = inspect.signature(fn)

            def build(a: tuple, kw: dict) -> tuple:
                try:
                    bound = sig.bind(*a, **kw)
                    bound.apply_defaults()
                    args = {k: _jsonable(v) for k, v in bound.arguments.items() if k not in ("self", "cls")}
                except TypeError:
                    args = {f"arg{i}": _jsonable(v) for i, v in enumerate(a)}
                    args.update({k: _jsonable(v) for k, v in kw.items()})
                extra = dict(facts(*a, **kw)) if facts else {}
                if kind:
                    extra.setdefault("kind", kind)
                if server:
                    extra.setdefault("server", server)
                return args, extra

            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def awrapper(*a: Any, **kw: Any) -> Any:
                    args, extra = build(a, kw)
                    return await self.acall(tool_name, lambda: fn(*a, **kw), args, **extra)

                return awrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def wrapper(*a: Any, **kw: Any) -> Any:
                args, extra = build(a, kw)
                return self.call(tool_name, lambda: fn(*a, **kw), args, **extra)

            return wrapper  # type: ignore[return-value]

        return deco

    def wrap(self, name: str, fn: F, **options: Any) -> F:
        """Wraps an existing function: ``guard.wrap("stripe.refund", refund, kind="write")``."""
        return self.tool(name, **options)(fn)


def _jsonable(v: Any) -> Any:
    """Values as JSON can carry them; anything else (including NaN and
    infinity, which strict JSON has no words for) as its text."""
    try:
        json.dumps(v, allow_nan=False)
        return v
    except (TypeError, ValueError):
        if isinstance(v, Mapping):
            return {str(k): _jsonable(x) for k, x in v.items()}
        if isinstance(v, (list, tuple, set, frozenset)):
            return [_jsonable(x) for x in v]
        return str(v)
