# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""The connection to Kestiro, the checks and the events."""

import base64
import hashlib
import json
import os
import re
import sys
import threading
import time
from collections import deque
from contextvars import ContextVar
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection
from urllib.parse import parse_qsl, unquote, urlsplit

from .config import CONFIG_FORMAT, Config, open_config, open_rules, parse_token
from .rules import Input, Rules, host_from, lower

VERSION = "0.1.0"

# Only Kestiro can sign rule updates.
RELEASE_KEY = "gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4="

_HIDDEN = ("pass", "secret", "token", "key", "auth", "card", "cvv", "ssn", "pin")

current = ContextVar("kestiro_request", default=None)


class KestiroBlocked(Exception):
    """Raised by a dangerous call that must not happen. status_code is 403."""

    status_code = 403
    code = 403

    def __init__(self, event):
        super().__init__("This request was blocked. Reference: " + event["id"])
        self.event = event


def _fingerprint(s):
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]


def credential_of(headers, cookies):
    """Says which credential a request used, never the credential."""
    a = headers.get("authorization")
    if a:
        kind, _, v = a.partition(" ")
        kind, v = lower(kind), v.strip()
        if kind == "bearer":
            c = {"kind": kind, "fingerprint": _fingerprint(v)}
            p = v.split(".")
            if len(p) == 3:
                try:
                    sub = json.loads(base64.urlsafe_b64decode(p[1] + "=" * (-len(p[1]) % 4))).get("sub")
                    if isinstance(sub, str):
                        c["subject"] = sub[:100]
                except (ValueError, AttributeError):
                    pass  # not a readable token: the fingerprint is enough
            return c
        if kind == "basic":
            try:
                return {"kind": kind, "subject": base64.b64decode(v).decode("utf-8", "replace").partition(":")[0][:100]}
            except ValueError:
                pass
        return {"kind": kind[:20], "fingerprint": _fingerprint(a)}
    for h in ("x-api-key", "api-key", "x-auth-token"):
        if headers.get(h):
            return {"kind": "api_key", "fingerprint": _fingerprint(headers[h])}
    for name, v in cookies:
        n = lower(name)
        if "sess" in n or "auth" in n or "token" in n or n == "sid" or n.endswith(".sid"):
            return {"kind": "session", "fingerprint": _fingerprint(v)}
    return None


def _walk(v, name, depth, add):
    if depth > 32:
        return
    if isinstance(v, str):
        add("json", name, v)
    elif isinstance(v, list):
        for x in v:
            _walk(x, name, depth + 1, add)
    elif isinstance(v, dict):
        for k, x in v.items():
            add("query_name", k, k)
            _walk(x, name + "." + k if name else k, depth + 1, add)


def _form(where, s, add):
    try:
        pairs = parse_qsl(s, keep_blank_values=True)
    except ValueError:
        pairs = [("", s)]
    for k, v in pairs:
        add("query_name", k, k)
        add(where, k, v)


def _multipart(body, boundary, add):
    for part in body.split(b"--" + boundary.encode("latin-1", "replace"))[1:201]:
        head, found, data = part.partition(b"\r\n\r\n")
        if not found:
            continue
        head = head.decode("utf-8", "replace")
        name = re.search(r'[;\s]name="([^"]*)"', head, re.I)
        file = re.search(r'filename="((?:[^"\\]|\\.)*)"', head, re.I) or re.search(r"filename\*=(?:utf-8'')?([^;\r\n]+)", head, re.I)
        name = name.group(1) if name else ""
        if file:
            add("multipart_filename", name, file.group(1))
        else:
            data = data[:65536]
            add("multipart", name, (data[:-2] if data.endswith(b"\r\n") else data).decode("utf-8", "replace"))


def _body(content_type, body, add):
    if not body:
        return
    ct = lower(content_type.partition(";")[0].strip())

    def as_json(s):
        try:
            _walk(json.loads(s), "", 0, add)
            return True
        except (ValueError, RecursionError):
            return False

    if ct == "application/x-www-form-urlencoded":
        _form("form", body.decode("utf-8", "replace"), add)
    elif ct == "application/json" or ct.endswith("+json"):
        if not as_json(body):
            add("body", "", body.decode("utf-8", "replace"))
    elif ct.startswith("multipart/"):
        m = re.search(r'boundary="?([^";]+)"?', content_type, re.I)
        if m:
            _multipart(body, m.group(1), add)
    elif b"\0" not in body:
        s = body.decode("utf-8", "replace")
        if not (s.lstrip()[:1] in ("{", "[") and as_json(s)):
            add("body", "", s)


class Request:
    """What the library remembers while a request is handled."""

    def __init__(self, method, raw_path, query, headers, client_ip, body=b""):
        h = self.headers = dict(headers)  # lower-case names
        self.method, self.path = method, unquote(raw_path)
        self.host, self.client_ip, self.user_agent = h.get("host", ""), client_ip, h.get("user-agent", "")[:300]
        self.agent_id, self.session_id, self.id = h.get("x-kestiro-agent-id", ""), h.get("x-kestiro-session-id", ""), h.get("x-request-id", "")
        self.user, self.stop = None, None
        self.seen = {}
        self.inputs = []

        def add(where, name, value):
            if value and len(self.inputs) < 2000:
                self.inputs.append(Input(where, name, value))

        add("path", "", raw_path)
        if query:
            _form("query", query, add)
        cookies = []
        for part in h.get("cookie", "").split(";"):
            k, found, v = part.partition("=")
            if found:
                cookies.append((k.strip(), v.strip().strip('"')))
        for k, v in cookies:
            add("cookie", k, v)
        for k, v in h.items():
            if k not in ("cookie", "authorization", "proxy-authorization"):
                add("header", k, v)
        self.credential = credential_of(h, cookies)
        _body(h.get("content-type", ""), body, add)


class Protector:
    def __init__(self, url=None, token=None, mode=None, cache_file=None, rule_keys=None, log=None, on_event=None):
        env = os.environ
        self.url = (url or env.get("KESTIRO_APP_URL", "")).rstrip("/")
        self.cache_file = cache_file or env.get("KESTIRO_APP_CACHE", "")
        self.log = log or (lambda message: None)
        self.on_event = on_event
        self.keys = [base64.b64decode(k) if isinstance(k, str) else k for k in rule_keys or (RELEASE_KEY,)]
        self.off = lower(env.get("KESTIRO_APP_PROTECT", "")) == "off"
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json"), encoding="utf-8") as f:
            self.rules = Rules(json.load(f))
        self.config = Config({"format": CONFIG_FORMAT, "mode": mode or env.get("KESTIRO_APP_MODE", "monitor")})
        self.queue = deque()
        self.requests = self.calls = self.blocked = self.dropped = 0
        self.micros = 0.0
        self.last_ok = time.monotonic()
        self.token = None
        self.pid = 0
        self.wake, self.closing = threading.Event(), threading.Event()
        self.lock = threading.Lock()
        self.busy = threading.local()  # a check never checks its own work
        token = token or env.get("KESTIRO_APP_TOKEN", "")
        if self.off or not token:
            return
        self.token = parse_token(token)
        if not self.url:
            raise ValueError("set KESTIRO_APP_URL to the address Kestiro listens on")
        self.kept = self._load_cache()
        self.start()

    # ------------------------------------------------------------ connection

    def start(self):
        """Starts the background work of this process. A web server that
        forks workers gets it in every worker."""
        if self.token is None or self.pid == os.getpid():
            return
        with self.lock:
            if self.pid == os.getpid():
                return
            self.pid = os.getpid()
            self.wake, self.closing = threading.Event(), threading.Event()
            self.last_ok = time.monotonic()
            for run in (self._follow, self._send_loop):
                threading.Thread(target=run, name="kestiro", daemon=True).start()

    def close(self):
        """Sends what is left and stops the background work."""
        self.closing.set()
        self.wake.set()
        if self.token:
            self._flush(last=True)

    def _load_cache(self):
        if not self.cache_file:
            return {}
        try:
            with open(self.cache_file, encoding="utf-8") as f:
                kept = json.load(f)
        except (OSError, ValueError):
            return {}  # nothing saved yet
        try:
            self._apply(kept)
            return kept
        except (ValueError, KeyError, TypeError) as e:
            self.log("kestiro: the saved settings were not used: %s" % e)
            return {}

    def _apply(self, a):
        """Checks and takes over new settings and rules. An older version is
        never accepted."""
        rules = open_rules(a["rules"], self.keys) if a.get("rules") else None
        config = open_config(a["config"], self.token[2]) if a.get("config") else None
        if config and config.app and config.app != self.token[0]:
            raise ValueError("the settings are for another app")
        if rules and rules.version > self.rules.version:
            self.rules = rules
        if config and config.version >= self.config.version:
            self.config = config

    def _call(self, method, path, body=None, timeout=5):
        u = urlsplit(self.url)
        c = (HTTPSConnection if u.scheme == "https" else HTTPConnection)(u.hostname, u.port, timeout=timeout)
        try:
            headers = {"Authorization": "Bearer %s.%s" % self.token[:2], "Kestiro-Library": "python/" + VERSION}
            if body is not None:
                headers["Content-Type"] = "application/json"
            c.request(method, u.path + path, body, headers)
            r = c.getresponse()
            return r.status, r.read(8 << 20)
        finally:
            c.close()

    def _follow(self):
        """Keeps one waiting request open to Kestiro, so a new mode or Stop
        agents arrives at once."""
        closing, wait, first = self.closing, 1, True
        while not closing.is_set():
            try:
                q = "after=0&wait=0" if first else "after=%d&wait=25" % self.config.version
                status, b = self._call("GET", "/v1/app/config?%s&rules_after=%d" % (q, self.rules.version), timeout=40)
                if status == 200:
                    a = json.loads(b)
                    self._apply(a)
                    self.kept.update({k: v for k, v in a.items() if v})
                    self._save_cache()
                elif status != 204:
                    raise ValueError("answer %d" % status)
                first, wait, self.last_ok = False, 1, time.monotonic()
            except Exception as e:  # never stop following
                self.log("kestiro: could not read the settings: %s" % e)
                closing.wait(wait)
                wait = min(2 * wait, 15)

    def _save_cache(self):
        if not self.cache_file:
            return
        try:
            os.makedirs(os.path.dirname(self.cache_file) or ".", mode=0o700, exist_ok=True)
            new = "%s.%d" % (self.cache_file, os.getpid())
            with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                json.dump(self.kept, f)
            os.replace(new, self.cache_file)
        except OSError as e:
            self.log("kestiro: the settings could not be saved: %s" % e)

    def _send_loop(self):
        closing, wake = self.closing, self.wake
        while not closing.is_set():
            wake.wait(0.5)
            wake.clear()
            self._flush()

    last_stats = 0.0

    def _flush(self, last=False):
        """Posts events in small batches. Events wait in memory while Kestiro
        is away; when the queue is full, new ones are counted and dropped."""
        stats = last or time.monotonic() - self.last_stats > 15
        events = list(self.queue)[:200]
        if not events and not stats:
            return
        body = json.dumps({"library": "python/" + VERSION, "pid": os.getpid(), "program": os.path.basename(sys.argv[0] or "python"),
                           "dropped": self.dropped, "requests": self.requests, "calls": self.calls, "blocked": self.blocked,
                           "micros": int(self.micros), "events": events})
        try:
            status, _ = self._call("POST", "/v1/app/events", body)
        except Exception:  # Kestiro is away: try again on the next turn
            return
        if status < 500:
            for _ in events:
                self.queue.popleft()
            self.last_stats = time.monotonic()

    # ---------------------------------------------------------------- checks

    def lost(self):
        """Whether blocking falls back to monitoring because Kestiro has been
        away longer than the customer allows."""
        return self.token is not None and self.config.on_loss == "monitor" and time.monotonic() - self.last_ok > self.config.loss_after

    def decide(self, rq, call, hits):
        """Records hits and returns the event of the first one that blocks."""
        stop = None
        config = self.config
        for h in hits:
            if h.temp_rule:
                mode = "off" if config.off else "monitor" if h.monitor_only else "block"
            else:
                mode = config.mode_for(rq.method, rq.path, call, h.rule, h.category)
            if mode == "off":
                continue
            block = mode == "block" and not h.monitor_only and not self.lost()
            # One request often opens the same file or sends the same
            # statement twice. That is one event.
            same = (h.rule, h.where, h.name, h.sample)
            e = rq.seen.get(same)
            if e is None:
                n = lower(h.name)
                e = rq.seen[same] = {
                    "id": "evt_" + os.urandom(9).hex(), "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "rule": h.rule, "category": h.category, "severity": h.severity, "title": h.title, "action": "blocked" if block else "logged",
                    "mode": mode, "call": call, "method": rq.method, "host": rq.host, "path": rq.path, "where": h.where, "param": h.name,
                    "sample": "[hidden]" if any(s in n for s in _HIDDEN) else h.sample, "client_ip": rq.client_ip, "user_agent": rq.user_agent,
                    "agent_id": rq.agent_id, "session_id": rq.session_id, "user": rq.user or "", "credential": rq.credential,
                    "request_id": rq.id, "temp_rule": h.temp_rule}
                if block:
                    self.blocked += 1
                if self.on_event:
                    self.on_event(e)
                if self.token:
                    if len(self.queue) < 1000:
                        self.queue.append(e)
                    else:
                        self.dropped += 1
                    if block:
                        self.wake.set()
            if block and stop is None:
                stop = e
        if stop:
            rq.stop = stop
        return stop

    def scan(self, rq):
        """Checks the request itself. Returns the event that blocks it."""
        self.start()
        start = time.perf_counter()
        try:
            return self.decide(rq, "", self.config.match_temp(self.rules, rq.method, rq.path, rq.inputs) + self.rules.scan_request(rq.inputs))
        except Exception as e:  # a fault in this library must never break the app
            self.log("kestiro: a check failed: %r" % e)
            return None
        finally:
            self.requests += 1
            self.micros += (time.perf_counter() - start) * 1e6

    def check(self, kind, text="", **call):
        """Looks at one dangerous call made while a request is handled. It
        raises KestiroBlocked when the call must not happen. A call that
        belongs to no request is not checked."""
        rq = current.get()
        if rq is None or getattr(self.busy, "on", False) or self.off or self.config.off:
            return
        start = time.perf_counter()
        self.busy.on = True
        stop = None
        try:
            h = self.rules.check_call(rq.inputs, kind, text, allow_hosts=self.config.allow_hosts, **call)
            if h:
                stop = self.decide(rq, kind, [h])
        except Exception as e:  # a fault in this library must never break the app
            self.log("kestiro: a check failed: %r" % e)
        finally:
            self.busy.on = False
            self.calls += 1
            self.micros += (time.perf_counter() - start) * 1e6
        if stop:
            raise KestiroBlocked(stop)

    def redirected(self, host, location):
        """Remembers where a server that the request chose sends us."""
        rq = current.get()
        if rq is not None and location and any(host_from(lower(x.value), lower(host)) for x in rq.inputs):
            rq.inputs.append(Input("redirect", "location", location))

    def refuse(self, rq):
        """The answer to a request that must not reach the app, or None."""
        if rq.agent_id and (self.config.stopped or rq.agent_id in self.config.stopped_agents):
            return "text/plain; charset=utf-8", b"Stop agents is on. This agent's request was not run."
        stop = self.scan(rq)
        return blocked_answer(rq, stop) if stop else None


def blocked_answer(rq, event):
    if "text/html" in rq.headers.get("accept", ""):
        return "text/html; charset=utf-8", (
            "<!doctype html><title>Request blocked</title><h1>Request blocked</h1><p>This request looked like an attack, "
            "so it was stopped. Reference: %s</p>" % event["id"]).encode()
    return "application/json", json.dumps({"error": "This request was blocked.", "reference": event["id"]}).encode()
