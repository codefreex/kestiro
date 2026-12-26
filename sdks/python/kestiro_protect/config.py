# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Signed settings and signed rules."""

import base64
import json
import re
import time
from datetime import datetime

from . import ed25519
from .rules import FORMAT as RULES_FORMAT
from .rules import Hit, Rules, lower

CONFIG_FORMAT = "kestiro-app-config/1"


def covers(route, path):
    r = route[:-1] if route.endswith("/") else route
    return r == "" or route == path or path == r or path.startswith(r + "/")


def _names_param(name, param):
    n, p = lower(name), lower(param)
    return n == p or n.endswith("." + p)


class Config:
    """The signed set of choices a customer made in Kestiro."""

    def __init__(self, d):
        if d.get("format") != CONFIG_FORMAT:
            raise ValueError("read settings: unknown format")
        self.version = d.get("version") or 0
        self.app = d.get("app") or ""
        self.mode = d.get("mode") if d.get("mode") in ("block", "off") else "monitor"
        self.calls = d.get("calls") or {}
        self.routes = d.get("routes") or []
        self.rules = d.get("rules") or {}
        self.allow_hosts = d.get("allow_hosts") or []
        self.max_body = d.get("max_body") or 1 << 20
        self.on_loss = d.get("on_loss") or "keep"
        self.loss_after = d.get("loss_after") or 60
        self.stopped = bool(d.get("stopped"))
        self.stopped_agents = d.get("stopped_agents") or []
        self.off = bool(d.get("off"))
        self.temp = []
        for t in d.get("temp_rules") or []:
            allow = re.compile("(?:" + t["allow_pattern"] + ")", re.ASCII) if t.get("allow_pattern") else None
            until = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", t["expires_at"]).replace("Z", "+00:00")).timestamp() if t.get("expires_at") else None
            self.temp.append((t, allow, until))

    def mode_for(self, method, path, call, rule, category):
        """The mode for a rule on a route. call is empty for a check of the
        request itself. The most specific choice wins: this kind of call on
        this route, the route, this kind of call, the rule, its category,
        then the default. Turning a kind of call off applies everywhere
        except where a route says otherwise for that same kind."""
        if self.off:
            return "off"
        mode = for_call = None
        best_mode = best_call = -1
        for r in self.routes:
            if r.get("method") and r["method"].upper() != method.upper() or not covers(r["path"], path):
                continue
            size = len(r["path"])
            if r.get("mode") and size > best_mode:
                mode, best_mode = r["mode"], size
            m = (r.get("calls") or {}).get(call) if call else None
            if m and size > best_call:
                for_call, best_call = m, size
        if for_call:
            return for_call
        m = self.calls.get(call) if call else None
        if m == "off":
            return "off"
        return mode or m or self.rules.get(rule) or self.rules.get(category) or self.mode

    def match_temp(self, rules, method, path, inputs):
        """The temporary block rules the request breaks."""
        out = []
        for t, allow, until in self.temp:
            if t["mode"] == "off" or until and time.time() >= until or t.get("method") and t["method"].upper() != method.upper():
                continue
            if t.get("path_match") == "exact":
                if path not in (t["path"], t["path"].rstrip("/")):
                    continue
            elif not covers(t["path"], path):
                continue

            def hit(where="path", name="", sample=""):
                return Hit("temporary:" + t["id"], "temporary_rule", "high", t["title"], where, name, sample, monitor_only=t["mode"] != "block", temp_rule=t["id"])

            attack = t["attack"]
            if attack == "all":
                out.append(hit())
                continue
            if not t.get("param"):
                m = next((h for h in rules.scan_request(inputs) if h.category == attack), None)
                if m:
                    out.append(hit(m.where, m.name, m.sample))
                continue
            for x in inputs:
                if x.where in ("header", "path", "query_name", "body") or not _names_param(x.name, t["param"]):
                    continue
                bad = allow is not None and not allow.fullmatch(x.value)
                if not bad:
                    n = rules.normalize(x.value)
                    if attack in rules.strict:
                        form, pattern = rules.strict[attack]
                        bad = bool(pattern.search(getattr(n, form))) or attack == "path_traversal" and n.had_nul
                    elif attack == "server_side_request_forgery":
                        bad = rules.address_in(x.name, n.decoded)[0] != ""
                if bad:
                    out.append(hit(x.where, x.name, x.value))
                    break
        return out


def _open(envelope, purpose, key):
    """Checks the signature and returns the signed file. The purpose is part
    of what is signed, so rules can never be passed off as settings."""
    b = base64.b64decode(envelope["payload"])
    if not ed25519.verify(key, purpose.encode() + b"\n" + b, base64.b64decode(envelope["sig"])):
        raise ValueError("read signed file: the signature does not match")
    return json.loads(b)


def open_config(envelope, key):
    return Config(_open(envelope, CONFIG_FORMAT, key))


def open_rules(envelope, keys):
    err = ValueError("read signed file: no key")
    for k in keys:
        try:
            doc = _open(envelope, RULES_FORMAT, k)
        except ValueError as e:
            err = e
            continue
        return Rules(doc)
    raise err


def parse_token(s):
    """Reads kapp1.<id>.<secret>.<public key>."""
    p = s.strip().split(".")
    if len(p) != 4 or p[0] != "kapp1" or not p[1] or not p[2] or not re.fullmatch("[0-9a-fA-F]{64}", p[3]):
        raise ValueError("the Kestiro app token is not complete")
    return p[1], p[2], bytes.fromhex(p[3])
