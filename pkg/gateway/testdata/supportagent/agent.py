# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""The same support agent as agent.mjs, for the Python library. The model is
scripted: it asks for the calls given in ASK, one after another."""
import asyncio
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import urlopen

sys.path.insert(0, os.environ["SDK"])
from kestiro_guard import Guard, guard_stripe, guard_tools  # noqa: E402

paid = []


class Bank(BaseHTTPRequestHandler):
    def do_POST(self):
        paid.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"id": f"re_{len(paid)}", "status": "succeeded"}).encode())

    def log_message(self, *a):
        pass


bank = HTTPServer(("127.0.0.1", 0), Bank)
threading.Thread(target=bank.serve_forever, daemon=True).start()


def post(params):
    with urlopen(f"http://127.0.0.1:{bank.server_port}/v1/refunds", data=json.dumps(params).encode()) as r:
        return json.load(r)


class Tool:
    """A tool with the form of the OpenAI Agents SDK."""

    def __init__(self, name, fn):
        self.name, self.fn = name, fn

    async def on_invoke_tool(self, context, value):
        return self.fn(**json.loads(value))


class Refunds:
    def create(self, params=None, options=None):
        return post(params)


class Stripe:
    refunds = Refunds()


tools = [Tool("look_up_order", lambda order: {"order": order, "total": 900, "currency": "EUR"}), Tool("refund", lambda **a: post(a))]
guard = Guard(approval_timeout=float(os.environ.get("PATIENCE", "20000")) / 1000, on_pending=lambda p: print(json.dumps({"waiting": True}), flush=True))
wrapped = {t.name: t for t in guard_tools(guard, tools)}  # the only change
messages = []
if os.environ["ASK"] == "stripe":
    try:
        said = guard_stripe(guard, Stripe()).refunds.create({"charge": "ch_1", "amount": 90000, "currency": "eur"})["status"]
    except Exception as e:
        said = str(e)
    messages.append({"role": "tool", "content": said})
else:
    for name, args in json.loads(os.environ["ASK"]):
        out = asyncio.run(wrapped[name].on_invoke_tool(None, json.dumps(args)))
        messages.append({"role": "tool", "content": out if isinstance(out, str) else json.dumps(out)})
print(json.dumps({"messages": messages, "paid": paid, "session": guard.session_id}), flush=True)
