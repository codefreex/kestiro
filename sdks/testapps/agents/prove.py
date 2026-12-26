#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Proves the Guard wrappers with the real agent libraries and the real program (GAP-052). It runs in the image that
the Dockerfile here builds, without a network:

    docker build -t agents sdks/testapps/agents
    docker run --rm --network none -v ./kestiro:/kestiro:ro -v ./cli/sdk:/sdk:ro agents

The model is scripted: a small server answers in the forms of OpenAI and Anthropic. It asks for a refund of 900 and then
repeats what the tool said. A person at a terminal approves the first run and refuses the second.
"""
import json
import os
import pty
import re
import select
import socketserver
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.update(HOME="/tmp/person", KESTIRO_HOME="/tmp/person/k")
os.makedirs("/tmp/person/k/guard", exist_ok=True)
PASS = "four words for tests"
paid, mails, failed = [], [], 0


def check(what, ok, detail=""):
    global failed
    failed += not ok
    print("%s %s%s" % ("ok   " if ok else "FAIL ", what, "" if ok and not detail else "  " + str(detail)[:600]), flush=True)


class World(BaseHTTPRequestHandler):
    """The model provider, the payment provider and the shop's own bank."""

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
        call = {"charge": "ch_1", "amount": 900, "currency": "EUR"}
        if self.path == "/pay":
            paid.append(json.loads(raw))
            return self.reply({"id": "re_1", "status": "succeeded"})
        if self.path == "/v1/refunds":
            paid.append(raw)
            return self.reply({"id": "re_1", "object": "refund", "status": "succeeded", "amount": 90000, "currency": "eur"})
        body = json.loads(raw)
        last = body["messages"][-1]
        if self.path.startswith("/v1/messages"):
            told = [x for x in last["content"] if x["type"] == "tool_result"] if isinstance(last["content"], list) else []
            text = told and (told[0]["content"] if isinstance(told[0]["content"], str) else told[0]["content"][0]["text"])
            block = {"type": "text", "text": text} if told else {"type": "tool_use", "id": "t1", "name": "refund", "input": call}
            return self.reply({"id": "m1", "type": "message", "role": "assistant", "model": "scripted", "content": [block], "stop_reason": "end_turn" if told else "tool_use",
                               "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}})
        if last["role"] == "tool":
            m = {"role": "assistant", "content": last["content"] if isinstance(last["content"], str) else last["content"][0]["text"]}
        else:
            m = {"role": "assistant", "content": None, "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "refund", "arguments": json.dumps(call)}}]}
        self.reply({"id": "c1", "object": "chat.completion", "created": 1, "model": "scripted", "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                    "choices": [{"index": 0, "message": m, "finish_reason": "stop" if last["role"] == "tool" else "tool_calls"}]})

    def reply(self, v):
        b = json.dumps(v).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


class Post(socketserver.StreamRequestHandler):
    """A mail server."""

    def handle(self):
        self.wfile.write(b"220 test\r\n")
        data = None
        for line in self.rfile:
            if data is not None:
                if line == b".\r\n":
                    mails.append(b"".join(data).decode())
                    data = None
                    self.wfile.write(b"250 ok\r\n")
                else:
                    data.append(line)
            elif line.upper().startswith(b"DATA"):
                data = []
                self.wfile.write(b"354 go on\r\n")
            elif line.upper().startswith(b"QUIT"):
                return self.wfile.write(b"221 bye\r\n")
            else:
                self.wfile.write(b"250 ok\r\n")


def kestiro(*a):
    r = subprocess.run(["/kestiro", "--no-update", "--json", *a], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("kestiro %s: %s" % (" ".join(a), r.stderr + r.stdout))
    return json.loads(r.stdout) if r.stdout.strip() else None


def person(*a, answers=()):
    """Runs a command at a terminal and types an answer to each question."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv("/kestiro", ["/kestiro", "--no-update", *a])
    seen, answers, at = "", list(answers), 0
    end = time.time() + 40
    while time.time() < end:
        if select.select([fd], [], [], 0.3)[0]:
            try:
                seen += os.read(fd, 4096).decode(errors="replace")
            except OSError:
                break
        elif answers and re.search(r"[:\]?] *$", seen[at:]):
            at = len(seen)
            os.write(fd, answers.pop(0).encode() + b"\n")
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), seen


def waiting():
    d = kestiro("guard", "approvals")
    return d if isinstance(d, list) else next((v for v in d.values() if isinstance(v, list)), [])


world = ThreadingHTTPServer(("127.0.0.1", 0), World)
post = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Post)
for s in (world, post):
    threading.Thread(target=s.serve_forever, daemon=True).start()
subprocess.run("""chown -R postgres /var/lib/postgresql; su postgres -c 'pg_ctlcluster 15 main start' && sleep 2
su postgres -c "psql -q -c \\"CREATE USER shop PASSWORD 'shop'\\" -c 'CREATE DATABASE shop OWNER shop'" """, shell=True, check=True)
DB = "postgresql://shop:shop@127.0.0.1/shop"

open("/tmp/person/k/guard/policy.yaml", "w").write("""version: 1
mode: enforce
defaults: {read: allow, write: allow}
tools:
  refund:
    kind: write
    money: {amount: amount, unit: major, currency: currency}
rules:
  - {id: big-refunds, when: {money.amount_gt: 100}, then: require_approval}
  - {id: deletes, when: {tool: postgres.query, sql.op: delete}, then: require_approval}
  - {id: mail, when: {tool: email.send}, then: require_approval}
""")
code, seen = person("guard", "devices", "add", answers=[PASS, PASS])
check("a person sets a passphrase", code == 0, seen if code else "")
code, seen = person("guard", "policy", "sign", answers=[PASS])
check("the person signs the policy", code == 0, seen if code else "")
token = kestiro("guard", "tokens", "create", "--agent", "support-bot")
token = token.get("token") if isinstance(token, dict) and isinstance(token.get("token"), str) else next(v for v in token.values() if isinstance(v, str) and len(v) > 30)
gate = subprocess.Popen(["/kestiro", "--no-update", "guard", "gateway", "--listen", "127.0.0.1:7410", "--approval-wait", "5s"], stdout=open("/tmp/gate.log", "w"), stderr=subprocess.STDOUT)
time.sleep(3)
env = {**os.environ, "WORLD": "http://127.0.0.1:%d" % world.server_port, "SMTP": str(post.server_address[1]), "DB": DB, "KESTIRO_GUARD_URL": "http://127.0.0.1:7410", "KESTIRO_GUARD_TOKEN": token}


def rows():
    return int(subprocess.run(["psql", DB, "-Atc", "SELECT count(*) FROM orders"], capture_output=True, text=True).stdout or -1)


def done(kind):
    return {"stripe": lambda: len(paid), "postgres": lambda: 1 - rows(), "mail": lambda: len(mails)}.get(kind, lambda: len(paid))()


programs = {"Python": ["python3", "agent.py"], "Node.js": ["node", "agent.mjs"]}
kinds = {"Python": ["openai_agents", "langgraph", "langchain", "anthropic", "stripe", "postgres", "mail"],
         "Node.js": ["openai_agents", "openai", "anthropic", "vercel_ai", "langgraph", "stripe", "postgres", "mail"]}
only = sys.argv[1:]  # for example: Python:anthropic
for lang, program in programs.items():
    for kind in kinds[lang]:
        if only and "%s:%s" % (lang, kind) not in only:
            continue
        for answer in ("approve", "deny"):
            what = "%s %s, %s" % (lang, kind, {"approve": "approved", "deny": "refused"}[answer])
            paid.clear()
            mails.clear()
            subprocess.run(["psql", DB, "-qc", "DROP TABLE IF EXISTS orders; CREATE TABLE orders AS SELECT 1 AS id"], capture_output=True)
            p = subprocess.Popen([*program, kind], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            end = time.time() + 120  # starting an agent can take long
            while not (w := waiting()) and p.poll() is None and time.time() < end:
                time.sleep(0.2)
            check(what + ": the call is held and nothing has happened", len(w) == 1 and done(kind) == 0, (w or p.communicate()) if len(w) != 1 else "")
            if w:
                code, seen = person("guard", "approvals", answer, w[0]["id"], *(["--reason", "checked"] if answer == "deny" else []), answers=["yes", PASS] if kind in ("postgres", "mail") else [PASS])
                check(what + ": the person's answer is taken", code == 0, seen if code else "")
            try:
                out, err = p.communicate(timeout=60)
                r = json.loads(out.strip().splitlines()[-1])
            except Exception as e:
                p.kill()
                check(what + ": the agent ends", False, repr(e) + str(p.communicate()))
                continue
            n = done(kind)
            check(what + ": the agent goes on and hears the truth", ("succeeded" in r["said"]) == (answer == "approve") and n == (answer == "approve"), "%s; happened %d times" % (r["said"][:140], n))
            s = json.dumps(kestiro("guard", "sessions", "show", r["session"]))
            check(what + ": the decision is in the recording", ("approv" if answer == "approve" else "deni") in s and ("refund" in s or kind in ("postgres", "mail")), s[-500:] if "approv" not in s else "")
gate.terminate()
check("the gateway stops when asked", gate.wait(10) in (0, 130, 143, -15), open("/tmp/gate.log").read()[-300:] if gate.returncode not in (0, 130, 143, -15) else "")
print("%s" % ("all passed" if not failed else "%d failed" % failed))
sys.exit(1 if failed else 0)
