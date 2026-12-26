# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
import asyncio
import json
import os
import pickle
import sqlite3
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qsl, urlencode
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import kestiro_protect

from .helpers import FakeKestiro, until

ran = []


class Inside(BaseHTTPRequestHandler):
    to = None

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/go":
            self.send_response(302)
            self.send_header("Location", Inside.to)
        else:
            ran.append(self.path)
            self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Bad:
    def __reduce__(self):
        return os.system, ("echo pickle",)


def app(environ, start_response):
    q = dict(parse_qsl(environ["QUERY_STRING"]))
    path = environ["PATH_INFO"]
    try:
        if path == "/users":
            out = str(db().execute("SELECT name FROM users WHERE name = '%s'" % q["name"]).fetchall())
        elif path == "/save":
            name = json.loads(environ["wsgi.input"].read(int(environ["CONTENT_LENGTH"])))["name"]
            kestiro_protect.set_user("user-7")
            out = str(db().cursor().execute("SELECT name FROM users WHERE name = '%s'" % name).fetchall())
        elif path == "/ping":
            out = subprocess.run("echo " + q["host"], shell=True, capture_output=True, text=True).stdout
        elif path == "/file":
            with open(os.path.join(DIR, q["name"])) as f:
                out = f.read()
        elif path == "/fetch":
            out = str(urllib.request.urlopen(q["url"], timeout=5).status)
        elif path == "/load":
            out = str(pickle.loads(bytes.fromhex(q["data"])))
        status = "200 OK"
    except kestiro_protect.KestiroBlocked:
        raise
    except Exception as e:
        status, out = "500 Internal Server Error", repr(e)
    start_response(status, [("Content-Type", "text/plain")])
    return [out.encode()]


def framework(environ, start_response):
    """Turns every error into a plain 500, as most frameworks do."""
    try:
        return app(environ, start_response)
    except Exception:
        start_response("500 Internal Server Error", [("Content-Type", "text/plain")])
        return [b"Internal Server Error"]


def db():
    c = sqlite3.connect(os.path.join(DIR, "app.db"))
    c.execute("CREATE TABLE IF NOT EXISTS users(name TEXT)")
    return c


class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


class Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class App(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global DIR
        cls.fake = FakeKestiro(calls={k: "block" for k in ("sql", "shell", "file", "web", "deserialize")})
        cls.p = kestiro_protect.protect(url=cls.fake.url, token=cls.fake.token)
        until("the first settings", lambda: cls.p.config.version == 1)
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        DIR = cls.tmp.name
        with open(os.path.join(DIR, "ok.txt"), "w") as f:
            f.write("fine")
        c = db()
        c.execute("INSERT INTO users VALUES('alice')")
        c.commit()
        c.close()
        cls.inside = ThreadingHTTPServer(("127.0.0.1", 0), Inside)
        Inside.to = "http://localhost:%d/admin" % cls.inside.server_port
        cls.server = make_server("127.0.0.1", 0, kestiro_protect.wsgi(framework), Server, Quiet)
        for s in (cls.inside, cls.server):
            threading.Thread(target=s.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.p.close()
        for s in (cls.inside, cls.server):
            s.shutdown()
            s.server_close()
        cls.tmp.cleanup()

    def get(self, path, query=None, body=None, headers=None):
        url = "http://127.0.0.1:%d%s?%s" % (self.server.server_port, path, urlencode(query or {}))
        r = urllib.request.Request(url, json.dumps(body).encode() if body else None, dict({"Content-Type": "application/json"}, **(headers or {})))
        try:
            with urllib.request.urlopen(r, timeout=10) as a:
                return a.status, a.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    ATTACK = {"name": "' OR '1'='1"}

    def test_1_REQ_MON002_attacks_stop_at_the_call(self):
        local = "http://127.0.0.1:%d" % self.inside.server_port
        attacks = [
            ("/users", self.ATTACK, "app.sql"),
            ("/ping", {"host": "x; id & whoami"}, "app.shell"),
            ("/file", {"name": "../../../../../etc/passwd"}, "app.file"),
            ("/fetch", {"url": local + "/admin"}, "app.web"),
            ("/fetch", {"url": "http://localhost:%d/admin" % self.inside.server_port}, "app.web"),
            ("/load", {"data": pickle.dumps(Bad()).hex()}, "app.deserialize"),
        ]
        for path, q, rule in attacks:
            status, text = self.get(path, q)
            self.assertEqual(status, 403, (path, text))
            ref = json.loads(text)["reference"]
            until("the event", lambda: any(e["id"] == ref for e in self.fake.events))
            e = next(e for e in self.fake.events if e["id"] == ref)
            self.assertEqual((e["rule"], e["action"]), (rule, "blocked"))
        self.assertEqual(ran, [])
        self.assertEqual(self.get("/save", body=self.ATTACK)[0], 403)
        for path, q, want in (("/users", {"name": "alice"}, "alice"), ("/ping", {"host": "example.com"}, "example.com"), ("/file", {"name": "ok.txt"}, "fine")):
            status, text = self.get(path, q)
            self.assertEqual(status, 200, text)
            self.assertIn(want, text)
        self.assertEqual(self.get("/save", body={"name": "alice"})[0], 200)

    def test_2_redirect_to_an_internal_address(self):
        self.fake.set(allow_hosts=["127.0.0.1:%d" % self.inside.server_port])
        until("the new settings", lambda: self.p.config.version == self.fake.config["version"])
        status, text = self.get("/fetch", {"url": "http://127.0.0.1:%d/go" % self.inside.server_port})
        self.assertEqual((status, ran), (403, []), text)

    def test_3_REQ_MON003_modes_change_without_a_restart(self):
        def attack():
            return self.get("/users", self.ATTACK)[0]
        self.fake.set(calls={}, routes=[{"path": "/users", "calls": {"sql": "monitor"}}])
        self.assertLess(until("monitor mode", lambda: attack() == 200), 1)
        self.fake.set(routes=[{"path": "/users", "calls": {"sql": "block"}}])
        self.assertLess(until("block mode", lambda: attack() == 403), 1)
        self.assertEqual(self.get("/save", body=self.ATTACK)[0], 200)
        self.fake.set(off=True)
        until("the off switch", lambda: attack() == 200)
        self.fake.set(off=False, routes=[])
        until("the switch back", lambda: self.p.config.version == self.fake.config["version"])

    def test_4_REQ_MON007_agent_user_and_credential(self):
        self.get("/save", body=self.ATTACK, headers={"X-Kestiro-Agent-Id": "agt_1", "Authorization": "Bearer top-secret-value"})

        def event():
            return next((e for e in self.fake.events if e["agent_id"] == "agt_1" and e["call"] == "sql"), None)
        until("the event", event)
        e = event()
        self.assertEqual((e["user"], e["credential"]["kind"], len(e["credential"]["fingerprint"])), ("user-7", "bearer", 12))
        self.assertNotIn("top-secret-value", json.dumps(self.fake.events))
        self.fake.set(stopped=True)
        self.assertLess(until("agents to stop", lambda: self.get("/users", {"name": "x"}, headers={"X-Kestiro-Agent-Id": "agt_1"})[0] == 403), 1)
        self.assertEqual(self.get("/users", {"name": "x"})[0], 200)
        self.fake.set(stopped=False)

    def test_4_an_app_that_catches_nothing_still_answers_403(self):
        self.fake.set(calls={"sql": "block"}, routes=[])
        until("the new settings", lambda: self.p.config.version == self.fake.config["version"])
        said = []
        environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/users", "QUERY_STRING": urlencode(self.ATTACK), "REMOTE_ADDR": "192.0.2.7"}
        body = b"".join(kestiro_protect.wsgi(app)(environ, lambda status, headers, exc_info=None: said.append(status)))
        self.assertEqual(said, ["403 Forbidden"])
        self.assertIn("reference", json.loads(body))

        async def asgi_app(scope, receive, send):
            message = await receive()
            db().execute("SELECT 1 FROM users WHERE name = '%s'" % json.loads(message["body"])["name"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        def call(name):
            sent, body = [], json.dumps({"name": name}).encode()
            messages = [{"type": "http.request", "body": body[:5], "more_body": True}, {"type": "http.request", "body": body[5:]}]

            async def receive():
                return messages.pop(0)

            async def send(message):
                sent.append(message)
            scope = {"type": "http", "method": "POST", "path": "/save", "raw_path": b"/save", "query_string": b"", "client": ("192.0.2.7", 1),
                     "headers": [(b"content-type", b"application/json")]}

            async def joined(scope, receive, send):
                first, second = await receive(), await receive()
                message = {"type": "http.request", "body": first["body"] + second["body"]}

                async def once():
                    return message
                await asgi_app(scope, once, send)
            asyncio.run(kestiro_protect.asgi(joined)(scope, receive, send))
            return [m["status"] for m in sent if "status" in m]
        self.assertEqual(call("alice"), [200])
        self.assertEqual(call("' OR '1'='1"), [403])

    def test_5_REQ_IRD005_the_app_runs_when_kestiro_is_away(self):
        def attack():
            return self.get("/users", self.ATTACK)[0]
        self.fake.set(mode="block", on_loss="monitor", loss_after=1)
        until("block mode", lambda: attack() == 403)
        self.fake.stop()
        self.p.last_ok -= 60
        until("monitor mode", lambda: attack() == 200, 40)
        self.assertEqual(self.get("/users", {"name": "alice"})[0], 200)


if __name__ == "__main__":
    unittest.main()
