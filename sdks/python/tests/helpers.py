# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
import base64
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from kestiro_protect import ed25519 as ed


def _encode(p):
    z = pow(p[2], ed._P - 2, ed._P)
    x, y = p[0] * z % ed._P, p[1] * z % ed._P
    return (y | (x & 1) << 255).to_bytes(32, "little")


class Key:
    """Signs for the tests. The library itself only checks signatures."""

    def __init__(self, seed):
        h = hashlib.sha512(seed).digest()
        self.a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | 1 << 254
        self.prefix = h[32:]
        self.public = _encode(ed._mul(self.a, ed._G))

    def sign(self, message):
        r = int.from_bytes(hashlib.sha512(self.prefix + message).digest(), "little") % ed._L
        big = _encode(ed._mul(r, ed._G))
        k = int.from_bytes(hashlib.sha512(big + self.public + message).digest(), "little") % ed._L
        return big + ((r + k * self.a) % ed._L).to_bytes(32, "little")


class FakeKestiro:
    """Answers like the receiver in the Kestiro program."""

    def __init__(self, **config):
        self.key = Key(b"\7" * 32)
        self.config = dict({"format": "kestiro-app-config/1", "version": 1, "app": "app_test", "mode": "monitor"}, **config)
        self.events, self.changed = [], threading.Condition()
        self.token = "kapp1.app_test.s3." + self.key.public.hex()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.headers["Authorization"] != "Bearer app_test.s3":
                    return self.send_error(401)
                q = parse_qs(urlsplit(self.path).query)
                with fake.changed:
                    if q["wait"][0] != "0":
                        fake.changed.wait_for(lambda: fake.config["version"] > int(q["after"][0]), 25)
                    b = json.dumps(fake.config).encode()
                sealed = {"payload": base64.b64encode(b).decode(), "key": "test", "sig": base64.b64encode(fake.key.sign(b"kestiro-app-config/1\n" + b)).decode()}
                self.answer(json.dumps({"config": sealed}).encode())

            def do_POST(self):
                fake.events.extend(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["events"])
                self.answer(b"")

            def answer(self, b):
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def set(self, **change):
        with self.changed:
            self.config = dict(self.config, version=self.config["version"] + 1, **change)
            self.changed.notify_all()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def until(what, ok, seconds=5):
    start = time.monotonic()
    while not ok():
        if time.monotonic() - start > seconds:
            raise AssertionError("timed out waiting for " + what)
        time.sleep(0.01)
    return time.monotonic() - start
