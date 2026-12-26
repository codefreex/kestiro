# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Attacks a careless shop in every language, with the real Kestiro program.

    python3 sdks/testapps/prove.py --kestiro <linux program> [--out result.json] flask rails ...

It needs Linux and Docker. For each framework it starts the shop twice, with
and without the library, and then checks that

  * in watch-only mode every attack works and is recorded, and ordinary use
    gives the same answers as without the library and no record at all,
  * a kind of call, a route and the whole layer change to block without a
    restart, and attacks then stop at the call they reach,
  * Stop agents refuses agents at once and leaves people alone,
  * the app goes on when Kestiro is away, with what was set for that case.

The attacks are harmless: they read a made-up secret, /etc/passwd inside the
container or a page of a neighbour container, or print a number.
"""

import argparse
import base64
import http.client
import json
import os
import pty
import re
import select
import statistics
import subprocess
import sys
import time
from urllib.parse import quote, urlencode

HERE = os.path.dirname(os.path.abspath(__file__))
SDKS = os.path.dirname(HERE)
PRE = os.environ.get("PROVE_PREFIX", "kestiro-proof-")
NET = PRE + "net"
KESTIRO = PRE + "kestiro"
UA = "Mozilla/5.0 (X11; Linux x86_64) shop-test"

pickled = lambda call, text: base64.b64encode(b"cbuiltins\n%s\n(S'%s'\ntR." % (call.encode(), text.encode())).decode()

# framework: language, build folder and target, template attack and its answer, data attack and its answer, ordinary data
APPS = {
    "express": ("node", "node", "", ("<%= 7*7 %>", "Hello 49"), ('a: !!js/function "function(){ return 1 }"', "{}"), "a: 1\nb: [2, 3]"),
    "fastify": ("node", "node", "", ("<%= 7*7 %>", "Hello 49"), ('a: !!js/function "function(){ return 1 }"', "{}"), "a: 1\nb: [2, 3]"),
    "nest": ("node", "node", "", ("<%= 7*7 %>", "Hello 49"), ('a: !!js/function "function(){ return 1 }"', "{}"), "a: 1\nb: [2, 3]"),
    "next": ("node", "node", "", ("<%= 7*7 %>", "Hello 49"), ('a: !!js/function "function(){ return 1 }"', "{}"), "a: 1\nb: [2, 3]"),
    "flask": ("python", "python", "", ("{{7*7}}", "Hello 49"), (pickled("eval", "7*7"), "49"), "gASVFwAAAAAAAAB9lCiMAWGUSwGMAWKUXZQoSwJLA2V1Lg=="),
    "django": ("python", "python", "", ("{% firstof 49 %}", "Hello 49"), (pickled("eval", "7*7"), "49"), "gASVFwAAAAAAAAB9lCiMAWGUSwGMAWKUXZQoSwJLA2V1Lg=="),
    "fastapi": ("python", "python", "", ("{{7*7}}", "Hello 49"), (pickled("eval", "7*7"), "49"), "gASVFwAAAAAAAAB9lCiMAWGUSwGMAWKUXZQoSwJLA2V1Lg=="),
    "plain": ("php", "php", "plain", ("<?= 7*7 ?>", "Hello 49"), ('O:9:"ArrayObje":0:{}', "ArrayObje"), 'a:1:{s:1:"a";i:1;}'),
    "laravel": ("php", "php", "laravel", ("{{ 7*7 }}", "Hello 49"), ('O:9:"ArrayObje":0:{}', "ArrayObje"), 'a:1:{s:1:"a";i:1;}'),
    "wordpress": ("php", "php/wordpress", "", None, ('O:9:"ArrayObje":0:{}', "ArrayObje"), 'a:1:{s:1:"a";i:1;}'),
    "sinatra": ("ruby", "ruby", "", ("<%= 7*7 %>", "Hello 49"), ("BAhVOhVHZW06OlJlcXVpcmVtZW50WwZbBlsHSSIGPQY6BkVUVToRR2VtOjpWZXJzaW9uWwZJIgYxBjsGVA==", "Gem::Requirement"), "BAh7BkkiBmEGOgZFVFsHaQZpBw=="),
    "rails": ("ruby", "ruby", "", ("<%= 7*7 %>", "Hello 49"), ("BAhVOhVHZW06OlJlcXVpcmVtZW50WwZbBlsHSSIGPQY6BkVUVToRR2VtOjpWZXJzaW9uWwZJIgYxBjsGVA==", "Gem::Requirement"), "BAh7BkkiBmEGOgZFVFsHaQZpBw=="),
    "go": ("go", "go", "", ("{{.Secret}}", "s1-secret"), None, None),
    "servlet": ("java", "java", "", ("${7*7}", "Hello 49"), ("@/payload/attack", "ChainedTransformer"), "@/payload/ordinary"),
    "spring": ("java", "java", "", ("${7*7}", "Hello 49"), ("@/payload/attack", "ChainedTransformer"), "@/payload/ordinary"),
    "aspnet": ("dotnet", "dotnet", "", ("{{7*7}}", "Hello 49"), ('{"$type":"System.IO.FileInfo, System.Private.CoreLib","fileName":"made-by-type-name"}', "made-by-type-name"), '{"a":1,"b":[2,3]}'),
}

ORDINARY = [
    ("GET", "hello", {"name": "Anna O'Brien"}), ("GET", "hello", {"name": "José & Søn"}), ("GET", "hello", {"name": "select"}),
    ("GET", "hello", {"name": "if a > b && c < d"}), ("GET", "hello", {"name": "50% off -- today only; tell your friends"}),
    ("GET", "hello", {"name": "C:\\Users\\Anna\\Documents"}), ("GET", "hello", {"name": "https://example.com/?a=1&b=2"}),
    ("GET", "hello", {"name": "SELECT your favourite item from our list"}), ("GET", "hello", {"name": "{ curly } and $5"}),
    ("GET", "items", {"id": "1"}), ("GET", "items", {"id": "2"}), ("GET", "items", {"id": "-1"}), ("GET", "items", {"id": "999"}),
    ("GET", "find", {"name": "O'Brien & sons"}), ("GET", "find", {"name": "select"}), ("GET", "find", {"name": "Rock 'n' roll or blues"}),
    ("GET", "ping", {"host": "example"}), ("GET", "ping", {"host": "shop-1.example.com"}), ("GET", "ping", {"host": "10.1.2.3"}),
    ("GET", "file", {"name": "ok.txt"}), ("GET", "file", {"name": "2026/report..final.txt"}), ("GET", "file", {"name": "a b (1).txt"}),
    ("GET", "partners", {}), ("POST", "note", {"text": "What's new? 1=1 is true, and 2 or 3 people came."}),
    ("POST", "note", {"text": "<p>Our <b>new</b> menu</p>\n<ul><li>Soup; bread</li></ul>"}),
    ("JSON", "note", {"text": "drop me a line; union rules select the table -- thanks, O'Brien"}),
    ("JSON", "note", {"text": "see ../readme and /etc/hosts for help"[:14] + " " * 5 + "x" * 3000}), ("JSON", "find", {"name": "O'Brien & sons"}),
    ("GET", "greet", {"name": "Anna"}), ("GET", "greet", {"name": "Bob Smith, 50 (yes)"}),
]


def sh(*args, check=True, timeout=1200, **kw):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kw)
    if check and p.returncode:
        raise RuntimeError("%s\n%s%s" % (" ".join(args)[:300], p.stdout[-3000:], p.stderr[-3000:]))
    return p.stdout


def kestiro(*args):
    out = sh("docker", "exec", KESTIRO, "/kestiro", *args, "--json")
    return json.loads(out) if out.strip() else None


def person(*args):
    """A person at a terminal: less protection needs the passphrase that only they know."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("docker", ["docker", "exec", "-it", KESTIRO, "/kestiro", "--no-update", *args])
    seen, at, end = "", 0, time.time() + 60
    while time.time() < end:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                seen += os.read(fd, 4096).decode(errors="replace")
            except OSError:
                break
        elif re.search(r"[:\]?] *$", seen[at:]):
            at = len(seen)
            os.write(fd, b"four words for tests\n")
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if code:
        raise RuntimeError("kestiro %s: %d %s" % (" ".join(args), code, seen))


def ip(name):
    return sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).strip()


class Site:
    def __init__(self, name):
        self.name, self.host, self.c = name, ip(name), None

    def ask(self, how, what, values, headers=None):
        h = {"User-Agent": UA, "Host": "shop.example", **(headers or {})}
        path, body, method = "/" + what, None, how
        if how == "GET":
            path += "?" + urlencode(values, quote_via=quote) if values else ""
        else:
            method = "POST"
            body = json.dumps(values) if how == "JSON" else urlencode(values)
            h["Content-Type"] = "application/json" if how == "JSON" else "application/x-www-form-urlencoded"
        for turn in range(2):
            try:
                if self.c is None:
                    self.c = http.client.HTTPConnection(self.host, 8000, timeout=30)
                self.c.request(method, path, body, h)
                r = self.c.getresponse()
                text = r.read().decode("utf-8", "replace")
                if r.getheader("connection", "").lower() == "close":
                    self.close()
                return r.status, text
            except (http.client.HTTPException, OSError):
                self.close()
                if turn:
                    raise

    def close(self):
        if self.c:
            self.c.close()
        self.c = None

    def wait(self, seconds=90):
        end = time.time() + seconds
        while True:
            try:
                s, t = self.ask("GET", "hello", {"name": "x"})
                if s == 200:
                    return
                t = "%d %s" % (s, t[:300])
            except OSError as e:
                t = str(e)
            if time.time() > end:
                raise RuntimeError("%s does not answer: %s\n%s" % (self.name, t, sh("sh", "-c", "docker logs --tail 40 %s 2>&1" % self.name)))
            time.sleep(0.3)


class Proof:
    def __init__(self, framework):
        self.f = framework
        self.lang, self.folder, self.target, self.template, self.data, self.plain = APPS[framework]
        self.image = PRE + (self.target or self.folder.split("/")[-1])
        self.results = []
        self.last = 0

    def check(self, what, ok, detail=""):
        self.results.append({"check": what, "ok": bool(ok), "detail": str(detail)[:600]})
        print("%s %-9s %s%s" % ("ok  " if ok else "FAIL", self.f, what, "" if ok and not str(detail).startswith("(") else "  " + str(detail)[:600]), flush=True)
        return ok

    def start(self):
        sh("docker", "build", "-q", "-t", self.image, "-f", "%s/%s/Dockerfile" % (HERE, self.folder), *(["--target", self.target] if self.target else []), SDKS)
        self.app = PRE + self.f
        for a in kestiro("runtime", "apps")["apps"]:
            if a["name"] == self.app:
                kestiro("runtime", "apps", "remove", self.app)
        made = kestiro("runtime", "apps", "add", self.app, "--language", self.lang, "--receiver-url", "http://%s:7415" % KESTIRO)
        self.id = made["app"]["id"]
        self.token = made["env"]["KESTIRO_APP_TOKEN"]
        db = "postgres://shop:shop@%sdb:5432/shop" % PRE
        env = {"FRAMEWORK": self.f, "DATABASE_URL": db + ("?sslmode=disable" if self.lang == "go" else ""), "DOCS": "/srv/docs/a/b", "INSIDE": "http://%sinside:9000" % PRE}
        if self.f == "wordpress":
            env.update(WORDPRESS_DB_HOST=PRE + "maria", WORDPRESS_DB_USER="shop", WORDPRESS_DB_PASSWORD="shop", WORDPRESS_DB_NAME="shop", WORDPRESS_CONFIG_EXTRA="define('WP_HTTP_BLOCK_EXTERNAL', false);")
        self.sites = []
        for name, more in ((self.app + "-off", {"KESTIRO_APP_PROTECT": "off"}), (self.app, {"KESTIRO_APP_URL": made["env"]["KESTIRO_APP_URL"], "KESTIRO_APP_TOKEN": self.token})):
            sh("docker", "rm", "-f", name, check=False)
            sh("docker", "run", "-d", "--name", name, "--network", NET, "-m", "700m", "-v", PRE + "docs:/srv/docs:ro", *sum((["-e", "%s=%s" % x] for x in {**env, **more}.items()), []), self.image)
            self.sites.append(Site(name))
            if self.f == "wordpress" and len(self.sites) == 1:
                self.install_wordpress(name)
        for s in self.sites:
            s.wait()
        self.off, self.on = self.sites
        self.born = sh("docker", "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", self.app)
        inside = "http://%sinside:9000/admin" % PRE
        self.attacks = [
            ("sql", "items", {"id": "1 UNION SELECT secret FROM items"}, "s1-secret"),
            ("shell", "ping", {"host": "x; id"}, "uid="),
            ("file", "file", {"name": "../../../../../../../../etc/passwd"}, "root:"),
            ("web", "fetch", {"url": inside}, "inside only"),
        ]
        if self.template:
            self.attacks.append(("template", "greet", {"name": self.template[0]}, self.template[1]))
        if self.data:
            self.attacks.append(("deserialize", "load", {"data": self.payload(self.data[0])}, self.data[1]))

    def install_wordpress(self, name):
        code = "define('WP_INSTALLING', true); $_SERVER['HTTP_HOST'] = 'shop.example'; require '/var/www/html/wp-load.php'; require ABSPATH . 'wp-admin/includes/upgrade.php'; " \
               "is_blog_installed() || wp_install('Shop', 'admin', 'a@shop.example', false, '', bin2hex(random_bytes(12))); echo 'is installed';"
        for _ in range(30):
            r = subprocess.run(["docker", "exec", name, "php", "-r", code], capture_output=True, text=True)
            if "is installed" in r.stdout:  # WordPress ends without an error code when it has no database yet
                return
            time.sleep(1)
        raise RuntimeError("WordPress could not be installed: " + (r.stdout + r.stderr)[-1500:])

    def payload(self, s):
        return sh("docker", "exec", self.app, "cat", s[1:]).strip() if s.startswith("@") else s

    def events(self, want=0, seconds=8):
        """New events of this app since the last call."""
        end = time.time() + seconds
        while True:
            got = [e for e in kestiro("runtime", "events", "--limit", "500") if e["id"] > self.last and e["detail"].get("app") == self.app]
            if len(got) >= want and want or time.time() > end:
                break
            time.sleep(0.4)
        if got:
            self.last = max(e["id"] for e in got)
        return got

    def ordinary(self):
        todo = list(ORDINARY)
        if self.plain:
            todo.append(("POST", "load", {"data": self.payload(self.plain)}))
        return [t for t in todo if self.template or t[1] != "greet"]

    def ordinary_use(self, when):
        wrong = []
        for how, what, values in self.ordinary():
            a, b = self.off.ask(how, what, values), self.on.ask(how, what, values)
            if a != b or a[0] != 200:
                wrong.append((how, what, values, a, b))
        self.check("%s: ordinary use gives the same %d answers as without the library" % (when, len(self.ordinary())), not wrong, wrong[:3])
        ev = [(e["rule_id"], e["action"], e.get("sample")) for e in self.events(seconds=2)]
        bad = [e for e in ev if e[1] == "blocked" or e[0].startswith("app.")]
        self.check("%s: ordinary use is never taken for an attack at a call" % when, not bad, bad[:5] or "(%d request notes: %s)" % (len(ev), ", ".join(e[0] for e in ev)))

    def attack(self, when, blocked, kinds=None):
        """Sends every attack and checks the answer and the record."""
        for kind, what, values, proof in self.attacks:
            s, t = self.on.ask("POST" if kind == "deserialize" else "GET", what, values)
            stop = blocked if kinds is None else (kind in kinds)
            if stop:
                self.check("%s: the %s attack is refused" % (when, kind), s == 403 and proof not in re.sub(r"evt_\w+", "", t) and "blocked" in t, (s, t[:200]))
            else:
                self.check("%s: the %s attack works" % (when, kind), s == 200 and proof in t, (s, t[:200]))
        got = self.events(want=len(self.attacks) + 40, seconds=3)
        return got

    def until(self, blocked, kind="sql", seconds=10):
        """How long a change takes to reach the app."""
        _, what, values, _ = next(a for a in self.attacks if a[0] == kind)
        begin, since = time.time(), None
        while time.time() - begin < seconds:
            s, _ = self.on.ask("GET", what, values)
            if (s == 403) != blocked:
                since = None
            elif since is None:
                since = (time.time(), 1)
            elif since[1] >= 8:  # some servers have several workers, and each one follows by itself
                return since[0] - begin
            else:
                since = (since[0], since[1] + 1)
                self.on.close()
                continue
            time.sleep(0.05)
        return None

    def recorded(self, when, events, action, kinds):
        for kind in kinds:
            e = next((e for e in events if e["detail"].get("call") == kind), None)
            good = e and e["action"] == action and e["source"] == "app" and e.get("client_ip") and (e.get("param") or kind == "deserialize") and e["path"].strip("/") == next(a[1] for a in self.attacks if a[0] == kind)
            self.check("%s: the %s call is recorded as %s with its request" % (when, kind, action), good, {k: e.get(k) for k in ("action", "source", "client_ip", "param", "path", "rule_id")} if e else [(x["rule_id"], x["detail"].get("call")) for x in events])

    def run(self):
        self.start()
        kinds = [a[0] for a in self.attacks]
        try:
            # 1. watch only
            self.ordinary_use("watch-only")
            ev = self.attack("watch-only", False)
            self.recorded("watch-only", ev, "logged", kinds)
            self.check("watch-only: nothing is blocked", not [e for e in ev if e["action"] == "blocked"])

            # 2. one kind of call after the other
            for k in kinds:
                kestiro("runtime", "mode", "block", "--call", k)
            t = self.until(True)
            self.check("block for kinds of call arrives without a restart", t is not None, "(%.2f s)" % t if t is not None else "")
            self.events(seconds=1)
            ev = self.attack("calls block", True)
            self.recorded("calls block", ev, "blocked", kinds)
            self.ordinary_use("calls block")

            # 3. one route goes back to watch-only for one kind of call
            r = subprocess.run(["docker", "exec", KESTIRO, "/kestiro", "runtime", "mode", "monitor", "--call", "shell", "--route", "/ping"], capture_output=True, text=True)
            self.check("a program cannot lower the protection", r.returncode != 0 and "a person has to confirm it" in r.stderr, r.stderr)
            person("runtime", "mode", "monitor", "--call", "shell", "--route", "/ping")
            t = self.until(False, "shell")
            self.check("one route goes back to watch-only", t is not None, "(%.2f s)" % t if t is not None else "")
            self.attack("route /ping watches shell", None, [k for k in kinds if k != "shell"])
            person("runtime", "mode", "--clear", "--call", "shell", "--route", "/ping")
            for k in kinds:
                person("runtime", "mode", "--clear", "--call", k)
            self.check("cleared settings let the app watch again", self.until(False) is not None)

            # 4. the whole layer
            kestiro("runtime", "layers", "set", "app", "block")
            t = self.until(True)
            self.check("block for the layer arrives without a restart", t is not None, "(%.2f s)" % t if t is not None else "")
            self.events(seconds=1)
            self.attack("layer block", True)
            self.ordinary_use("layer block")
            self.check("the app was never restarted", self.born == sh("docker", "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", self.app))

            # 5. an agent, a credential and a secret in a record
            who = "helper-" + self.f
            self.on.ask("GET", "items", {"id": "1", "password": "x' OR '1'='1"}, {"X-Kestiro-Agent-Id": who, "X-Kestiro-Session-Id": "s-1", "Authorization": "Bearer abcdefghij"})
            ev = self.events(want=1)
            e = ev[0] if ev else {}
            self.check("an event names the agent and its session", e.get("actor_kind") == "agent" and e.get("agent_id") == who and e.get("detail", {}).get("session_id") == "s-1", e)
            self.check("an event names the credential and never holds a secret", e and "bearer" in json.dumps(e).lower() and "abcdefghij" not in json.dumps(e) and "1'='1" not in json.dumps(e), e)

            # 6. Stop agents, for one agent
            self.stops("one agent", who, "--agent", who)
            self.check("other agents go on", self.on.ask("GET", "hello", {"name": "x"}, {"X-Kestiro-Agent-Id": "another"})[0] == 200)
        except Exception as e:
            self.check("the run went to its end", False, repr(e))
            raise
        finally:
            person("runtime", "layers", "set", "app", "monitor")

    def stops(self, what, agent, *scope):
        h = {"X-Kestiro-Agent-Id": agent}
        self.check("Stop agents (%s): the agent works before" % what, self.on.ask("GET", "hello", {"name": "x"}, h)[0] == 200)
        kestiro("guard", "kill", *scope)
        self.stopped(what, h, time.time())

    def stopped(self, what, h, begin):
        while self.on.ask("GET", "hello", {"name": "x"}, h)[0] != 403 and time.time() - begin < 5:
            time.sleep(0.02)
        t = time.time() - begin
        self.check("Stop agents (%s) reaches the app in under a second" % what, t < 1, "(%.2f s)" % t)
        self.check("Stop agents (%s): people go on" % what, self.on.ask("GET", "hello", {"name": "x"}) == (200, "Hello x"))

    def overhead(self, n=1500):
        """Alternates between the two sites, so that both see the same load."""
        kestiro("runtime", "layers", "set", "app", "block")
        self.until(True)
        out = {}
        for name, ask in (("request", ("GET", "hello", {"name": "Anna O'Brien"})), ("request_and_query", ("GET", "items", {"id": "1"})), ("json_3kb", ("JSON", "note", {"text": "x and y " * 375}))):
            took = ([], [])
            for i in range(n + 200):
                for j, s in enumerate(self.sites if i % 2 else self.sites[::-1]):
                    j = j if i % 2 else 1 - j
                    a = time.perf_counter()
                    s.ask(*ask)
                    if i >= 200:
                        took[j].append((time.perf_counter() - a) * 1e6)
            m = [(statistics.median(t), statistics.quantiles(t, n=100)[94]) for t in took]
            out[name] = {"without_us": round(m[0][0]), "with_us": round(m[1][0]), "added_us": round(m[1][0] - m[0][0]), "added_p95_us": round(m[1][1] - m[0][1])}
        person("runtime", "layers", "set", "app", "monitor")
        print("     %-9s added time: %s" % (self.f, json.dumps(out)), flush=True)
        self.over = out


def away(proofs):
    """Kestiro goes away while every app blocks."""
    kestiro("runtime", "layers", "set", "app", "block", "--when-away", "keep")
    for p in proofs:
        p.until(True)
    sh("docker", "stop", "-t", "2", KESTIRO)
    time.sleep(65)
    for p in proofs:
        p.check("Kestiro is away: ordinary use goes on", p.on.ask("GET", "items", {"id": "1"}) == p.off.ask("GET", "items", {"id": "1"}))
        s, t = p.on.ask("GET", *p.attacks[0][1:3])
        p.check("Kestiro is away: blocking goes on (keep the last settings)", s == 403, (s, t[:100]))
    sh("docker", "start", KESTIRO)
    time.sleep(1)
    person("runtime", "layers", "set", "app", "--when-away", "monitor")
    for _ in range(18):  # a library asks again after 15 seconds at most; PHP only while requests come in
        for p in proofs:
            p.on.ask("GET", "hello", {"name": "x"})
        time.sleep(1)
    sh("docker", "stop", "-t", "2", KESTIRO)
    time.sleep(3)
    for p in proofs:
        s, t = p.on.ask("GET", *p.attacks[0][1:3])
        p.check("Kestiro is away for a moment: blocking goes on (record only)", s == 403, (s, t[:100]))
    time.sleep(62)
    for p in proofs:
        s, t = p.on.ask("GET", *p.attacks[0][1:3])
        p.check("Kestiro is away for a minute: the app only watches (record only)", s == 200 and "s1-secret" in t, (s, t[:100]))
    sh("docker", "start", KESTIRO)
    time.sleep(1)
    for p in proofs:
        t = p.until(True, seconds=30)
        p.check("Kestiro is back: blocking goes on", t is not None, "(%.1f s)" % t if t is not None else "")
        p.last = 0
        n = len([e for e in p.events(want=1, seconds=6) if e["action"] == "logged" and e["rule_id"] == "app.sql"])
        p.check("Kestiro is back: what was seen meanwhile is recorded", n > 0, n)
    person("runtime", "layers", "set", "app", "monitor", "--when-away", "keep")


def world(program):
    stop()
    sh("docker", "network", "create", NET)
    sh("docker", "volume", "create", PRE + "docs")
    sh("docker", "run", "--rm", "-v", PRE + "docs:/d", "busybox:1.36.1", "sh", "-c",
       "mkdir -p /d/a/b/2026 && cd /d/a/b && echo fine > ok.txt && echo final > 2026/report..final.txt && echo copy > 'a b (1).txt'")
    sh("docker", "run", "-d", "--name", PRE + "inside", "--network", NET, "-m", "64m", "busybox:1.36.1", "sh", "-c",
       "mkdir /w && echo inside only > /w/admin && echo our partners > /w/partners && exec httpd -f -p 9000 -h /w")
    sh("docker", "run", "-d", "--name", PRE + "db", "--network", NET, "-m", "300m", "-e", "POSTGRES_USER=shop", "-e", "POSTGRES_PASSWORD=shop", "postgres:17-alpine")
    sh("docker", "run", "-d", "--name", KESTIRO, "--network", NET, "-m", "400m", "-e", "HOME=/data", "-e", "KESTIRO_HOME=/data/kestiro", "-v", os.path.abspath(program) + ":/kestiro:ro",
       "alpine:3.22", "/kestiro", "runtime", "receiver", "--listen", "0.0.0.0:7415", "--plain-http")
    table = "CREATE TABLE items(id INT, name VARCHAR(80), secret VARCHAR(80)); INSERT INTO items VALUES (1,'O''Brien & sons','s1-secret'),(2,'select','s2-secret')"
    for _ in range(60):
        if subprocess.run(["docker", "exec", PRE + "db", "psql", "-h", "127.0.0.1", "-U", "shop", "-c", table], capture_output=True, env={**os.environ}).returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError("the database does not start")
    return table


def maria(table):
    sh("docker", "run", "-d", "--name", PRE + "maria", "--network", NET, "-m", "400m", "-e", "MARIADB_USER=shop", "-e", "MARIADB_PASSWORD=shop", "-e", "MARIADB_DATABASE=shop", "-e", "MARIADB_RANDOM_ROOT_PASSWORD=1", "mariadb:11.4")
    for _ in range(90):
        if subprocess.run(["docker", "exec", PRE + "maria", "mariadb", "-h", "127.0.0.1", "-ushop", "-pshop", "shop", "-e", table], capture_output=True).returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("MariaDB does not start")


def stop():
    for n in sh("docker", "ps", "-aq", "--filter", "name=^" + PRE).split():
        sh("docker", "rm", "-f", "-v", n, check=False)
    sh("docker", "network", "rm", NET, check=False)
    sh("docker", "volume", "rm", PRE + "docs", check=False)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--kestiro", required=True)
    a.add_argument("--out")
    a.add_argument("--keep", action="store_true", help="leave the containers running")
    a.add_argument("--skip-away", action="store_true")
    a.add_argument("--skip-overhead", action="store_true")
    a.add_argument("--only-overhead", action="store_true")
    a.add_argument("--requests", type=int, default=1500, help="how many requests of each kind the overhead is measured with")
    a.add_argument("frameworks", nargs="+", choices=list(APPS))
    o = a.parse_args()
    table = world(o.kestiro)
    proofs, all_ok = [], True
    try:
        if "wordpress" in o.frameworks:
            maria(table)
        for f in o.frameworks:
            p = Proof(f)
            proofs.append(p)
            try:
                p.start() if o.only_overhead else p.run()
                if not o.skip_overhead:
                    p.overhead(o.requests)
            except Exception as e:
                p.failed = True
                print("FAIL %s stopped: %s" % (f, e), flush=True)
        done = [p for p in proofs if not hasattr(p, "failed")]
        if done and not o.skip_away and not o.only_overhead:
            away(done)
        if done and not o.only_overhead:
            kestiro("guard", "kill", "--all")
            begin = time.time()
            for p in done:
                p.stopped("all agents", {"X-Kestiro-Agent-Id": "another"}, begin)
    finally:
        if o.out:
            json.dump([{"framework": p.f, "language": p.lang, "checks": p.results, "overhead": getattr(p, "over", None)} for p in proofs], open(o.out, "w"), indent=1)
        for p in proofs:
            bad = [r for r in p.results if not r["ok"]] or ([{}] if hasattr(p, "failed") else [])
            all_ok = all_ok and not bad
            print("%-10s %d checks, %d failed" % (p.f, len(p.results), len(bad)))
        if not o.keep:
            stop()
    sys.exit(0 if all_ok else 1)


main()
