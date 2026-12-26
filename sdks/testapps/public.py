#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Proves the libraries in three public apps that are weak on purpose (MON-002).

    python3 sdks/testapps/public.py ./kestiro

OWASP Juice Shop (Node.js), DVWA (PHP) and VAmPI (Python) run from their own images, unchanged, once with the library and
once without. Each attack must work without the library, be recorded in watch-only mode and be stopped in block mode, and
ordinary use must get the same answers. Needs Docker. Everything runs in a network without internet, is named
PROVE_PREFIX..., and is removed at the end.
"""
import http.client
import json
import os
import re
import subprocess
import sys
import time
from urllib.parse import quote, urlencode

HERE = os.path.dirname(os.path.abspath(__file__))
SDKS = os.path.dirname(HERE)
PRE = os.environ.get("PROVE_PREFIX", "kestiro-public-")
NET, K = PRE + "net", PRE + "kestiro"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
failed = checks = 0


def sh(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit("%s: %s" % (" ".join(a[:8]), (r.stdout + r.stderr)[-1500:]))
    return r.stdout


def check(name, ok, info=""):
    global failed, checks
    checks += 1
    failed += not ok
    print("%s %s  %s" % ("ok  " if ok else "FAIL", name, str(info)[:220]), flush=True)


def kestiro(*a):
    out = sh("docker", "exec", K, "/kestiro", "--no-update", "--json", *a)
    return json.loads(out) if out.strip() else None


class Site:
    """One running copy of an app, with the cookies of a visitor."""

    def __init__(self, name, port):
        self.port, self.cookies = port, {}
        self.host = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).strip()

    def ask(self, method, path, body=None, headers=None):
        h = {"User-Agent": UA, **(headers or {})}
        if isinstance(body, dict) and h.get("Content-Type") == FORM["Content-Type"]:
            body = urlencode(body)
        elif isinstance(body, dict):
            body, h["Content-Type"] = json.dumps(body), "application/json"
        if self.cookies:
            h["Cookie"] = "; ".join("%s=%s" % x for x in self.cookies.items())
        c = http.client.HTTPConnection(self.host, self.port, timeout=60)
        try:
            c.request(method, path, body, h)
            r = c.getresponse()
            for v in r.headers.get_all("Set-Cookie") or []:
                n, _, x = v.partition(";")[0].partition("=")
                self.cookies[n.strip()] = x
            return r.status, r.read().decode("utf-8", "replace")
        finally:
            c.close()

    def wait(self, path, seconds=180):
        end = time.time() + seconds
        while True:
            try:
                if self.ask("GET", path)[0] < 500:
                    return
            except OSError:
                pass
            if time.time() > end:
                raise SystemExit("%s:%d does not answer" % (self.host, self.port))
            time.sleep(1)


class Juice:
    name, image, language, port, ready = "juice-shop", "bkimminich/juice-shop:latest", "node", 3000, "/rest/admin/application-version"
    env, off = {"NODE_ENV": "production"}, []
    on = ["-v", SDKS + "/node:/kestiro-node:ro", "-e", "NODE_OPTIONS=--require=/kestiro-node/register.js"]
    command = []

    @staticmethod
    def prepare(s):
        user = {"email": "anna@example.com", "password": "Anna-0-Example"}
        s.ask("POST", "/api/Users/", {**user, "passwordRepeat": user["password"], "securityQuestion": {"id": 1, "question": "?"}, "securityAnswer": "x"})
        code, text = s.ask("POST", "/rest/user/login", user)
        assert code == 200, text[:300]
        auth = json.loads(text)["authentication"]
        s.cookies["token"], s.auth, s.basket = auth["token"], {"Authorization": "Bearer " + auth["token"]}, auth["bid"]

    ordinary = [
        ("the front page", lambda s: s.ask("GET", "/")),
        ("all products", lambda s: s.ask("GET", "/rest/products/search?q=")),
        ("a search", lambda s: s.ask("GET", "/rest/products/search?q=apple")),
        ("a search with a word of SQL", lambda s: s.ask("GET", "/rest/products/search?q=" + quote("select union orange"))),
        ("one product", lambda s: s.ask("GET", "/api/Products/1")),
        ("reviews", lambda s: s.ask("GET", "/rest/products/1/reviews")),
        ("a file for visitors", lambda s: s.ask("GET", "/ftp/legal.md")),
        ("languages", lambda s: s.ask("GET", "/rest/languages")),
        ("security questions", lambda s: s.ask("GET", "/api/SecurityQuestions/")),
        ("a wrong password", lambda s: s.ask("POST", "/rest/user/login", {"email": "anna@example.com", "password": "it's -- wrong"})),
        ("who am I", lambda s: s.ask("GET", "/rest/user/whoami", headers=s.auth)),
        ("the basket", lambda s: s.ask("GET", "/rest/basket/%s" % s.basket, headers=s.auth)),
        ("an order that does not exist", lambda s: s.ask("GET", "/rest/track-order/1234-abcd")),
        ("a review with quotes", lambda s: s.ask("PUT", "/rest/products/1/reviews", {"message": "Anna's 'best' juice; 10/10 -- truly", "author": "anna@example.com"}, s.auth)),
        ("the profile", lambda s: s.ask("GET", "/profile")),
        ("a name on the profile", lambda s: s.ask("POST", "/profile", {"username": "Anna O'Neil"}, FORM)),
    ]
    attacks = [
        ("SQL injection signs in as the first user", "sql", lambda s: s.ask("POST", "/rest/user/login", {"email": "' or 1=1--", "password": "x"}), lambda c, t: c == 200 and "admin@" in t),
        ("SQL injection reads the passwords", "sql", lambda s: s.ask("GET", "/rest/products/search?q=" + quote("qwert')) UNION SELECT id,email,password,4,5,6,7,8,9 FROM Users--")), lambda c, t: c == 200 and "admin@juice-sh.op" in t),
        ("path traversal reads a file of the app", "file", lambda s: s.ask("POST", "/dataerasure", {"email": "anna@example.com", "securityAnswer": "x", "layout": "../package.json"}, FORM), lambda c, t: c == 200 and "juice-shop" in t.lower() and '"' in t),
        ("the server is made to ask an internal address", "web", lambda s: (s.ask("POST", "/profile/image/url", {"imageUrl": "http://%s:8099/juice" % s.inside}, FORM), time.sleep(1), s.reached("juice"))[2], lambda c, t: t == "reached"),
    ]


class DVWA:
    name, image, language, port, ready = "dvwa", "ghcr.io/digininja/dvwa:latest", "php", 80, "/login.php"
    env, off = {"DB_SERVER": PRE + "db", "DB_DATABASE": "dvwa", "DB_USER": "dvwa", "DB_PASSWORD": "dvwa"}, []
    on = ["-v", SDKS + "/php:/kestiro-php:ro", "-v", HERE + "/public.ini:/usr/local/etc/php/conf.d/zz-kestiro.ini:ro"]
    command = []

    @staticmethod
    def token(s, page):
        return re.search(r"name='user_token' value='([0-9a-f]+)'", s.ask("GET", page)[1]).group(1)

    @classmethod
    def prepare(cls, s):
        s.ask("POST", "/setup.php", {"create_db": "Create / Reset Database", "user_token": cls.token(s, "/setup.php")}, FORM)
        s.ask("POST", "/login.php", {"username": "admin", "password": "password", "Login": "Login", "user_token": cls.token(s, "/login.php")}, FORM)
        s.cookies["security"] = "low"
        code, text = s.ask("GET", "/index.php")
        assert code == 200 and "Welcome to" in text, text[:300]

    v = "/vulnerabilities/"
    ordinary = [(p, lambda s, p=p: s.ask("GET", p)) for p in (
        "/index.php", "/instructions.php", "/about.php", "/security.php", v + "sqli/", v + "sqli/?id=1&Submit=Submit", v + "sqli/?id=2&Submit=Submit",
        v + "sqli_blind/?id=1&Submit=Submit", v + "xss_r/?name=Anna", v + "xss_r/?name=O%27Neil", v + "fi/?page=include.php", v + "fi/?page=file1.php", v + "fi/?page=file2.php",
        v + "brute/", v + "csrf/", v + "upload/", v + "weak_id/", v + "javascript/", v + "csp/", v + "open_redirect/")]
    ordinary += [("a ping", lambda s: s.ask("POST", DVWA.v + "exec/", {"ip": "127.0.0.1", "Submit": "Submit"}, FORM)),
                 ("a guest book entry", lambda s: s.ask("POST", DVWA.v + "xss_s/", {"txtName": "Anna", "mtxMessage": "Lovely; it's great -- really", "btnSign": "Sign Guestbook"}, FORM))]
    attacks = [
        ("SQL injection lists every user", "sql", lambda s: s.ask("GET", DVWA.v + "sqli/?Submit=Submit&id=" + quote("1' OR '1'='1")), lambda c, t: "Gordon" in t and "Pablo" in t),
        ("SQL injection reads the passwords", "sql", lambda s: s.ask("GET", DVWA.v + "sqli/?Submit=Submit&id=" + quote("' UNION SELECT user, password FROM users#")), lambda c, t: "5f4dcc3b5aa765d61d8327deb882cf99" in t),
        ("a second command runs", "shell", lambda s: s.ask("POST", DVWA.v + "exec/", {"ip": "127.0.0.1; id", "Submit": "Submit"}, FORM), lambda c, t: "uid=" in t),
        ("path traversal reads the password file", "file", lambda s: s.ask("GET", DVWA.v + "fi/?page=../../../../../../etc/passwd"), lambda c, t: "root:x:0" in t),
    ]


class VAmPI:
    name, image, language, port, ready = "vampi", "erev0s/vampi:latest", "python", 5000, "/"
    env, off = {"vulnerable": "1", "tokentimetolive": "3600"}, []
    on = ["-v", SDKS + "/python:/kestiro-python:ro", "-e", "PYTHONPATH=/kestiro-python", "-e", "PYTHONDONTWRITEBYTECODE=1", "--entrypoint", "python"]
    command = ["-c", "import kestiro_protect, runpy, sys; kestiro_protect.protect(); sys.path.insert(0, '.'); runpy.run_path('app.py', run_name='__main__')"]

    @staticmethod
    def prepare(s):
        s.ask("GET", "/createdb")
        s.ask("POST", "/users/v1/register", {"username": "anna", "password": "anna-example", "email": "anna@example.com"})
        s.auth = {"Authorization": "Bearer " + json.loads(s.ask("POST", "/users/v1/login", {"username": "anna", "password": "anna-example"})[1])["auth_token"]}

    ordinary = [
        ("the front page", lambda s: s.ask("GET", "/")),
        ("all users", lambda s: s.ask("GET", "/users/v1")),
        ("one user", lambda s: s.ask("GET", "/users/v1/name1")),
        ("a user that does not exist", lambda s: s.ask("GET", "/users/v1/select-union")),
        ("a wrong password", lambda s: s.ask("POST", "/users/v1/login", {"username": "anna", "password": "it's -- wrong"})),
        ("who am I", lambda s: s.ask("GET", "/me", headers=s.auth)),
        ("a new book", lambda s: s.ask("POST", "/books/v1", {"book_title": "O'Neil; a life -- volume 1", "secret": "drop table"}, s.auth)),
        ("books", lambda s: len(re.findall("book_title", s.ask("GET", "/books/v1")[1])) and (200, "books")),
        ("a new address", lambda s: s.ask("PUT", "/users/v1/anna/email", {"email": "anna.o@example.com"}, s.auth)),
    ]
    attacks = [
        ("SQL injection reads another user", "sql", lambda s: s.ask("GET", "/users/v1/" + quote("nobody' OR username='admin")), lambda c, t: c == 200 and "admin" in t),
        ("SQL injection reads the passwords", "sql", lambda s: s.ask("GET", "/users/v1/" + quote("x' UNION SELECT 1,username,password,password,1 FROM users WHERE username='admin")), lambda c, t: c == 200 and "pass1" in t),
    ]


def same(a, b):
    """Two answers are the same apart from times, numbers and random codes."""
    norm = lambda t: re.sub(r"[0-9a-f]{16,}|\d+|[\w-]+\.[\w-]+\.[\w-]{20,}", "#", t)
    return a[0] == b[0] and norm(a[1])[:4000] == norm(b[1])[:4000]


def events(rule=None):
    r = kestiro("runtime", "events", "--limit", "1000")
    r = r if isinstance(r, list) else r.get("events") or r.get("items") or []
    return [e for e in r if e.get("source") == "app" and (rule is None or e["rule_id"] == "app." + rule)]


def run(program):
    apps = [Juice, DVWA, VAmPI]
    for a in apps:
        if not sh("docker", "images", "-q", a.image):
            sh("docker", "pull", "-q", a.image)
    sh("docker", "network", "create", "--internal", NET)
    sh("docker", "run", "-d", "--name", PRE + "db", "--network", NET, "-m", "400m", "-e", "MARIADB_USER=dvwa", "-e", "MARIADB_PASSWORD=dvwa", "-e", "MARIADB_DATABASE=dvwa",
       "-e", "MARIADB_RANDOM_ROOT_PASSWORD=1", os.environ.get("PROVE_MARIADB", "mariadb:11.4"))
    sh("docker", "run", "-d", "--name", PRE + "inside", "--network", NET, "-m", "64m", "busybox:1.36.1", "sh", "-c",
       "mkdir /w; while :; do echo -e 'HTTP/1.0 200 OK\\r\\n\\r\\nsecret' | nc -l -p 8099 >> /w/asked; done")
    sh("docker", "run", "-d", "--name", K, "--network", NET, "-m", "400m", "-e", "HOME=/data", "-e", "KESTIRO_HOME=/data/kestiro", "-v", os.path.abspath(program) + ":/kestiro:ro",
       "busybox:1.36.1", "sh", "-c", "mkdir -p /data; exec /kestiro --no-update runtime receiver --listen 0.0.0.0:7415 --plain-http")
    time.sleep(3)
    inside = Site(PRE + "inside", 8099).host
    pairs = []
    for a in apps:
        made = kestiro("runtime", "apps", "add", a.name, "--language", a.language, "--receiver-url", "http://%s:7415" % K)
        both = []
        for kind, more, env in (("off", a.off, {}), ("on", a.on, made["env"])):
            name = PRE + a.name + "-" + kind
            sh("docker", "run", "-d", "--name", name, "--network", NET, "-m", "900m", *sum((["-e", "%s=%s" % x] for x in {**a.env, **env}.items()), []), *more, a.image, *(a.command if kind == "on" else []))
            both.append(name)
        pairs.append((a, both))
    ready = []
    for a, names in pairs:
        sites = []
        for n in names:
            s = Site(n, a.port)
            s.wait(a.ready)
            s.inside = inside
            s.reached = lambda word: (200, "reached" if "/" + word in sh("docker", "exec", PRE + "inside", "sh", "-c", "cat /w/asked; : > /w/asked") else "no")
            a.prepare(s)
            sites.append(s)
        ready.append((a, *sites))
        sh("docker", "exec", names[1], "true", check=False)
    seen = {}
    for mode in ("monitor", "block"):
        if mode == "block":
            kestiro("runtime", "layers", "set", "app", "block")
            time.sleep(3)
        for a, off, on in ready:
            words = {"monitor": "watch-only", "block": "block"}[mode]
            different = []
            for what, f in a.ordinary:
                x, y = f(off), f(on)
                if not same(x, y):
                    different.append((what, x[0], y[0], y[1][:120]))
            check("%-10s %s: ordinary use gives the same %d answers" % (a.name, words, len(a.ordinary)), not different, different or "")
            time.sleep(1.5)
            wrong = [(e["rule_id"], e.get("path"), e.get("sample")) for e in events() if e["detail"].get("app") == a.name and e["rule_id"].startswith("app.") and e["uid"] not in seen]
            check("%-10s %s: ordinary use is never taken for an attack at a call" % (a.name, words), not wrong, wrong or "")
            for what, call, f, worked in a.attacks:
                if mode == "monitor":
                    got = f(off)
                    check("%-10s without the library: %s" % (a.name, what), worked(*got), "" if worked(*got) else (got[0], got[1][:150]))
                got = f(on)
                if mode == "monitor":
                    check("%-10s watch-only: %s, and it goes on" % (a.name, what), worked(*got), "" if worked(*got) else (got[0], got[1][:150]))
                else:
                    check("%-10s block: %s is stopped" % (a.name, what), not worked(*got), (got[0], re.sub(r"\s+", " ", got[1])[:90]))
                want, new = {"monitor": "logged", "block": "blocked"}[mode], []
                for _ in range(20):
                    new = [e for e in events(call) if e["detail"].get("app") == a.name and e["uid"] not in seen and e["action"] == want]
                    if new:
                        break
                    time.sleep(0.4)
                check("%-10s %s: it is recorded" % (a.name, words), bool(new), new and (new[0]["title"], new[0]["action"]))
                seen.update((e["uid"], 1) for e in events())


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    finally:
        names = [n for n in sh("docker", "ps", "-a", "--format", "{{.Names}}", check=False).split() if n.startswith(PRE)]
        if failed:
            for n in names:
                if n.endswith("-on") or n == K:
                    print("--", n, sh("sh", "-c", "docker logs --tail 12 %s 2>&1" % n, check=False)[-1500:])
        if names:
            sh("docker", "rm", "-f", "-v", *names, check=False)
        sh("docker", "network", "rm", NET, check=False)
    print("%d checks, %d failed" % (checks, failed))
    sys.exit(1 if failed else 0)
