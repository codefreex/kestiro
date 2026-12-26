#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Proves the live intake of logs and traces with real senders (MON-006).

    python3 sdks/testapps/logs/prove.py ./kestiro

Four senders report to one receiver, each with a key of its own: a Flask shop with the ordinary OpenTelemetry tools over
gRPC, the same over HTTP, an OpenTelemetry collector that reads the access log of nginx, and kestiro runtime logs --follow
on the same file. Needs Docker. Everything it starts is named PROVE_PREFIX..., and it removes all of it.
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PRE = os.environ.get("PROVE_PREFIX", "kestiro-logs-")
K, NET = PRE + "kestiro", PRE + "net"
WANT = {"brute_force": "logs.brute_force", "credential_stuffing": "logs.credential_stuffing", "scraping": "logs.scraping",
        "enumeration": "logs.id_enumeration", "impossible_travel": "logs.impossible_travel"}
failed = 0


def sh(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit("%s: %s" % (" ".join(a[:6]), (r.stdout + r.stderr)[-1500:]))
    return r.stdout


def kestiro(*a):
    return json.loads(sh("docker", "exec", K, "/kestiro", "--no-update", "--json", *a))


def check(what, ok, detail=""):
    global failed
    failed += not ok
    print("%s %s  %s" % ("ok  " if ok else "FAIL", what, detail), flush=True)


def stop():
    for n in sh("docker", "ps", "-aq", "--filter", "name=^" + PRE).split():
        sh("docker", "rm", "-f", "-v", n, check=False)
    sh("docker", "network", "rm", NET, check=False)


def events(source):
    return [e for e in kestiro("runtime", "events", "--limit", "500") if e["detail"].get("log_source") == source]


def round_of(name, source, url, attacks, wait):
    """Ordinary traffic must stay quiet; then every attack must be seen."""
    def send(what):
        sh("docker", "run", "--rm", "--name", PRE + "sender", "--network", NET, "-m", "200m", PRE + "shop", "python", "attack.py", what, url)
    send("ordinary")
    time.sleep(wait)
    quiet = events(source)
    check(name + ": ordinary traffic stays quiet", not quiet, [(e["rule_id"], e.get("client_ip")) for e in quiet])
    for a in attacks:
        begin = time.time()
        send(a)
        sent = time.time()
        while not (got := [e for e in events(source) if e["rule_id"] == WANT[a]]) and time.time() < sent + 20:
            time.sleep(0.5)
        check("%s: %s is seen" % (name, a.replace("_", " ")), bool(got), "%s from %s, %.1f s after the last request" % (got[0]["title"], got[0].get("client_ip"), max(0, time.time() - sent)) if got else sorted({e["rule_id"] for e in events(source)}))
    ev = events(source)
    extra = [(e["rule_id"], e.get("client_ip"), e.get("title")) for e in ev if not (e.get("client_ip") or "198.51.100.").startswith("198.51.100.")]
    check(name + ": nobody else is accused", not extra, extra)


def key(name):
    return kestiro("runtime", "logs", "connect", name)


def main(program):
    stop()
    sh("docker", "network", "create", NET)
    sh("docker", "build", "-q", "-t", PRE + "shop", HERE)
    sh("docker", "run", "-d", "--name", K, "--network", NET, "-m", "400m", "-e", "HOME=/data", "-e", "KESTIRO_HOME=/data/kestiro", "-v", os.path.abspath(program) + ":/kestiro:ro",
       "alpine:3.22", "/kestiro", "runtime", "receiver", "--listen", "0.0.0.0:7415", "--plain-http")
    time.sleep(3)
    five = list(WANT)
    for how, protocol in (("OpenTelemetry over gRPC", "grpc"), ("OpenTelemetry over HTTP", "http/protobuf")):
        name = "shop-" + protocol[:4]
        k = key(name)
        shop = PRE + "shop-" + protocol[:4]
        secret = k.get("key") or k["env"]["KESTIRO_LOG_KEY"]
        sh("docker", "run", "-d", "--name", shop, "--network", NET, "-m", "300m", "-e", "OTEL_EXPORTER_OTLP_ENDPOINT=http://%s:7415" % K, "-e", "OTEL_EXPORTER_OTLP_PROTOCOL=" + protocol,
           "-e", "OTEL_EXPORTER_OTLP_HEADERS=x-kestiro-key=" + secret, "-e", "OTEL_EXPORTER_OTLP_INSECURE=true", "-e", "OTEL_SERVICE_NAME=shop", "-e", "OTEL_BSP_SCHEDULE_DELAY=1000", PRE + "shop")
        time.sleep(6)
        round_of(how, name, "http://%s:8000" % shop, five, 4)
        log = subprocess.run(["docker", "logs", shop], capture_output=True, text=True)
        bad = [l for l in (log.stdout + log.stderr).splitlines() if "Failed to export" in l or "Transient error" in l]
        check(how + ": the exporter reports no trouble", not bad, bad[:2])

    # nginx writes its ordinary access log; a collector and kestiro itself read it.
    k = key("nginx")
    secret = k.get("key") or k["env"]["KESTIRO_LOG_KEY"]
    sh("docker", "volume", "create", PRE + "logs")
    conf = "log_format combined_real '$http_x_forwarded_for - - [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"'; " \
           "server { listen 8000; access_log /logs/access.log combined_real; location = /login { return 401; } location / { return 200 ok; } }"
    sh("docker", "run", "-d", "--name", PRE + "nginx", "--network", NET, "-m", "64m", "-v", PRE + "logs:/logs", "nginx:1.27-alpine", "sh", "-c",
       "echo '%s' > /etc/nginx/conf.d/default.conf && exec nginx -g 'daemon off;'" % conf.replace("'", "'\\''"))
    time.sleep(2)
    collector = {"receivers": {"filelog": {"include": ["/logs/access.log"], "start_at": "beginning"}},
                 "exporters": {"otlphttp": {"endpoint": "http://%s:7415" % K, "headers": {"x-kestiro-key": secret}, "tls": {"insecure": True}}},
                 "service": {"pipelines": {"logs": {"receivers": ["filelog"], "exporters": ["otlphttp"]}}}}
    sh("docker", "run", "-d", "--name", PRE + "collector", "--network", NET, "-m", "300m", "--user", "0", "-v", PRE + "logs:/logs:ro", "otel/opentelemetry-collector-contrib:0.115.1",
       "--config=yaml:" + json.dumps(collector))
    sh("docker", "run", "-d", "--name", PRE + "follow", "--network", NET, "-m", "200m", "-v", PRE + "logs:/logs:ro", "-v", os.path.abspath(program) + ":/kestiro:ro", "-e", "HOME=/data", "-e", "KESTIRO_HOME=/data/kestiro",
       "alpine:3.22", "/kestiro", "--no-update", "--json", "runtime", "logs", "/logs/access.log", "--follow")
    time.sleep(4)
    # A plain access log has no account names or places, so these three.
    round_of("nginx through a collector", "nginx", "http://%snginx:8000" % PRE, ["brute_force", "scraping", "enumeration"], 4)
    time.sleep(3)
    out = sh("docker", "logs", PRE + "follow", check=False)
    for a in ("brute_force", "scraping", "enumeration"):
        check("nginx with --follow: %s is seen" % a.replace("_", " "), WANT[a] in out)
    r = subprocess.run(["docker", "exec", K, "wget", "-qO-", "--post-data=x", "--header=X-Kestiro-Key: wrong", "http://127.0.0.1:7415/v1/lines"], capture_output=True, text=True)
    check("a sender without a key is refused", "401" in r.stderr, r.stderr.strip()[:100])


try:
    main(sys.argv[1])
finally:
    if "--keep" not in sys.argv:
        stop()
        sh("docker", "volume", "rm", PRE + "logs", check=False)
sys.exit(1 if failed else 0)
