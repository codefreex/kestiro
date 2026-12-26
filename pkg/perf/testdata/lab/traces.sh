#!/bin/bash
# Finds a slower operation in the traces of a real Jaeger and a real Zipkin.
#   traces.sh <kestiro program> [name prefix]
set -euo pipefail
bin=$(realpath "$1"); p=${2:-kestiro-perf}
clean() { docker rm -fv "$p-jaeger" "$p-zipkin" >/dev/null 2>&1 || true; }
trap clean EXIT
clean
docker run -d --name "$p-jaeger" -m 512m -p 127.0.0.1:7794:16686 -p 127.0.0.1:7795:4318 jaegertracing/jaeger:2.13.0 >/dev/null
docker run -d --name "$p-zipkin" -m 768m -p 127.0.0.1:7796:9411 openzipkin/zipkin-slim:3.5 >/dev/null
for u in 7794/api/services 7796/health; do
  for _ in $(seq 60); do curl -fs -o /dev/null -m 3 "http://127.0.0.1:$u" && break; sleep 1; done
done
# 300 requests before and after the change, over two hours. "GET /cart" takes
# 20% longer after it, "GET /items" stays the same.
changed=$(python3 - <<'P'
import json, os, random, time, urllib.request
random.seed(7)
def post(url, body):
    urllib.request.urlopen(urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=20).read()
at = time.time() - 3600
otlp, zipkin = [], []
for i in range(600):
    after = i >= 300
    start = at + (i - 300) * 11 + (3 if after else -3)
    for name, ms in (("GET /cart", 50 * (1.2 if after else 1)), ("GET /items", 30)):
        took = ms * random.lognormvariate(0, 0.12) / 1000
        t, s = os.urandom(16).hex(), os.urandom(8).hex()
        otlp.append({"traceId": t, "spanId": s, "name": name, "kind": 2, "startTimeUnixNano": str(int(start * 1e9)), "endTimeUnixNano": str(int((start + took) * 1e9))})
        zipkin.append({"traceId": t, "id": s, "name": name, "kind": "SERVER", "timestamp": int(start * 1e6), "duration": int(took * 1e6), "localEndpoint": {"serviceName": "shop"}})
for i in range(0, len(otlp), 100):
    post("http://127.0.0.1:7795/v1/traces", {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "shop"}}]}, "scopeSpans": [{"spans": otlp[i:i + 100]}]}]})
    post("http://127.0.0.1:7796/api/v2/spans", zipkin[i:i + 100])
print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at)))
P
)
sleep 5
export KESTIRO_HOME; KESTIRO_HOME=$(mktemp -d)
bad=0
for x in jaeger:7794 zipkin:7796; do
  code=0; out=$("$bin" perf traces "http://127.0.0.1:${x#*:}" --service shop --changed-at "$changed" --window 1h 2>&1) || code=$?
  echo "$out" | sed 's/^/  /'
  if [ $code = 1 ] && grep -qi 'cart.*slower' <<<"$out" && ! grep -qi 'items.*slower' <<<"$out"; then echo "PASS ${x%:*} finds the operation that became 20% slower, and only that one"; else echo "FAIL ${x%:*}: exit $code"; bad=1; fi
done
# The same version against itself: an hour in which nothing changed.
code=0; mid=$(date -u -d "$changed - 30 minutes" +%Y-%m-%dT%H:%M:%SZ)
"$bin" perf traces http://127.0.0.1:7794 --service shop --changed-at "$mid" --window 28m || code=$?
[ $code = 0 ] && echo "PASS no change, no report" || { echo "FAIL a time without a change: exit $code"; bad=1; }
rm -rf "$KESTIRO_HOME"; exit $bad
