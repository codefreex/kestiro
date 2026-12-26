#!/bin/bash
# Tests rollouts on a real Kubernetes (k3s in one container).
#   k3s.sh <kestiro program> [name prefix]
# A good version goes live in steps; versions that fail, are slow, crash or
# have no image go back within two minutes, and the service never stops.
set -euo pipefail
bin=$(realpath "$1"); p=${2:-kestiro-rollout}; here=$(dirname "$(realpath "$0")")
node=$p-k3s; work=$(mktemp -d); img=$p-app
fail() { echo "FAIL $*"; k get pods -A -o wide || true; exit 1; }
k() { docker exec -i "$node" kubectl "$@"; }
clean() {
  docker rm -fv "$node" >/dev/null 2>&1 || true
  docker images -q "$img" | sort -u | xargs -r docker rmi -f >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap clean EXIT
clean; mkdir -p "$work"

docker run -d --privileged --name "$node" --hostname node -m 2600m --tmpfs /run --tmpfs /var/run rancher/k3s:v1.33.5-k3s1 server \
  --disable traefik --disable metrics-server --kube-proxy-arg=conntrack-max-per-core=0 --kube-proxy-arg=conntrack-min=0 >/dev/null
i=1
for mode in fine fine2 errors slow crash; do
  cp "$here/app.py" "$work/"; echo "v$i ${mode%2}" > "$work/mode"
  printf 'FROM python:3.12-alpine\nCOPY app.py mode /app/\nUSER 1000\nCMD ["python3", "/app/app.py"]\n' > "$work/Dockerfile"
  docker build -q -t "$img:$mode" "$work" >/dev/null; i=$((i+1))
done
until k get nodes 2>/dev/null | grep -q ' Ready'; do sleep 1; done
docker save "$img:fine" "$img:fine2" "$img:errors" "$img:slow" "$img:crash" | docker exec -i "$node" ctr -n k8s.io images import - >/dev/null
docker cp "$bin" "$node:/bin/kestiro" >/dev/null

k create namespace shop >/dev/null
k apply -f - >/dev/null <<Y
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop, labels: {app: web}}
spec:
  replicas: 3
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: docker.io/library/$img:fine
        imagePullPolicy: IfNotPresent
        ports: [{name: http, containerPort: 8080}]
        readinessProbe: {httpGet: {path: /ready, port: http}, periodSeconds: 1}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: shop}
spec: {selector: {app: web}, ports: [{port: 80, targetPort: http}]}
Y
k -n shop rollout status deployment/web --timeout=180s >/dev/null
# A client inside the cluster asks all the time and counts what fails.
k -n shop apply -f - >/dev/null <<Y
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: shop}
spec:
  containers:
  - name: c
    image: docker.io/library/$img:fine
    imagePullPolicy: IfNotPresent
    command: [sh, -c, 'while :; do wget -q -T 3 -O - http://web/ >> /tmp/log 2>/dev/null || printf "x" >> /tmp/log; echo >> /tmp/log; sleep 0.05; done']
Y
k -n shop wait --for=condition=Ready pod/client --timeout=60s >/dev/null
log() { k -n shop exec client -- sh -c "$1"; }

roll() { docker exec -e KESTIRO_HOME=/root/kestiro -e KUBECONFIG=/etc/rancher/k3s/k3s.yaml "$node" /bin/kestiro rollout kubernetes web --namespace shop --image "docker.io/library/$img:$1" --hold 12s --yes "${@:2}"; }
image() { k -n shop get deployment web -o jsonpath='{.spec.template.spec.containers[0].image}'; }
settled() {
  [ "$(image)" = "docker.io/library/$img:$1" ] || fail "$2: the deployment has $(image)"
  for _ in $(seq 60); do
    [ "$(k -n shop get pods -l app=web --no-headers | wc -l)" = 3 ] && ! k -n shop get deployment web-kestiro-new >/dev/null 2>&1 && break; sleep 1
  done
  [ "$(k -n shop get pods -l app=web --no-headers | grep -c ' 1/1 .*Running')" = 3 ] || fail "$2: not three pods"
  ! k -n shop get deployment web-kestiro-new >/dev/null 2>&1 || fail "$2: the extra deployment is still there"
}

for bad in errors slow crash missing; do
  log ': > /tmp/log'
  start=$(date +%s)
  if roll "$bad" --path / > "$work/out" 2>&1; then cat "$work/out"; fail "$bad went live"; else code=$?; fi
  took=$(($(date +%s) - start))
  [ $code = 1 ] || { cat "$work/out"; fail "$bad: exit code $code"; }
  settled fine "$bad"
  [ $took -lt 120 ] || fail "$bad took $took s"
  echo "PASS $bad went back in $took s: $(sed -n 's/^  why  *//p' "$work/out")"
done
log ': > /tmp/log'
roll fine2 > "$work/out" 2>&1 || { cat "$work/out"; fail "the good version did not go live"; }
grep -E '^[0-9:]+ ' "$work/out"
settled fine2 good
lost=$(log 'grep -c x /tmp/log || true'); all=$(log 'wc -l < /tmp/log')
[ "$lost" = 0 ] || fail "$lost of $all requests of the client failed during the good rollout"
echo "PASS the good version went live in steps; none of $all requests of a client in the cluster failed"
docker exec -e KESTIRO_HOME=/root/kestiro -e KUBECONFIG=/etc/rancher/k3s/k3s.yaml "$node" /bin/kestiro rollout undo --yes > "$work/out" 2>&1 || { cat "$work/out"; fail undo; }
settled fine undo
echo "PASS undo made the old version live again"
docker exec -e KESTIRO_HOME=/root/kestiro "$node" /bin/kestiro rollout list
echo "kubernetes $(k version -o json | sed -n 's/.*"gitVersion": "\(.*\)".*/\1/p' | tail -1)"
