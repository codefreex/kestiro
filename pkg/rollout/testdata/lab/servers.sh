#!/bin/bash
# Tests rollouts on plain servers: three containers with a real SSH server.
#   servers.sh <kestiro program> [name prefix]
set -euo pipefail
bin=$(realpath "$1"); p=${2:-kestiro-rollout}; here=$(dirname "$(realpath "$0")")
work=$(mktemp -d); img=$p-ssh; net=$p-net; client=$p-client
fail() { echo "FAIL $*"; exit 1; }
clean() {
  docker rm -fv "$client" "$p-web1" "$p-web2" "$p-web3" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  docker rmi -f "$img" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap clean EXIT
clean; mkdir -p "$work"
cp "$here/app.py" "$work/"
cat > "$work/Dockerfile" <<'D'
FROM debian:12-slim
RUN apt-get update -qq && apt-get install -y -qq openssh-server openssh-client python3-minimal procps curl >/dev/null && mkdir -p /run/sshd
RUN useradd -m -s /bin/sh deploy && install -d -o deploy /srv/shop /srv/shop/releases /srv/shop/releases/v1 && install -d -m 700 -o deploy /home/deploy/.ssh
COPY --chown=deploy app.py /srv/shop/releases/v1/
RUN echo 'v1 fine' > /srv/shop/releases/v1/mode && ln -s releases/v1 /srv/shop/current && chown -hR deploy /srv/shop
RUN printf '#!/bin/sh\npkill -u deploy -f app.py; sleep 0.2\nnohup python3 /srv/shop/current/app.py >/dev/null 2>&1 &\nfor i in 1 2 3 4 5 6 7 8 9 10; do sleep 0.3; curl -s -o /dev/null http://127.0.0.1:8080/ready && break; done; exit 0\n' > /usr/local/bin/restart-shop && chmod +x /usr/local/bin/restart-shop
CMD ["sh", "-c", "su deploy -c restart-shop; exec /usr/sbin/sshd -D -e"]
D
docker build -q -t "$img" "$work" >/dev/null
docker network create "$net" >/dev/null
docker run -d --name "$client" --network "$net" -v "$bin:/bin/kestiro:ro" "$img" sleep infinity >/dev/null
c() { docker exec "$client" "$@"; }
c ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
for i in 1 2 3; do
  docker run -d --name "$p-web$i" --network "$net" --network-alias "web$i" "$img" >/dev/null
  c cat /root/.ssh/id_ed25519.pub | docker exec -i -u deploy "$p-web$i" sh -c 'cat > ~/.ssh/authorized_keys'
done
sleep 2
c sh -c 'ssh-keyscan web1 web2 web3 > /root/.ssh/known_hosts'
release() { c sh -c "rm -rf /new && mkdir -p '/new/a folder' && cp /srv/shop/current/app.py /new/ && echo '$1' > /new/mode && echo \"it's\" > '/new/a folder/x'"; }
roll() { c /bin/kestiro rollout servers --server deploy@web1 --server deploy@web2 --server deploy@web3 --folder /srv/shop --from /new --restart restart-shop --url 'http://{host}:8080' --hold 6s --yes "$@"; }
live() { for i in 1 2 3; do c curl -s -m 3 "http://web$i:8080/ready"; printf ' '; done; }

for bad in errors slow crash; do
  release "$bad $bad"; start=$(date +%s)
  if roll > "$work/out" 2>&1; then cat "$work/out"; fail "$bad went live"; else code=$?; fi
  took=$(($(date +%s) - start))
  [ $code = 1 ] || { cat "$work/out"; fail "$bad: exit code $code"; }
  [ "$(live)" = "v1 v1 v1 " ] || fail "$bad: the servers have $(live)"
  [ $took -lt 120 ] || fail "$bad took $took s"
  ! grep -q '6[67]% of the traffic goes' "$work/out" || fail "$bad reached a second server"
  echo "PASS $bad went back in $took s, only one of three servers ever had it: $(sed -n 's/^  why  *//p' "$work/out")"
done
release "v2 fine"
roll --release v2 > "$work/out" 2>&1 || { cat "$work/out"; fail "the good version did not go live"; }
[ "$(live)" = "v2 v2 v2 " ] || fail "the servers have $(live)"
[ "$(docker exec "$p-web3" cat '/srv/shop/current/a folder/x')" = "it's" ] || fail "files are missing"
grep -E '^[0-9:]+ ' "$work/out"
echo "PASS the good version is on all three servers"
release "v3 fine"
docker stop -t 0 "$p-web2" >/dev/null
if roll --release v3 > "$work/out" 2>&1; then fail "a server that is down did not stop it"; fi
[ "$(c curl -s http://web1:8080/)" = v2 ] || fail "something changed although a server was down"
echo "PASS nothing changes when a server cannot be reached: $(tail -1 "$work/out")"
docker start "$p-web2" >/dev/null; sleep 3
c /bin/kestiro rollout undo --yes > "$work/out" 2>&1 || { cat "$work/out"; fail undo; }
[ "$(live)" = "v1 v1 v1 " ] || fail "undo: the servers have $(live)"
echo "PASS undo made the old release live again on all servers"
echo "$(docker exec "$p-web1" sh -c '/usr/sbin/sshd -V 2>&1 | head -1')"
