#!/usr/bin/env bash
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Installs a finished release in clean Linux containers, the way people do,
# and runs it (CLI-001, CLI-002). Needs Docker and an amd64 or arm64 Linux
# computer. The release must have been made with
#   -download-base http://127.0.0.1:7641/assets
#
#   packaging/test/linux.sh <release folder> [check ...]
#
# Checks: script tamper deb rpm apk aur homebrew npm docker uninstall
set -euo pipefail
rel="$(cd "$1" && pwd)"; shift
prefix="${KESTIRO_TEST_PREFIX:-kb-w1-release}"
port=7641 npmport=7642 regport=7643
version="$(sed -n 's/.*"version": "\(.*\)".*/\1/p' "$rel/release.json" | head -1)"
key="$(sed -n 's/.*"public_key": "\(.*\)".*/\1/p' "$rel/release.json")"
case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) echo "unknown computer"; exit 2 ;; esac
work="$(mktemp -d "${KESTIRO_TEST_WORK:-/tmp}/kestiro-install.XXXXXX")"
pass=0 fail=0 failed=""
cleanup() {
  docker rm -f "$prefix-files" "$prefix-verdaccio" "$prefix-registry" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); failed="$failed $1"; echo "  FAIL  $1"; }
# run NAME IMAGE SCRIPT: runs SCRIPT in a fresh container. The release is
# only reachable over HTTP, as in real life.
run() {
  local name="$1" image="$2" script="$3" log="$work/$1.log"
  if docker run --rm --name "$prefix-$name" --network host -m 1500m -e KEY="$key" -e VERSION="$version" -e BASE="http://127.0.0.1:$port/assets" -e ARCH="$arch" "$image" sh -ec "$script" >"$log" 2>&1; then
    ok "$name ($image)"; tail -n 2 "$log" | sed 's/^/          /'
  else bad "$name ($image)"; tail -n 25 "$log" | sed 's/^/        | /'; fi
}
serve() { docker run -d --name "$prefix-files" --network host -v "$1:/srv:ro" -w /srv python:3.12-slim python -m http.server -b 127.0.0.1 "$port" >/dev/null; sleep 2; }

smoke='kestiro version --json | tee /tmp/v; grep -q "\"version\": *\"$VERSION\"" /tmp/v; mkdir -p /tmp/p && printf "import hashlib\nhashlib.md5(b\"x\")\npassword = \"hunter2-Example-9f8e7d\"\n" > /tmp/p/a.py; cd /tmp/p; kestiro scan . --json > /tmp/scan.json || [ $? -eq 1 ]; grep -q "\"findings\"" /tmp/scan.json; echo "installed $(command -v kestiro) and scanned"'

want=" ${*:-script tamper deb rpm apk aur homebrew npm docker uninstall} "
has() { case "$want" in *" $1 "*) return 0 ;; esac; return 1; }
docker rm -f "$prefix-files" >/dev/null 2>&1 || true
serve "$rel"

if has script; then
  s='sh /tmp/i.sh; export PATH="$HOME/.local/bin:$PATH"; '"$smoke"
  get='curl -fsSL "$BASE/install.sh" -o /tmp/i.sh; export KESTIRO_VERSION=$VERSION KESTIRO_INSTALL_BASE_URL=$BASE KESTIRO_INSTALL_PUBLIC_KEY=$KEY; '
  run script-debian debian:12-slim 'apt-get update -qq; apt-get install -yqq curl openssl ca-certificates >/dev/null; '"$get$s"
  run script-ubuntu ubuntu:24.04 'apt-get update -qq; apt-get install -yqq curl openssl ca-certificates >/dev/null; '"$get$s"
  run script-fedora fedora:42 'command -v openssl >/dev/null || dnf -q -y install openssl; '"$get$s"
  # Without openssl the installer checks the signature with Perl, as on macOS.
  run script-perl buildpack-deps:bookworm 'rm -f "$(command -v openssl)"; perl -MMath::BigInt -e 1; '"$get$s"
  run script-alpine alpine:3.22 'apk add -q curl openssl; '"$get$s"
fi

if has tamper; then
  # Each folder is a copy of the release with one thing wrong. Nothing may be
  # installed from any of them.
  docker rm -f "$prefix-files" >/dev/null
  a="kestiro_${version}_linux_$arch.tar.gz"
  for t in archive list signature nosignature otherkey; do
    mkdir -p "$work/bad/$t"
    cp "$rel/assets/install.sh" "$rel/assets/checksums.txt" "$rel/assets/checksums.txt.sig" "$rel/assets/$a" "$work/bad/$t/"
  done
  printf x >> "$work/bad/archive/$a"
  printf x >> "$work/bad/list/$a"; h="$(sha256sum "$work/bad/list/$a" | cut -d' ' -f1)"; sed -i "s/^[0-9a-f]*  $a\$/$h  $a/" "$work/bad/list/checksums.txt"
  printf 'AAAA' > "$work/bad/signature/checksums.txt.sig"
  rm "$work/bad/nosignature/checksums.txt.sig"
  sed -i "s#$key#$(head -c 32 /dev/urandom | base64)#" "$work/bad/otherkey/install.sh"
  chmod -R a+rX "$work"
  serve "$work/bad"
  run tamper-perl buildpack-deps:bookworm 'rm -f "$(command -v openssl)"; for t in list signature otherkey; do B="http://127.0.0.1:7641/$t"; curl -fsSL "$B/install.sh" -o /tmp/i.sh; k="$KEY"; [ $t != otherkey ] || k=""
      if env KESTIRO_VERSION=$VERSION KESTIRO_INSTALL_BASE_URL=$B KESTIRO_INSTALL_PUBLIC_KEY=$k sh /tmp/i.sh 2>/tmp/e; then echo "$t was installed"; exit 1; fi; grep "does not match" /tmp/e; done; echo refused'
  for t in archive list signature nosignature otherkey; do
    k='KESTIRO_INSTALL_PUBLIC_KEY=$KEY'; [ "$t" != otherkey ] || k='X=1' # the key built into the script
    run "tamper-$t" debian:12-slim 'apt-get update -qq; apt-get install -yqq curl openssl >/dev/null; B="http://127.0.0.1:7641/'"$t"'"; curl -fsSL "$B/install.sh" -o /tmp/i.sh
      if env KESTIRO_VERSION=$VERSION KESTIRO_INSTALL_BASE_URL=$B '"$k"' sh /tmp/i.sh; then echo "it was installed"; exit 1; fi
      if find / -name "kestiro*" -path "*bin*" -type f 2>/dev/null | grep .; then echo "a program was left behind"; exit 1; fi; echo refused'
  done
  docker rm -f "$prefix-files" >/dev/null; serve "$rel"
fi

if has deb; then
  run deb debian:12-slim 'apt-get update -qq; apt-get install -yqq curl >/dev/null; curl -fsSLo /tmp/k.deb "$BASE/kestiro_${VERSION}_linux_$ARCH.deb"; apt-get install -yqq /tmp/k.deb >/dev/null; '"$smoke"'; cd /; test -f /usr/share/doc/kestiro/copyright; kestiro update --check --json | tee /tmp/u || true; apt-get remove -yqq kestiro >/dev/null; if [ -e /usr/bin/kestiro ]; then exit 1; fi; echo removed'
fi
if has rpm; then
  run rpm fedora:42 'curl -fsSLo /tmp/k.rpm "$BASE/kestiro_${VERSION}_linux_$ARCH.rpm"; dnf -q -y install --nogpgcheck /tmp/k.rpm; '"$smoke"'; cd /; dnf -q -y remove kestiro; if [ -e /usr/bin/kestiro ]; then exit 1; fi; echo removed'
fi
if has apk; then
  run apk alpine:3.22 'wget -qO /tmp/k.apk "$BASE/kestiro_${VERSION}_linux_$ARCH.apk"; apk add -q --allow-untrusted /tmp/k.apk; '"$smoke"'; cd /; apk del -q kestiro; if [ -e /usr/bin/kestiro ]; then exit 1; fi; echo removed'
fi
if has aur; then
  if [ "$arch" = amd64 ]; then
    chmod -R a+rX "$rel/channels"
    run aur archlinux:base-devel 'useradd -m b; mkdir /tmp/a; cd /tmp/a; curl -fsSLO "http://127.0.0.1:7641/channels/aur/PKGBUILD"; curl -fsSLO "http://127.0.0.1:7641/channels/aur/.SRCINFO"; chown -R b .; pacman -Sy --noconfirm >/dev/null 2>&1; runuser -u b -- makepkg --nodeps; runuser -u b -- makepkg --printsrcinfo | diff - .SRCINFO; pacman -U --noconfirm ./*.pkg.tar.* >/dev/null; '"$smoke"'; kst version >/dev/null'
  fi
fi
if has homebrew; then
  run homebrew homebrew/brew:latest 'export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_INSTALL_CLEANUP=1; brew tap-new --no-git codefreex/tap >/dev/null; curl -fsSLo "$(brew --repository)/Library/Taps/codefreex/homebrew-tap/Formula/kestiro.rb" "http://127.0.0.1:7641/channels/homebrew/Formula/kestiro.rb"; brew trust codefreex/tap >/dev/null 2>&1 || true; brew install codefreex/tap/kestiro; brew test codefreex/tap/kestiro; '"$smoke"'; brew style codefreex/tap/kestiro; brew uninstall kestiro'
fi
if has npm; then
  cat > "$work/verdaccio.yaml" <<YAML
storage: /tmp/storage
max_body_size: 100mb
auth: { htpasswd: { file: /tmp/htpasswd } }
uplinks: {}
packages: { '**': { access: \$all, publish: \$all, unpublish: \$all } }
log: { type: stdout, format: pretty, level: warn }
YAML
  chmod -R a+rX "$work"
  docker rm -f "$prefix-verdaccio" >/dev/null 2>&1 || true
  docker run -d --name "$prefix-verdaccio" -p "127.0.0.1:$npmport:4873" -v "$work/verdaccio.yaml:/verdaccio/conf/config.yaml:ro" verdaccio/verdaccio:6 >/dev/null 2>&1
  for _ in $(seq 30); do curl -fs "http://127.0.0.1:$npmport/-/ping" >/dev/null && break; sleep 1; done
  docker run --rm --network host -v "$rel/npm:/npm:ro" node:22-slim sh -ec 'npm config set registry http://127.0.0.1:'$npmport'; npm config set //127.0.0.1:'$npmport'/:_authToken local-test; for f in $(ls /npm/kestiro-cli-*.tgz) /npm/kestiro-'"$version"'.tgz; do npm publish --access public "$f" >/dev/null; done' >"$work/publish.log" 2>&1 || { bad npm-publish; tail -20 "$work/publish.log"; }
  # The launcher checks the program against the signed list with the built-in
  # key; a trial release tells it which key signed it.
  run npm node:22-slim 'npm config set registry http://127.0.0.1:'$npmport'; npm install -g --ignore-scripts kestiro 2>&1 | tail -2; '"$smoke"'; cd /; npx --yes kestiro version'
  run npm-tamper node:22-slim 'npm config set registry http://127.0.0.1:'$npmport'; npm install -g --ignore-scripts kestiro >/dev/null 2>&1; b=$(find / -path "*cli-linux-*/bin/kestiro" -type f 2>/dev/null | head -1); test -n "$b"; printf x >> "$b"; if kestiro version; then echo "a changed program was started"; exit 1; fi; echo refused'
  run npm-alpine node:22-alpine 'npm config set registry http://127.0.0.1:'$npmport'; npm install -g --ignore-scripts kestiro >/dev/null 2>&1; '"$smoke"
fi
if has docker; then
  docker rm -f "$prefix-registry" >/dev/null 2>&1 || true
  docker run -d --name "$prefix-registry" -p "127.0.0.1:$regport:5000" registry:2 >/dev/null 2>&1; sleep 2
  img="127.0.0.1:$regport/$prefix-cli:$version"
  if docker buildx build -q --platform linux/amd64,linux/arm64 -t "$img" --push "$rel/docker" >"$work/docker.log" 2>&1; then
    docker buildx imagetools inspect "$img" | grep Platform | grep -v unknown | sed 's/^/          /'
    docker pull -q "$img" >/dev/null
    mkdir -p "$work/src"; printf 'import hashlib\nhashlib.md5(b"x")\n' > "$work/src/a.py"; chmod -R a+rX "$work"
    u="$(docker inspect -f '{{.Config.User}}' "$img")"
    if [ "$u" = 65532:65532 ] && docker run --rm --read-only --tmpfs /tmp --tmpfs /home/kestiro:uid=65532 --network none --cap-drop ALL --security-opt no-new-privileges -v "$work/src:/work:ro" "$img" scan /work --json --offline > "$work/docker-scan.json" 2>"$work/docker.log" || [ $? -eq 1 ] && grep -q '"findings"' "$work/docker-scan.json"; then ok "docker (amd64 and arm64, user $u, read-only, no network)"; else bad docker; tail "$work/docker.log"; fi
    docker rmi "$img" >/dev/null 2>&1 || true
  else bad docker-build; tail -20 "$work/docker.log"; fi
fi
if has uninstall; then
  run uninstall debian:12-slim 'apt-get update -qq; apt-get install -yqq curl openssl >/dev/null; curl -fsSL "$BASE/install.sh" -o /tmp/i.sh; KESTIRO_VERSION=$VERSION KESTIRO_INSTALL_BASE_URL=$BASE KESTIRO_INSTALL_PUBLIC_KEY=$KEY sh /tmp/i.sh >/dev/null; export PATH="$HOME/.local/bin:$PATH"; mkdir -p /tmp/p; cd /tmp/p; printf "x=1\n" > a.py; kestiro scan . >/dev/null || true; test -d ~/.kestiro; kestiro uninstall --yes; test -d ~/.kestiro; if [ -e ~/.local/bin/kestiro ]; then echo "the program is still there"; exit 1; fi
    KESTIRO_VERSION=$VERSION KESTIRO_INSTALL_BASE_URL=$BASE KESTIRO_INSTALL_PUBLIC_KEY=$KEY sh /tmp/i.sh >/dev/null; kestiro uninstall --yes --delete-data --json; if [ -e ~/.kestiro ] || [ -e ~/.local/bin/kestiro ]; then ls -la ~/.kestiro ~/.local/bin; exit 1; fi; echo "all gone"'
fi

echo
echo "$pass passed, $fail failed$( [ -z "$failed" ] || printf ':%s' "$failed")"
[ "$fail" = 0 ]
