#!/bin/sh
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Installs one pinned Kestiro release for the GitHub Action.
#
# It downloads kestiro_<version>_<os>_<arch>.tar.gz (.zip on Windows),
# checksums.txt and checksums.txt.sig from the release. It checks that
# checksums.txt is signed with Kestiro's release key (Ed25519, OpenSSL 3), the
# same way as the normal install script, and installs the binary only when the
# archive's SHA-256 matches its line in that signed file. Any failed check
# stops the install and nothing is installed. The signature check cannot be
# turned off.
#
# Settings (environment variables; action.yml maps its inputs to these):
#   KESTIRO_VERSION           release to install, e.g. 0.1.0 (required; "latest" is refused)
#   KESTIRO_RELEASE_BASE_URL  release folder to download from (mirrors; https, or http to localhost)
#   KESTIRO_PUBLIC_KEY        release public key to trust instead of the built-in one, for a
#                             release you signed yourself (base64 Ed25519; empty: the built-in one)
#   KESTIRO_INSTALL_DIR       where to put the binary (default: $RUNNER_TEMP/kestiro-bin)
#   KESTIRO_OPENSSL           openssl binary (default: openssl)
#   GITHUB_OUTPUT, GITHUB_PATH  set by GitHub; the binary path is written to output "kestiro"

set -eu

RELEASE_PUBLIC_KEY="gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4="
REPO_URL="https://github.com/codefreex/kestiro/releases"

say() { printf '%s\n' "$*" >&2; }
fail() {
  printf '::error title=Kestiro install::%s\n' "$*" >&2
  exit 1
}

# ---- settings --------------------------------------------------------------
version="${KESTIRO_VERSION:-}"
version="${version#v}"
case "$version" in
  '' | latest) fail "set the version input to a Kestiro release, for example 0.1.0. \"latest\" is not accepted, so every run installs the same checked build." ;;
  *[!0-9A-Za-z.+-]*) fail "version \"$version\" is not a valid release version" ;;
esac

base="${KESTIRO_RELEASE_BASE_URL:-$REPO_URL/download/v$version}"
base="${base%/}"
case "$base" in
  https://*) proto='=https' ;;
  http://127.0.0.1:* | http://127.0.0.1/* | http://localhost:* | http://localhost/*) proto='=http' ;;
  *) fail "the release address must use https" ;;
esac

pubkey="${KESTIRO_PUBLIC_KEY:-$RELEASE_PUBLIC_KEY}"
case "$pubkey" in
  *[!A-Za-z0-9+/=]*) fail "the public key is not valid base64" ;;
esac
[ "${#pubkey}" -eq 44 ] || fail "the public key is not a 32-byte Ed25519 key (44 base64 characters)"
if [ "$pubkey" != "$RELEASE_PUBLIC_KEY" ]; then
  printf '::warning title=Kestiro install::%s\n' "The release is checked with the key you gave in public-key instead of Kestiro's release key." >&2
fi

install_dir="${KESTIRO_INSTALL_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/kestiro-bin}"
openssl_bin="${KESTIRO_OPENSSL:-openssl}"

# ---- platform ---------------------------------------------------------------
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW* | MSYS* | CYGWIN*) os=windows ;;
  *) fail "unsupported system $(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "unsupported processor $(uname -m); Kestiro ships amd64 and arm64 builds" ;;
esac
# Git Bash on an ARM computer can be an x64 program that Windows emulates. It
# then names the emulated processor, so ask for the real one.
if [ "$os" = "windows" ] && [ "$arch" = "amd64" ]; then
  case "$(uname -s)" in
    *-ARM64*) arch=arm64 ;;
    *)
      if MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' reg query 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' /v PROCESSOR_ARCHITECTURE 2>/dev/null | grep -qi 'ARM64'; then
        arch=arm64
      fi
      ;;
  esac
fi
if [ "$os" = "windows" ]; then
  ext=zip
  bin=kestiro.exe
else
  ext=tar.gz
  bin=kestiro
fi
archive="kestiro_${version}_${os}_${arch}.${ext}"

# ---- tools ------------------------------------------------------------------
# Prefer a curl that understands this shell's paths. Git Bash keeps curl in
# /mingw64/bin; Windows also ships curl.exe, which can fail to write Git paths.
curl_bin=""
for c in /mingw64/bin/curl /usr/bin/curl /bin/curl; do
  if [ -x "$c" ]; then
    curl_bin="$c"
    break
  fi
done
if [ -z "$curl_bin" ] && command -v curl >/dev/null 2>&1; then
  curl_bin="curl"
fi
if [ -n "$curl_bin" ]; then
  fetch() {
    dest="$2"
    out="$dest"
    case "$curl_bin" in
      *system32*|*System32*|*SYSTEM32*)
        if command -v cygpath >/dev/null 2>&1; then
          out="$(cygpath -w "$dest")"
        fi
        ;;
    esac
    n=0
    while [ "$n" -lt 3 ]; do
      if "$curl_bin" -fsSL --proto "$proto" --proto-redir '=https' --retry 3 -o "$out" "$1" && [ -f "$dest" ]; then
        return 0
      fi
      n=$((n + 1))
    done
    return 1
  }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1" && [ -f "$2" ]; }
else
  fail "curl or wget is needed"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
elif command -v "$openssl_bin" >/dev/null 2>&1; then
  sha256() { "$openssl_bin" dgst -sha256 -r "$1" | cut -d ' ' -f 1; }
else
  fail "sha256sum, shasum or openssl is needed to check the download"
fi

if [ "$os" = "darwin" ] && [ -z "${KESTIRO_OPENSSL:-}" ]; then
  # macOS ships LibreSSL, which cannot check this signature. Use Homebrew's.
  for o in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    if [ -x "$o" ]; then
      openssl_bin="$o"
      break
    fi
  done
fi
command -v "$openssl_bin" >/dev/null 2>&1 || fail "openssl is needed to check the release signature"

# GNU mktemp needs XXXXXX. BSD mktemp -t accepts a prefix. Git Bash on
# Windows maps /tmp in a way later redirects sometimes cannot write, so
# TMPDIR, TMP and TEMP come first when they are set.
kestiro_tmpdir() {
  unix_temp() {
    if command -v cygpath >/dev/null 2>&1; then
      cygpath -u "$1" 2>/dev/null || printf '%s' "$1"
    else
      printf '%s' "$1"
    fi
  }
  base="${TMPDIR:-}"
  if [ -z "$base" ] && [ -n "${TMP:-}" ]; then
    base="$(unix_temp "$TMP")"
  fi
  if [ -z "$base" ] && [ -n "${TEMP:-}" ]; then
    base="$(unix_temp "$TEMP")"
  fi
  if [ -n "$base" ]; then
    mkdir -p "$base" || return 1
    if d="$(mktemp -d "$base/kestiro.XXXXXX" 2>/dev/null)"; then
      printf '%s\n' "$d"
      return 0
    fi
  fi
  if d="$(mktemp -d 2>/dev/null)"; then
    printf '%s\n' "$d"
    return 0
  fi
  if d="$(mktemp -d -t kestiro.XXXXXX 2>/dev/null)"; then
    printf '%s\n' "$d"
    return 0
  fi
  mkdir -p /tmp || return 1
  mktemp -d /tmp/kestiro.XXXXXX
}
tmp="$(kestiro_tmpdir)" || fail "cannot create a temporary folder"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- signed checksums -------------------------------------------------------
say "Downloading Kestiro $version release information from $base"
fetch "$base/checksums.txt" "$tmp/checksums.txt" || fail "could not download checksums.txt"

fetch "$base/checksums.txt.sig" "$tmp/checksums.txt.sig" || fail "could not download checksums.txt.sig"
# An Ed25519 public key in SubjectPublicKeyInfo form is a fixed 12-byte
# header (base64 MCowBQYDK2VwAyEA) followed by the 32 key bytes.
{
  echo "-----BEGIN PUBLIC KEY-----"
  echo "MCowBQYDK2VwAyEA$pubkey"
  echo "-----END PUBLIC KEY-----"
} >"$tmp/release.pem"
tr -d ' \r\n' <"$tmp/checksums.txt.sig" >"$tmp/sig.b64"
"$openssl_bin" base64 -d -A -in "$tmp/sig.b64" -out "$tmp/sig.bin" 2>/dev/null || fail "the release signature is not valid base64"
signed() {
  "$openssl_bin" pkeyutl -verify -pubin -inkey "$tmp/release.pem" -rawin \
    -in "$1" -sigfile "$tmp/sig.bin" >/dev/null 2>"$tmp/openssl.err"
}
if ! signed "$tmp/checksums.txt"; then
  if grep -qi -e "unknown option" -e "rawin" -e "not supported" -e "algorithm" "$tmp/openssl.err"; then
    fail "this openssl cannot check Ed25519 signatures (OpenSSL 3.0 or newer is needed)"
  fi
  fail "the release signature does not match the public key. Nothing was installed."
fi
# A program that says yes to everything checks nothing: a changed list must fail.
{ cat "$tmp/checksums.txt" && echo changed; } >"$tmp/changed.txt"
if signed "$tmp/changed.txt"; then
  fail "$openssl_bin accepts a wrong signature, so the release was not checked. Nothing was installed."
fi
say "Release signature checked."

# ---- archive ----------------------------------------------------------------
archive_re="$(printf '%s' "$archive" | sed 's/[.+]/\\&/g')"
matches="$(grep -E "^[0-9a-f]{64}  \\*?${archive_re}\$" "$tmp/checksums.txt" || true)"
[ -n "$matches" ] || fail "checksums.txt has no entry for $archive (no build for $os/$arch in release $version)"
[ "$(printf '%s\n' "$matches" | wc -l | tr -d ' ')" -eq 1 ] || fail "checksums.txt lists $archive more than once"
want="${matches%% *}"

say "Downloading $archive"
fetch "$base/$archive" "$tmp/$archive" || fail "could not download $archive"
got="$(sha256 "$tmp/$archive")"
[ "$got" = "$want" ] || fail "the downloaded archive does not match checksums.txt. Nothing was installed."
say "Checksum checked."

mkdir -p "$tmp/x"
if [ "$ext" = "zip" ]; then
  zip="$tmp/$archive"
  dest="$tmp/x"
  # Native Windows unzip cannot open Git Bash /tmp paths.
  if command -v cygpath >/dev/null 2>&1; then
    zip="$(cygpath -w "$zip")"
    dest="$(cygpath -w "$dest")"
  fi
  # Git Bash can come without unzip, and its own tar reads no zip files. The
  # tar that comes with Windows does.
  win_tar=""
  if command -v cygpath >/dev/null 2>&1; then
    win_tar="$(cygpath -S)/tar.exe"
  fi
  if command -v unzip >/dev/null 2>&1 && unzip -q -o "$zip" "$bin" -d "$dest"; then
    :
  elif [ -x "$win_tar" ] && "$win_tar" -xf "$zip" -C "$dest" "$bin"; then
    :
  else
    tar -xf "$tmp/$archive" -C "$tmp/x" "$bin" || fail "could not unpack $archive"
  fi
else
  tar -xzf "$tmp/$archive" -C "$tmp/x" "$bin" || fail "could not unpack $archive"
fi
[ -f "$tmp/x/$bin" ] || fail "$archive has no $bin"

# ---- install ----------------------------------------------------------------
mkdir -p "$install_dir" || fail "cannot create $install_dir"
cp "$tmp/x/$bin" "$install_dir/.$bin.new" || fail "cannot write to $install_dir"
chmod 0755 "$install_dir/.$bin.new"
mv -f "$install_dir/.$bin.new" "$install_dir/$bin" || fail "cannot install into $install_dir"
"$install_dir/$bin" version >/dev/null 2>&1 || fail "the installed kestiro does not run on this machine"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'kestiro=%s\n' "$install_dir/$bin" >>"$GITHUB_OUTPUT"
fi
if [ -n "${GITHUB_PATH:-}" ]; then
  printf '%s\n' "$install_dir" >>"$GITHUB_PATH"
fi
say "Kestiro $version installed to $install_dir/$bin"
