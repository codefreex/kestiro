#!/bin/sh
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Kestiro installer for Linux and macOS (and Git Bash on Windows).
#
#   curl -fsSL https://kestiro.io/install.sh -o install-kestiro.sh && sh install-kestiro.sh
#
# Before anything is installed it checks that checksums.txt is signed with
# Kestiro's release key (Ed25519, via OpenSSL 3) and that the downloaded
# archive matches its SHA-256 in that signed file. If either check fails it
# stops and installs nothing.
#
# Settings (environment variables):
#   KESTIRO_VERSION             release to install, e.g. 0.2.0 (default: latest)
#   KESTIRO_INSTALL_DIR         where to put the binary (default: $HOME/.local/bin)
#   KESTIRO_INSTALL_BASE_URL    release folder to download from (mirrors; https only)
#   KESTIRO_INSTALL_PUBLIC_KEY  release public key to trust instead of the built-in one
#   KESTIRO_OPENSSL             openssl binary to use (default: openssl)

set -eu

RELEASE_PUBLIC_KEY="gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4="
REPO_URL="https://github.com/codefreex/kestiro/releases"

say() { printf '%s\n' "$*" >&2; }
fail() { say "kestiro install: $*"; exit 1; }

# ---- settings --------------------------------------------------------------
version="${KESTIRO_VERSION:-latest}"
version="${version#v}"
install_dir="${KESTIRO_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}"
pubkey="${KESTIRO_INSTALL_PUBLIC_KEY:-$RELEASE_PUBLIC_KEY}"
openssl_bin="${KESTIRO_OPENSSL:-openssl}"

case "$pubkey" in
  __*) fail "this copy of the installer has no release key. Download it again from https://kestiro.io/install.sh" ;;
esac
case "$pubkey" in
  *[!A-Za-z0-9+/=]*) fail "the release key is not valid base64" ;;
esac
[ "${#pubkey}" -eq 44 ] || fail "the release key is not a 32-byte Ed25519 key"
case "$version" in
  latest) ;;
  ''|*[!0-9A-Za-z.+-]*) fail "KESTIRO_VERSION is not a valid version" ;;
esac

if [ -n "${KESTIRO_INSTALL_BASE_URL:-}" ]; then
  base="${KESTIRO_INSTALL_BASE_URL%/}"
  case "$base" in
    https://*) ;;
    http://127.0.0.1:*|http://127.0.0.1/*|http://localhost:*|http://localhost/*) ;;
    *) fail "KESTIRO_INSTALL_BASE_URL must use https" ;;
  esac
elif [ "$version" = "latest" ]; then
  base="$REPO_URL/latest/download"
else
  base="$REPO_URL/download/v$version"
fi

# ---- platform ---------------------------------------------------------------
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW*|MSYS*|CYGWIN*) os=windows ;;
  *) fail "unsupported system $(uname -s); see $REPO_URL for other downloads" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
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
if [ "$os" = "darwin" ] && [ "$arch" = "amd64" ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
  arch=arm64 # Rosetta shell on Apple silicon: install the native build
fi
if [ "$os" = "windows" ]; then ext=zip; bin=kestiro.exe; else ext=tar.gz; bin=kestiro; fi

# ---- tools ------------------------------------------------------------------
case "$base" in
  https://*) proto='=https' ;;
  *) proto='=http' ;; # loopback mirror, checked above
esac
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
# fetch URL FILE downloads a file. When it fails, http_status is the answer of
# the server, or empty when no server answered.
http_status=""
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
      if http_status="$("$curl_bin" -fsSL --proto "$proto" --proto-redir '=https' --retry 3 -w '%{http_code}' -o "$out" "$1")" && [ -f "$dest" ]; then
        return 0
      fi
      [ "$http_status" != 404 ] || return 1 # asking again does not help
      n=$((n + 1))
    done
    return 1
  }
elif command -v wget >/dev/null 2>&1; then
  fetch() {
    http_status=""
    wget -O "$2" "$1" 2>"$tmp/wget.err" && [ -f "$2" ] && return 0
    if grep -q ' 404' "$tmp/wget.err"; then http_status=404; else tail -n 3 "$tmp/wget.err" >&2; fi
    return 1
  }
else
  fail "curl or wget is needed"
fi
if [ "$os" = "darwin" ] && [ -z "${KESTIRO_OPENSSL:-}" ]; then
  # macOS ships LibreSSL, which cannot check this signature. Use Homebrew's.
  for o in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    if [ -x "$o" ]; then openssl_bin="$o"; break; fi
  done
fi
have_openssl=1
if ! command -v "$openssl_bin" >/dev/null 2>&1; then
  have_openssl=0
  command -v perl >/dev/null 2>&1 || fail "openssl or perl is needed to check the release signature"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
elif [ "$have_openssl" = 1 ]; then
  sha256() { "$openssl_bin" dgst -sha256 -r "$1" | cut -d ' ' -f 1; }
else
  sha256() { perl -MDigest::SHA -e 'print Digest::SHA->new(256)->addfile($ARGV[0], "b")->hexdigest' "$1"; }
fi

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
say "Downloading release information from $base"
if ! fetch "$base/checksums.txt" "$tmp/checksums.txt"; then
  if [ "$http_status" != 404 ]; then
    fail "could not download checksums.txt from $base. Nothing was installed. Check your internet connection or proxy, then run this again."
  elif [ -n "${KESTIRO_INSTALL_BASE_URL:-}" ]; then
    fail "there is no Kestiro release at $base. Nothing was installed. Check KESTIRO_INSTALL_BASE_URL."
  elif [ "$version" != latest ]; then
    fail "there is no Kestiro release $version. Nothing was installed. Pick one from $REPO_URL, or leave out KESTIRO_VERSION for the newest."
  fi
  say "No release of Kestiro has been published yet. Nothing was installed."
  say "  When one is out it is listed at $REPO_URL. Then run this script again."
  say "  To use Kestiro today, build it from its source: https://github.com/codefreex/kestiro#build-from-source"
  exit 1
fi
fetch "$base/checksums.txt.sig" "$tmp/checksums.txt.sig" || fail "could not download the signature of the release (checksums.txt.sig). Nothing was installed."

# An Ed25519 public key in SubjectPublicKeyInfo form is a fixed 12-byte
# header (base64 MCowBQYDK2VwAyEA) followed by the 32 key bytes.
{
  echo "-----BEGIN PUBLIC KEY-----"
  echo "MCowBQYDK2VwAyEA$pubkey"
  echo "-----END PUBLIC KEY-----"
} > "$tmp/release.pem"
tr -d ' \r\n' < "$tmp/checksums.txt.sig" > "$tmp/sig.b64"

# The same check in Perl (RFC 8032), for computers whose openssl is missing or
# too old: macOS comes with LibreSSL, which has no command for Ed25519, and
# with Perl. It ends with 0 only for a valid signature.
verify_with_perl() {
  cat > "$tmp/verify.pl" <<'PERL'
use strict; use warnings;
use Math::BigInt; use Digest::SHA qw(sha512); use MIME::Base64 qw(decode_base64);
my ($key64, $sigfile, $msgfile) = @ARGV;
sub slurp { my $f = shift; open(my $h, '<:raw', $f) or exit 3; local $/; my $b = <$h>; return defined $b ? $b : ''; }
my $pk = decode_base64($key64); my $sig = decode_base64(slurp($sigfile)); my $msg = slurp($msgfile);
exit 1 unless length($pk) == 32 && length($sig) == 64;
sub num { Math::BigInt->new('0x' . unpack('H*', scalar reverse $_[0])) }
my $p = Math::BigInt->new(2)->bpow(255)->bsub(19);
my $L = Math::BigInt->new(2)->bpow(252)->badd('27742317777372353535851937790883648493');
sub mul { $_[0]->copy->bmul($_[1])->bmod($p) }
sub add { $_[0]->copy->badd($_[1])->bmod($p) }
sub minus { $_[0]->copy->bsub($_[1])->bmod($p) }
my $one = Math::BigInt->new(1); my $zero = Math::BigInt->new(0);
my $d = mul($p->copy->bsub(121665), Math::BigInt->new(121666)->bmodinv($p)); my $d2 = add($d, $d);
my $sqrtm1 = Math::BigInt->new(2)->bmodpow(scalar($p->copy->bsub(1)->bdiv(4)), $p);
sub decompress {
  my $b = shift; my $sign = ord(substr($b, 31, 1)) >> 7; substr($b, 31, 1) = chr(ord(substr($b, 31, 1)) & 0x7f);
  my $y = num($b); return if $y->bcmp($p) >= 0;
  my $yy = mul($y, $y); my $x2 = mul(minus($yy, $one), add(mul($d, $yy), $one)->bmodinv($p));
  my $x = $x2->copy->bmodpow(scalar($p->copy->badd(3)->bdiv(8)), $p);
  $x = mul($x, $sqrtm1) if mul($x, $x)->bcmp($x2) != 0;
  return if mul($x, $x)->bcmp($x2) != 0;
  return if $x->is_zero && $sign;
  $x = $p->copy->bsub($x) if ($x->is_odd ? 1 : 0) != $sign;
  return [$x, $y, $one->copy, mul($x, $y)];
}
sub plus {
  my ($q, $r) = @_;
  my $a = mul(minus($q->[1], $q->[0]), minus($r->[1], $r->[0])); my $b = mul(add($q->[1], $q->[0]), add($r->[1], $r->[0]));
  my $c = mul(mul($q->[3], $d2), $r->[3]); my $z = mul($q->[2], $r->[2]); $z = add($z, $z);
  my ($e, $f, $g, $h) = (minus($b, $a), minus($z, $c), add($z, $c), add($b, $a));
  return [mul($e, $f), mul($g, $h), mul($f, $g), mul($e, $h)];
}
my $A = decompress($pk) or exit 1;
my $By = mul(Math::BigInt->new(4), Math::BigInt->new(5)->bmodinv($p)); my $hex = $By->as_hex; $hex =~ s/^0x//; $hex = ('0' x (64 - length $hex)) . $hex;
my $B = decompress(scalar reverse pack('H*', $hex)) or exit 3;
my $s = num(substr($sig, 32, 32)); exit 1 if $s->bcmp($L) >= 0;
my $k = num(sha512(substr($sig, 0, 32) . $pk . $msg))->bmod($L);
# s*B - k*A must be the point R of the signature.
my $nA = [minus($p, $A->[0])->bmod($p), $A->[1], $A->[2], minus($p, $A->[3])->bmod($p)]; my $both = plus($B, $nA);
my ($sb, $kb) = map { my $x = $_->as_bin; $x =~ s/^0b//; ('0' x (256 - length $x)) . $x } ($s, $k);
my $q = [$zero->copy, $one->copy, $one->copy, $zero->copy];
for my $i (0 .. 255) {
  $q = plus($q, $q);
  my ($u, $v) = (substr($sb, $i, 1), substr($kb, $i, 1));
  $q = plus($q, $u && $v ? $both : $u ? $B : $nA) if $u || $v;
}
my $zi = $q->[2]->copy->bmodinv($p); my ($x, $y) = (mul($q->[0], $zi), mul($q->[1], $zi));
$hex = $y->as_hex; $hex =~ s/^0x//; $hex = ('0' x (64 - length $hex)) . $hex;
my $enc = reverse pack('H*', $hex); substr($enc, 31, 1) = chr(ord(substr($enc, 31, 1)) | ($x->is_odd ? 0x80 : 0));
exit($enc eq substr($sig, 0, 32) ? 0 : 1);
PERL
  perl "$tmp/verify.pl" "$pubkey" "$tmp/sig.b64" "$tmp/checksums.txt" 2>"$tmp/perl.err"
}
mismatch="the release signature does not match Kestiro's release key. Nothing was installed."
checked=0
if [ "$have_openssl" = 1 ]; then
  "$openssl_bin" base64 -d -A -in "$tmp/sig.b64" -out "$tmp/sig.bin" 2>/dev/null || fail "the release signature is not valid base64"
  if "$openssl_bin" pkeyutl -verify -pubin -inkey "$tmp/release.pem" -rawin \
      -in "$tmp/checksums.txt" -sigfile "$tmp/sig.bin" >/dev/null 2>"$tmp/openssl.err"; then
    checked=1
  elif ! grep -qi -e "unknown option" -e "rawin" -e "not supported" -e "algorithm" "$tmp/openssl.err"; then
    fail "$mismatch"
  fi
fi
if [ "$checked" = 0 ]; then
  command -v perl >/dev/null 2>&1 || fail "your openssl cannot check Ed25519 signatures. Install OpenSSL 3 (macOS: brew install openssl@3) or Perl, then run this again"
  say "Checking the release signature. This takes a few seconds."
  if verify_with_perl; then
    checked=1
  else
    case $? in
      1) fail "$mismatch" ;;
      *) fail "could not check the release signature with Perl. Install OpenSSL 3 (macOS: brew install openssl@3), then run this again" ;;
    esac
  fi
fi
[ "$checked" = 1 ] || fail "$mismatch"
say "Release signature checked."

# ---- archive ----------------------------------------------------------------
ext_re="$(printf '%s' "$ext" | sed 's/\./\\./g')"
pattern="kestiro_.*_${os}_${arch}\\.${ext_re}"
if [ "$version" != "latest" ]; then
  # Asked for one release (also from a mirror): match only that version.
  version_re="$(printf '%s' "$version" | sed 's/[.+]/\\&/g')"
  pattern="kestiro_${version_re}_${os}_${arch}\\.${ext_re}"
fi
matches="$(grep -E "^[0-9a-f]{64}  \\*?${pattern}\$" "$tmp/checksums.txt" || true)"
[ -n "$matches" ] || fail "this release has no build for $os/$arch"
[ "$(printf '%s\n' "$matches" | wc -l | tr -d ' ')" -eq 1 ] || fail "checksums.txt lists more than one build for $os/$arch; set KESTIRO_VERSION"
line="$matches"
want="${line%% *}"
archive="$(printf '%s' "$line" | awk '{print $2}' | sed 's/^\*//')"
case "$archive" in
  */*|*..*) fail "checksums.txt names an unexpected file" ;;
esac

say "Downloading $archive"
fetch "$base/$archive" "$tmp/$archive" || fail "could not download $archive. Nothing was installed."
got="$(sha256 "$tmp/$archive")"
[ "$got" = "$want" ] || fail "the downloaded archive does not match the signed checksum. Nothing was installed."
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

# The short name kst, unless something else already uses it.
if [ "$os" != "windows" ]; then
  if [ ! -e "$install_dir/kst" ] && [ ! -L "$install_dir/kst" ]; then
    ln -s "$bin" "$install_dir/kst" || say "note: could not add the short name kst"
  fi
fi

say "Kestiro installed to $install_dir/$bin"
case ":$PATH:" in
  *":$install_dir:"*) ;;
  *) say "Add it to your PATH:  export PATH=\"$install_dir:\$PATH\"" ;;
esac
say "Get started:  kestiro init"
