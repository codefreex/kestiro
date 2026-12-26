# How Kestiro releases are made and checked

## Build

Releases are built from a tagged commit of this repository with the Go version
in `go.mod`, without a C compiler:

    go run ./scripts/release all -version 0.2.0 -unsigned -out release

The programs are built with `-trimpath` and a fixed date, so you can build the
same version yourself and compare the SHA-256 values with `checksums.txt`. The
web console is built from `web/console` before that.

## Files of a release

| File | What it is |
| --- | --- |
| `kestiro_<version>_<system>_<processor>.tar.gz` or `.zip` | The program, licence and notices |
| `.deb`, `.rpm`, `.apk` | Packages for Linux |
| `checksums.txt` | SHA-256 of every file |
| `checksums.txt.sig` | Ed25519 signature over `checksums.txt` |
| `kestiro_<version>.cdx.json`, `.spdx.json` | List of parts (CycloneDX and SPDX) |
| `kestiro_<version>.provenance.dsse.json` | What was built, from which commit, signed (SLSA provenance) |
| `install.sh`, `install.ps1` | Install scripts with the public key inside |

## Signing

The private key is kept offline by one person and is never on a build server.
The build server only builds; the signature is added on that person's own
computer. The public key is in `pkg/pubkeys`, in every program and in the
install scripts. The scripts, `kestiro update` and the npm launcher install
nothing when a signature or a checksum does not match.

If a key is ever replaced, the new public key is announced in a release that is
still signed with the old key, and in a security notice of this repository.
