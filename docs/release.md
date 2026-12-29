# How Kestiro releases are made and checked

## Build

A release is built from a commit of this repository, with the Go version in
`go.mod` and without a C compiler. You can do the same. In a clean checkout of
that commit, in Bash:

    cp -R shared/assets shared/docs shared/examples shared/integrations ..
    pnpm install --frozen-lockfile
    pnpm --filter "@kestiro/console..." build
    go run ./scripts/release all -version 0.1.0 -unsigned -out ../release

The first line puts the files that the web console needs beside the checkout,
so use a folder of its own around it.

## Compare it with your own build

The programs hold no paths and no time of the build other than the date of the
release, so the same commit gives the same archives. That was tried with two
folders on one Windows computer, and not yet between Windows and Linux. The lists
of parts hold a new number each time and differ. Take the date from
`kestiro version --json` and give it to the build:

    go run ./scripts/release all -version 0.1.0 -date <build_date> -unsigned -out ../again
    sha256sum ../again/assets/kestiro_0.1.0_linux_amd64.tar.gz

Compare the result with the line in `checksums.txt`.

## Which source a program was made from

`kestiro version` shows the version, the first twelve characters of the commit
and the date of the build. The commit is one of this repository:

    git show --stat <commit>

The tag of the release, `v0.1.0`, points at the same commit. The provenance
file names it in full, together with the SHA-256 of every file of the release,
and is signed with the release key. It says what the holder of that key built
and from what. It is not a statement by GitHub or by another third party; your
own build is the independent check.

To read it:

    python3 -c "import base64,json,sys; print(json.dumps(json.loads(base64.b64decode(json.load(sys.stdin)['payload'])), indent=2))" < kestiro_0.1.0.provenance.dsse.json

Its signature needs no check of its own: the file is listed in the signed
`checksums.txt`.

Changes are also prepared outside this repository and arrive here together, so
one commit can hold many of them.

## Files of a release

| File | What it is |
| --- | --- |
| `kestiro_<version>_<system>_<processor>.tar.gz` or `.zip` | The program, licence and notices |
| `.deb`, `.rpm`, `.apk` | Packages for Linux |
| `checksums.txt` | SHA-256 of every file |
| `checksums.txt.sig` | Ed25519 signature over `checksums.txt` |
| `kestiro_<version>.cdx.json`, `.spdx.json` | List of parts (CycloneDX and SPDX), one for all systems |
| `kestiro_<version>.provenance.dsse.json` | What was built, from which commit, signed (SLSA provenance) |
| `install.sh`, `install.ps1` | Install scripts with the public key inside |

The `.deb`, `.rpm` and `.apk` files carry no signature of their own. Check them
with `checksums.txt`, as the README describes. The Windows and macOS programs
are not signed with a certificate of Microsoft or Apple, so these systems warn
about a file that you downloaded with a browser.

## Signing

The private key is kept offline by one person and is never on a build server.
The build server only builds; the signature is added on that person's own
computer. Before that, `release finish` makes every archive, package, install
script and list of parts again from the source and the programs, and signs
nothing when a file is different, missing or added. The public key is in
`pkg/pubkeys`, in every program and in the install scripts. The scripts and
`kestiro update` install nothing when a signature or a checksum does not match.

If a key is ever replaced, the new public key is announced in a release that is
still signed with the old key, and in a security notice of this repository.
