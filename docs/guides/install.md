# Install

Install, update and remove the kestiro program on Linux, macOS and Windows.

The program is one file for Linux, macOS and Windows, on amd64 and arm64. macOS, and Windows on arm64, are built but not yet tried by us on a real computer. [Tell us what happens](https://github.com/codefreex/kestiro/issues).

## Install

| System | Command |
| --- | --- |
| Any, with Node.js 18 or newer | `npm install -g kestiro` |
| Linux, macOS | `curl -fsSL https://kestiro.io/install.sh -o install-kestiro.sh && sh install-kestiro.sh` |
| Windows (PowerShell) | `iwr -useb https://kestiro.io/install.ps1 -OutFile install-kestiro.ps1; powershell -ExecutionPolicy Bypass -File install-kestiro.ps1` |

There are also `.deb`, `.rpm` and `.apk` files with each [release](https://github.com/codefreex/kestiro/releases), and you can [build the program from source](https://github.com/codefreex/kestiro#build-from-source).

To try it without installing, run `npx kestiro scan` in your project.

These are the only official places: [kestiro on npm](https://www.npmjs.com/package/kestiro), the releases on GitHub with their container image, and kestiro.io. Kestiro is not in Homebrew, Scoop, winget, PyPI or another store yet. A package named Kestiro that you find there is not ours.

The npm package runs no script while it installs. Each time `kestiro` starts, the program is checked against a list that is signed with the Kestiro release key. If npm says that a package for your system is missing, install again without `--omit=optional`.

The install scripts check that the list of files is signed with the Kestiro release key, and then that the download matches the list. If a check fails, nothing is installed.

With the install script you can choose the version and the folder:

```sh
KESTIRO_VERSION=0.2.0 KESTIRO_INSTALL_DIR="$HOME/bin" sh install-kestiro.sh
```

## What else you need

| For | You need |
| --- | --- |
| Scanning with the pattern checks | Nothing else |
| The review by a model, proofs and fixes | A [connected model](ai-credits.md) |
| Proofs and fixes | Docker or Podman, because your code runs in isolation |

## Update

```sh
kestiro update --check
kestiro update
```

An update is refused when its signature or checksum does not match. If you installed Kestiro with npm, run `npm update -g kestiro` instead. If you installed a `.deb`, `.rpm` or `.apk` file, install the file of the new release. `KESTIRO_NO_UPDATE=1` turns off the check for new versions.

## Work without a connection

`kestiro scan --offline` uses no network, apart from a model on your own computer. To know about flaws in packages it needs the advisory lists; bring them over as a signed folder:

```sh
kestiro coverage intel sync --ecosystems npm,PyPI,Go
kestiro coverage intel export advisories
```

Carry over the folder `advisories` and the public key that it is signed with. That is the file `~/.kestiro/keys/evidence_ed25519.pub` on the first computer; `kestiro evidence key` shows where it is. Then on the computer without a connection:

```sh
kestiro coverage intel import advisories --key evidence_ed25519.pub
```

## Remove

```sh
kestiro uninstall --dry-run
kestiro uninstall
```

With npm, run `npm uninstall -g kestiro` after that.

This takes out the program and its hooks in your coding agents, and puts their settings back. Your findings and recovery points stay, unless you add `--delete-data`. Deleted recovery points cannot be brought back.
