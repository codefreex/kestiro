# Kestiro

Kestiro finds security flaws in your code, proves and fixes them, guards AI
agents while they run, and helps you undo the damage when something gets
through. This repository is the open-source command-line tool (`kestiro`, alias
`kst`), licensed under Apache-2.0. Source: [github.com/codefreex/kestiro](https://github.com/codefreex/kestiro).

One static binary for Linux, macOS and Windows on amd64 and arm64. No
telemetry is sent unless you turn it on.

## Install

| System | Command |
| --- | --- |
| Linux, macOS | `curl -fsSL https://kestiro.io/install.sh -o install-kestiro.sh && sh install-kestiro.sh` |
| Windows (PowerShell) | `iwr -useb https://kestiro.io/install.ps1 -OutFile install-kestiro.ps1; .\install-kestiro.ps1` |
| Debian, Ubuntu; Fedora, RHEL; Alpine | the `.deb`, `.rpm` or `.apk` file of the [release](https://github.com/codefreex/kestiro/releases) |

You can also [build it from source](#build-from-source). Kestiro is not in npm,
Homebrew, Scoop, winget or another package store yet. A package named Kestiro
that you find there is not ours.

The install scripts download `checksums.txt` and its signature from the
release, check that the list is signed with the Kestiro release key (Ed25519),
then check the archive's SHA-256 against the signed list. If a check fails,
nothing is installed.

`install.sh` needs OpenSSL 3 or Perl to check the signature; every macOS and
nearly every Linux system has one of them.

| Setting | Meaning |
| --- | --- |
| `KESTIRO_VERSION` | Release to install, e.g. `0.2.0` (default: latest) |
| `KESTIRO_INSTALL_DIR` | Where the binary goes (default: `~/.local/bin`, or `%LOCALAPPDATA%\Programs\Kestiro\bin` on Windows) |
| `KESTIRO_INSTALL_BASE_URL` | Download from a mirror (https only); the signature is still checked |
| `KESTIRO_INSTALL_PUBLIC_KEY` | Trust this release key instead of the one built into the installer |
| `KESTIRO_OPENSSL` | `install.sh` only: the openssl binary to use |
| `KESTIRO_NO_MODIFY_PATH=1` | Windows: do not add the install folder to your user PATH |

To remove Kestiro: `kestiro uninstall`. It shows what it will delete and asks
first; your findings and recorded history stay unless you say otherwise.

### Verify a download yourself

Every release has `checksums.txt`, `checksums.txt.sig` (a base64 Ed25519
signature over `checksums.txt`) and an SBOM for each archive.

```sh
KEY="<release public key from kestiro.io/security>"
printf -- "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n" "$KEY" > kestiro.pem
openssl base64 -d -A -in checksums.txt.sig -out checksums.sig.bin
openssl pkeyutl -verify -pubin -inkey kestiro.pem -rawin -in checksums.txt -sigfile checksums.sig.bin
sha256sum --ignore-missing -c checksums.txt
```

### Build from source

Go 1.27 or newer, no C compiler needed. From the folder that contains `go.mod`:

```sh
go build -o kestiro ./cmd/kestiro
```

That builds the command-line program. The web console that `kestiro ui` opens
(findings, code map, threads, agents, approvals, recovery) is built first, with
Node.js and pnpm, and then becomes part of the program:

```sh
pnpm install
pnpm --filter "@kestiro/console..." build
go build -o kestiro ./cmd/kestiro
./kestiro ui
```

`make build-console` runs the first three steps. On Windows, name the program
`kestiro.exe` and start it with `.\kestiro.exe ui`.

## Runtime libraries and editor plugins

The `sdks` folder holds the protection libraries for Node, Python, PHP, Go,
Java, .NET and Ruby. They talk only to the local Kestiro program.

The `editors` folder holds the VS Code and JetBrains plugins. Each plugin
starts `kestiro lsp` on this computer and shows what the built-in checks of
`kestiro scan` find in the files you have open, saved or not. The editor never
goes online: known flaws in packages come from data that an earlier scan
stored. AI review, saved searches and old commits are only part of
`kestiro scan`.

## Quick start

```sh
kestiro init            # detect the stack and set up Kestiro for this project
kestiro scan            # scan code, secrets, dependencies, config and AI tooling
kestiro findings list   # see what was found; findings are shown as KST-<number>
kestiro fix --help      # generate, test and open a fix for a finding
kestiro guard --help    # guard AI agents: policies, gateway, kill switch, hooks
```

Every command accepts `--json` for machine-readable output and `--help` for
its options. Run `kestiro --help` for the full list.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Findings at or above `--fail-on` that are Likely, Confirmed or reached by untrusted input |
| 2 | Usage error |
| 3 | Refused by a safety rule (for example a release signature that does not match) |
| 4 | Partly done |
| 5 | Internal error |

## Add Kestiro to CI

```sh
kestiro ci init                         # picks GitHub, GitLab or Bitbucket from your git remote
kestiro ci init --provider github --fail-on critical
kestiro ci init --provider all --print  # show the files without writing them
```

The workflow installs Kestiro with the signature-checking installer, scans
every pull or merge request and every push to your default branch, and fails
when a finding at or above `--fail-on` (default `high`) is Likely, Confirmed or
reached by untrusted input. This needs no AI model. Other open findings at that
severity are Unconfirmed: the log says how many there are, and
`--fail-on-unconfirmed` fails the job on them too. On GitHub the results go to
code scanning.

## Updating

```sh
kestiro update --check   # is a newer release out?
kestiro update           # download, check the signature and checksum, replace the binary
```

The update is refused, and nothing changes, if the checksum list is not
signed by the release key built into your binary, if the archive does not
match its signed checksum, or if the new binary fails to start.
`KESTIRO_NO_UPDATE=1` or `--offline` turns update checks off completely: no
network request is made. A `.deb`, `.rpm` or `.apk` install is updated with the
file of the new release.

## Alerts

Kestiro can send alerts and approval requests to Slack (incoming webhook with
Approve, Deny and Stop agents buttons), email (SMTP over STARTTLS or TLS;
Kestiro never sends mail or your mail password in plain text) and
your own HTTPS endpoints. Webhooks are signed with the
[Standard Webhooks](https://www.standardwebhooks.com) scheme (`webhook-id`,
`webhook-timestamp`, `webhook-signature`), so any Standard Webhooks library
can verify them. Secrets and personal data are masked in every alert before it
leaves your machine.

## Free features, privacy and releases

- [What is free, and stays free](FREE-FEATURES.md)
- Usage data is off. `kestiro usage-data show` prints exactly what would be
  sent before you turn it on.
- [How releases are built, signed and checked](docs/release.md)
- [Reporting a security problem](SECURITY.md)

## Working without a connection

```sh
kestiro coverage intel sync --ecosystems npm,PyPI,Go   # with internet: complete lists of known flaws
kestiro coverage intel export advisories               # a signed folder to carry over
kestiro coverage intel import advisories --key trusted.pub   # on the computer without internet
kestiro scan --offline
```

An offline scan says which packages it could check and how old the lists are.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Commits are signed off (`git commit -s`).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
