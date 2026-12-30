<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/ui/assets/logo/kestiro-logo-dark.svg">
  <img src="web/ui/assets/logo/kestiro-logo-light.svg" alt="Kestiro" width="280">
</picture>

# Kestiro: the security layer for your code and your AI agents

Kestiro is a free, open-source program that finds security flaws in your code, proves
which ones are real and writes tested fixes. It also checks what AI agents are about to
do, and undoes what they break. SAST, secret scanning, dependency scanning (SCA), SBOM
and MCP security are in one program, on your own computer, without an account.

[![CI](https://github.com/codefreex/kestiro/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/codefreex/kestiro/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codefreex/kestiro)](https://github.com/codefreex/kestiro/releases/latest)
[![npm](https://img.shields.io/npm/v/kestiro)](https://www.npmjs.com/package/kestiro)
[![Licence: Apache-2.0](https://img.shields.io/github/license/codefreex/kestiro)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/codefreex/kestiro)](go.mod)

[Quick start](#quick-start) · [What it does](#what-it-does) · [Install](#install) · [Test results](#test-results) · [Questions](#questions-and-answers) · [Documentation](docs/README.md) · [kestiro.io](https://kestiro.io)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/findings.webp">
  <img src="docs/images/findings-light.webp" alt="The Kestiro console: 30 findings of a project sorted by urgency, and beside them an SQL injection with its place, owner and proof state" width="1440">
</picture>

<sub>The console on your own computer: `kestiro ui`. All pictures on this page show sample data: a made-up shop.</sub>

</div>

## Quick start

With Node.js 18 or newer, on Linux, macOS and Windows:

```sh
npm install -g kestiro
```

Without Node.js, on Linux and macOS:

```sh
curl -fsSL https://kestiro.io/install.sh -o install-kestiro.sh && sh install-kestiro.sh
```

Without Node.js, on Windows in PowerShell:

```powershell
iwr -useb https://kestiro.io/install.ps1 -OutFile install-kestiro.ps1; powershell -ExecutionPolicy Bypass -File install-kestiro.ps1
```

The script says when its folder is not on your PATH yet. Then, in a new terminal:

```sh
cd your-project
kestiro scan -o report.md
```

That scan needs no account, no AI model and no Docker, and changes nothing in your project:

<img src="docs/images/terminal-scan.svg" alt="Terminal output of kestiro scan: which checks run and why, 30 new findings by severity, and the critical ones" width="1440">

Each command works on the folder you are in, so stay in your project:

```sh
kestiro findings list           # findings are numbered KST-1, KST-2, ...
kestiro init                    # detect languages, test and build commands
kestiro models connect openai   # optional: a model for reviews, proofs and fixes
kestiro guard hooks install     # check what your coding agents do
```

- **To try it without installing**, run `npx kestiro scan` in your project.
- **To see the same in your browser**, run `kestiro ui`.
- **To know what is new**, read the [changes](CHANGELOG.md) and the
  [notes of each release](https://github.com/codefreex/kestiro/releases).
- **Rather build it yourself?** [Build from source](#build-from-source) with Git and Go.

## What it does

A scanner tells you what may be wrong. Kestiro stays until it is fixed, and it also
stands between your AI agents and your files, databases and services.

| Step | What you get |
| --- | --- |
| [**Find**](#1-find) | Flaws in code, secrets, packages, configuration, build files and AI tooling |
| [**Prove and fix**](#2-prove-and-fix) | A signed proof that a flaw is real, and a draft pull request with a tested fix |
| [**Guard**](#3-guard-ai-agents) | Each action of an AI agent is allowed, blocked or held for a person |
| [**Undo**](#4-undo) | The agent's changes taken back, later work of people kept |

### 1. Find

`kestiro scan` reads code, secrets, packages, configuration, build files and AI
tooling. It follows untrusted input through functions and files to the line where
it does harm, and shows the way.

<img src="docs/images/code-map.webp" alt="Code map: blocks for the files with open findings, and the way of an input from api/app.py to a database query in api/orders.py" width="1440">

<sub>The code map. Every block is a file with open findings; on the right, the way of one input through two files. Sample data.</sub>

### 2. Prove and fix

A finding is **Confirmed** only when Kestiro made the flaw happen and saved a signed
proof. Everything else stays **Likely** or **Unconfirmed**, and says so.

**`kestiro verify KST-1`** writes a test that shows the flaw, runs it in a container or
a small virtual machine without a network, and signs the result.

**`kestiro fix KST-1`** writes several fixes, runs your build and your tests on each,
lets a model of another maker review them, and opens a **draft** pull request at GitHub,
GitLab, Bitbucket or Azure DevOps.

- It never writes to your default branch.
- It merges nothing until you turn that on.
- `--plan` shows the cost first. A budget holds for every command.

Both need an AI model (your own key, or one on your computer) and Docker or Podman.

<img src="docs/images/finding.webp" alt="A finding: the way of the input, the dangerous line, and four steps of proof that are still open" width="620">

<sub>A finding that is not proven yet. The four steps at the bottom fill in as each one succeeds. Sample data.</sub>

### 3. Guard AI agents

Guard checks what an AI agent is about to do: allow it, block it, or ask a person.
It starts by only watching. You turn blocking on.

<img src="docs/images/approvals.webp" alt="Two actions wait for a person: reading a file with keys, and a refund of 249 euros" width="620">

<sub>What needs a person waits. Nobody answering means no. Sample data.</sub>

<img src="docs/images/agent-session.webp" alt="A recorded agent session: a download piped into a shell and a forced push to main are blocked, with the rule and the command" width="1132">

<sub>Every action is recorded, with the rule that decided. Sample data.</sub>

```sh
kestiro guard hooks install                              # coding agents
kestiro guard run --agent billing-bot -- python agent.py   # your own agents and their MCP tools
kestiro guard kill --all                                 # Stop agents: no new action within a second
```

### 4. Undo

When an agent did damage anyway, Kestiro takes back what the agent changed and keeps
what people changed later. You see every row and file before anything is written.

<img src="docs/images/recovery.webp" alt="Preview of a recovery: 4 rows to put back, 3 customers, 2 orders and 12.50 euros, and each change row by row" width="1440">

<sub>The preview of a recovery. Nothing is written before a person approves. Sample data.</sub>

Files, branches and stashes of the last coding agent session:

```sh
kestiro undo --preview
```

Rows in a database, here PostgreSQL:

```sh
kestiro recover capture --postgres "$DATABASE_URL"   # once: from now on, record every changed row
kestiro guard run --agent billing-bot --postgres db.example.com:5432 -- python agent.py
kestiro recover sessions                             # what each agent changed
kestiro recover preview <session>                    # what a recovery would do
```

Recovery works from a record that is made while the agent works. Set it up before
you need it, and keep your backups. A changed row counts as the agent's when its
connection goes through Guard, as above. With SQLite your program marks the agent's
work itself, with a [small helper](docs/guides/recovery.md#sqlite-needs-a-helper).
What is not marked counts as the work of a person, and Recovery leaves it as it is.

## Everything in the program

| What | Command | Needs |
| --- | --- | --- |
| Code checks (SAST) with data flow through files | `kestiro scan` | nothing |
| Secret scanning, also in old commits | `kestiro scan --history` | nothing |
| Dependency scanning (SCA): known flaws and malicious packages | `kestiro scan`, `kestiro packages` | the public lists, or a copy of them |
| Docker, Compose, Kubernetes, Terraform and nginx settings; build files | `kestiro scan --only config,ci` | nothing |
| WordPress and Shopify code, front-end bundles | `kestiro scan --only cms,frontend` | nothing |
| SBOM (CycloneDX, SPDX), licences, list of cryptography | `kestiro sbom` | nothing |
| MCP security: servers, permissions, hooks and changed tools | `kestiro mcp audit`, `kestiro mcp pin` | nothing |
| Guard: hooks, MCP proxy, gateway, database proxy, policies | `kestiro guard` | nothing |
| Signs of prompt injection in what an agent reads | `kestiro guard run`, `proxy`, `gateway` | nothing |
| Attack tests for your own AI agents, for CI | `kestiro model-test` | an agent of yours |
| Undo for files, databases, stores and services | `kestiro undo`, `kestiro recover` | set up beforehand |
| Server and computer settings, with undo | `kestiro harden` | administrator rights to change them |
| Safe tests of a web address that you proved is yours | `kestiro pentest` | a registered address |
| Reports in Markdown, HTML, JSON, SARIF, CSV, PDF and Word | `kestiro report` | nothing |
| Review by a model | `kestiro scan` | a model |
| Jobs in plain words | `kestiro ask "find auth bugs"` | a model |
| Signed proofs, tested fixes, pull requests | `kestiro verify`, `kestiro fix` | a model, Docker or Podman |

[Every command](docs/reference/README.md) has `--help`, and `--json` for programs.

## What it works with

| | |
| --- | --- |
| **Languages** (untrusted input followed through the code) | Python, JavaScript, TypeScript, Java, Kotlin, Go, PHP, Ruby, C#, Rust, C, C++ |
| **Packages** | npm, PyPI, Go, Maven and Gradle, Packagist, RubyGems, crates.io, NuGet |
| **Coding agents, checked before each action** | Claude Code, Cursor, Gemini CLI, Windsurf, GitHub Copilot CLI, opencode |
| **Coding agents, settings and MCP servers checked** | also Codex, VS Code, Claude Desktop |
| **Models** | Anthropic, OpenAI, Google, Mistral, and servers that speak the OpenAI format, such as Ollama, vLLM and llama.cpp |
| **Recovery** | files, PostgreSQL, MySQL, MariaDB, SQLite, WooCommerce, Shopify, WordPress, Stripe, S3-compatible storage |
| **Pull requests** | GitHub, GitLab, Bitbucket Cloud, Azure DevOps |
| **Findings of other scanners** | SARIF, Nuclei, Dependabot, Snyk, Semgrep, SonarQube, Trivy and [others](docs/reference/kestiro_findings_import.md) |
| **Editors** | VS Code, with the [extension in this repository](editors/vscode/README.md). A plugin for JetBrains IDEs is not ready yet |
| **Systems** | Linux, macOS and Windows, on amd64 and arm64. macOS, and Windows on arm64, are built but not yet tried by us on a real computer. [Tell us what happens](https://github.com/codefreex/kestiro/issues). |

Codex, VS Code and Claude Desktop offer no check before an action. Their tools can
go through `kestiro guard proxy`.

## How it works

1. **One program.** It has the scanner, Guard, Recovery and the console in it. Its
   data is in `~/.kestiro` on your computer.
2. **The checks come first.** They run without a model and cost nothing. With a
   model, a review reads your entry points and the flagged files, inside a budget.
3. **Proofs run away from your system.** Packages are installed through a proxy that
   reaches only package registries. Then the test runs without any network.
   [More about proofs](docs/reproducing-findings.md)
4. **Files are data.** A text in your project that is worded as an order for Kestiro
   is not followed.
5. **People decide.** Approvals time out to no, and an agent cannot approve its own
   actions.

## Test results

Measured in December 2026 with version 0.1.0-dev, just before the first release, and
without an AI model:

| Test | Result |
| --- | --- |
| Attacks on an AI agent that Guard caught | 36 of 40 |
| Ordinary actions that Guard stopped by mistake | 1 of 40 |
| Agent mistakes in a database that Recovery put back exactly right | 40 of 45 |
| Attack steps caught or put right with all layers on | 13 of 13 |

**Kestiro wrote these tests, so they are not independent.** Guard missed orders that are
worded like an ordinary request, half of the attacks that hide what they do, and one of
four that send data out. In the recovery test, 432 of 470 later changes by people were
kept, and no value was broken.

The results are [signed files in this repository](docs/benchmarks/results/2026-12), and
[you can run the tests yourself](docs/benchmarks/README.md). Results on public test
suites follow.

## Install

| System | Command |
| --- | --- |
| Any, with Node.js 18 or newer | `npm install -g kestiro` |
| Linux, macOS | `curl -fsSL https://kestiro.io/install.sh -o install-kestiro.sh && sh install-kestiro.sh` |
| Windows (PowerShell) | `iwr -useb https://kestiro.io/install.ps1 -OutFile install-kestiro.ps1; powershell -ExecutionPolicy Bypass -File install-kestiro.ps1` |
| Debian, Ubuntu; Fedora, RHEL; Alpine | the `.deb`, `.rpm` or `.apk` file of the [release](https://github.com/codefreex/kestiro/releases) |

The install scripts add `kst` as a short name.

These are the only official places: [`kestiro` on npm](https://www.npmjs.com/package/kestiro),
the releases of this repository with their container image, and kestiro.io. Kestiro is
not in Homebrew, Scoop, winget, PyPI or another store yet. A package named Kestiro that
you find there is not ours.

The npm package runs no script while it installs. Each time `kestiro` starts, the
program is checked against a list that is signed with the Kestiro release key, and does
not start if it differs.

The install scripts download `checksums.txt` and its signature from the release,
check that the list is signed with the Kestiro release key (Ed25519), then check the
archive's SHA-256 against the signed list. If a check fails, nothing is installed.
`install.sh` needs OpenSSL 3 or Perl to check the signature; every macOS and nearly
every Linux system has one of them.

<details>
<summary><b>Settings of the install scripts</b></summary>

| Setting | Meaning |
| --- | --- |
| `KESTIRO_VERSION` | Release to install, e.g. `0.2.0` (default: latest) |
| `KESTIRO_INSTALL_DIR` | Where the binary goes (default: `~/.local/bin`, or `%LOCALAPPDATA%\Programs\Kestiro\bin` on Windows) |
| `KESTIRO_INSTALL_BASE_URL` | Download from a mirror (https only); the signature is still checked |
| `KESTIRO_INSTALL_PUBLIC_KEY` | Trust this release key instead of the one built into the installer |
| `KESTIRO_OPENSSL` | `install.sh` only: the openssl binary to use |
| `KESTIRO_NO_MODIFY_PATH=1` | Windows: do not add the install folder to your user PATH |

</details>

<details>
<summary><b>Check a download yourself</b></summary>

Every release has `checksums.txt`, `checksums.txt.sig` (a base64 Ed25519 signature
over `checksums.txt`) and an SBOM of the release (CycloneDX and SPDX). The public key of
the releases is in [`pkg/pubkeys/release.pub`](pkg/pubkeys/release.pub) in this repository.

```sh
KEY="$(curl -fsSL https://raw.githubusercontent.com/codefreex/kestiro/main/pkg/pubkeys/release.pub)"
printf -- "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n" "$KEY" > kestiro.pem
openssl base64 -d -A -in checksums.txt.sig -out checksums.sig.bin
openssl pkeyutl -verify -pubin -inkey kestiro.pem -rawin -in checksums.txt -sigfile checksums.sig.bin
sha256sum --ignore-missing -c checksums.txt
```

</details>

### Build from source

With Git and [Go](https://go.dev/dl/) 1.27 or newer, no C compiler needed:

```sh
git clone https://github.com/codefreex/kestiro
cd kestiro
go build -o kestiro ./cmd/kestiro
```

That builds the command-line program. The web console that `kestiro ui` opens is
built first, with Node.js and pnpm, and then becomes part of the program:

```sh
pnpm install
pnpm --filter "@kestiro/console..." build
go build -o kestiro ./cmd/kestiro
./kestiro ui
```

`make build-console` runs the first three steps. On Windows, name the program
`kestiro.exe` and start it with `.\kestiro.exe ui`.

### Update and remove

These work for an installed release. For a copy that you built: `git pull` and build again.

```sh
kestiro update --check   # is a newer release out?
kestiro update           # download, check the signature and checksum, replace the binary
kestiro uninstall        # shows what it will delete and asks first
```

The update is refused, and nothing changes, if the checksum list is not signed by the
release key built into your binary, if the archive does not match its signed checksum,
or if the new binary fails to start. `KESTIRO_NO_UPDATE=1` or `--offline` turns update
checks off completely: no network request is made. An npm install is updated with
`npm update -g kestiro` and removed with `npm uninstall -g kestiro`. A `.deb`, `.rpm`
or `.apk` install is updated with the file of the new release. After an uninstall your findings and
recorded history stay unless you say otherwise.

## Add Kestiro to CI

```sh
kestiro ci init                         # picks GitHub, GitLab or Bitbucket from your git remote
kestiro ci init --provider github --fail-on critical
kestiro ci init --provider all --print  # show the files without writing them
```

The workflow installs a Kestiro release with the signature-checking installer, scans
every pull or merge request and every push to your default branch, and fails when a
finding at or above `--fail-on` (default `high`) is Likely, Confirmed or reached by
untrusted input. This needs no AI model. Other open findings at that severity are
Unconfirmed: the log says how many there are, and `--fail-on-unconfirmed` fails the
job on them too. On GitHub the results go to code scanning.

<details>
<summary><b>Exit codes</b></summary>

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Findings at or above `--fail-on` that are Likely, Confirmed or reached by untrusted input |
| 2 | Usage error |
| 3 | Refused by a safety rule (for example a release signature that does not match) |
| 4 | Partly done |
| 5 | Internal error |

</details>

## Alerts and approvals

Kestiro tells you when an agent waits for an answer, and about serious findings and
incidents: in Slack, Microsoft Teams, Discord, PagerDuty, by email, on your screen, or
at a web address of yours.

```sh
kestiro alerts add slack-app --slack-channel "#security"
```

- **To answer in Slack**, add a Slack app of your own, as above. People on your list of
  approvers get buttons to approve, deny and stop agents. An action that needs a
  confirmation on a registered device can be denied there, but not approved.
- **A Slack incoming webhook** (`kestiro alerts add slack`) only tells you. It cannot
  take an answer. While the console runs, the message links to the page where you answer.
- **Email** goes over STARTTLS or TLS. Kestiro never sends mail or your mail password in
  plain text.
- **Webhooks** are signed with the [Standard Webhooks](https://www.standardwebhooks.com)
  scheme (`webhook-id`, `webhook-timestamp`, `webhook-signature`), so any Standard
  Webhooks library can check them.

Secrets and personal data are masked in every alert before it leaves your machine,
where Kestiro recognises them.

## Privacy

- **Usage data is off.** `kestiro usage-data show` prints exactly what would be sent
  before you turn it on.
- **Your code stays here**, unless you connect a model at a provider. Then parts of it go
  to that provider, with the passwords, keys and personal data that Kestiro recognises
  masked. With a model on your own computer, nothing leaves it.
- **To check packages** Kestiro asks public lists of known flaws. `--offline` turns that off.

[More about privacy](docs/guides/privacy.md)

### Work without a connection

```sh
kestiro coverage intel sync --ecosystems npm,PyPI,Go   # with internet: complete lists of known flaws
kestiro coverage intel export advisories               # a signed folder, and where its public key is
```

Carry over the folder `advisories` and the public key, the file
`~/.kestiro/keys/evidence_ed25519.pub` of the first computer. Then on the computer
without internet:

```sh
kestiro coverage intel import advisories --key evidence_ed25519.pub
kestiro scan --offline
```

An offline scan says which packages it could check and how old the lists are.

## Free, and Kestiro Cloud

This program is free for every use, production included, and
[stays free](FREE-FEATURES.md). [Kestiro Cloud](https://kestiro.io/pricing) is a separate
product for teams, with its own code. You do not need it.

| | This program | Kestiro Cloud |
| --- | --- | --- |
| Scan, proofs, fixes, Guard, Recovery, Stop agents | yes, all of it | uses this program on your computers |
| Account | none | yes |
| Where your data is | on your computer | what you choose to send, on Kestiro's servers or on [your own](https://kestiro.io/docs/self-hosting) |
| Approvals | terminal, console, your Slack app | also on phones and in a shared console |
| Policies | on each computer | signed once and sent to every linked computer |
| People | your computer's user | organizations, roles, single sign-on |
| Runs on Kestiro's servers | no | yes |
| Support | [issues](https://github.com/codefreex/kestiro/issues) | tickets |

## Editor plugins and libraries

The `editors` folder holds the [VS Code extension](editors/vscode/README.md). It starts
`kestiro lsp` on this computer and shows what the built-in checks of `kestiro scan`
find in the files you have open, saved or not. The editor never goes online: known
flaws in packages come from data that an earlier scan stored. AI review, saved
searches and old commits are only part of `kestiro scan`. The source of a plugin for
JetBrains IDEs is there too, but it [cannot be built yet](editors/jetbrains/README.md).

The `sdks` folder holds the protection libraries for Node, Python, PHP, Go, Java, .NET
and Ruby. They talk only to the local Kestiro program.

You build and install both from this repository; they are in no store yet.

## Questions and answers

**What is Kestiro?**
A free, open-source security layer for code and AI agents, made by Codefreex. One
program scans code, proves and fixes flaws, controls what AI agents do and undoes their
changes. The first release came out on 29 December 2026.

**Does it need an AI model or an account?**
No account. Scanning, Guard and undo work without a model. Reviews by a model, proofs
and fixes need one: your own key, or a model on your computer.

**Does my code leave my computer?**
Not unless you connect a model at a provider or send results to Kestiro Cloud. See
[Privacy](#privacy).

**How is it different from a scanner?**
A scanner ends with a list. Kestiro tries to make each serious flaw happen in a closed
container, and calls it Confirmed only when that worked. Then it writes a fix and runs
your tests on it.

**Which AI agents can it control?**
Claude Code, Cursor, Gemini CLI, Windsurf, GitHub Copilot CLI and opencode are checked
before each action. Your own agents and MCP tools go through `kestiro guard run` or
`kestiro guard proxy`.

**Does it stop every prompt injection?**
No. Guard blocks known kinds and asks a person before risky actions.
What it misses is listed under [Test results](#test-results).

**Can I use it next to the scanner I have?**
Yes. Import its findings with
[`kestiro findings import`](docs/reference/kestiro_findings_import.md): SARIF, Snyk,
Semgrep, SonarQube, Trivy, Dependabot and others.

**What does it cost?**
Nothing, for every use, production included. An AI provider may charge you for a model
that you connect.

## Documentation

- [All guides](docs/README.md): [getting started](docs/guides/getting-started.md),
  [scanning](docs/guides/scanning.md), [proofs](docs/guides/proofs.md),
  [fixing](docs/guides/fixing.md), [Guard](docs/guides/guard.md),
  [recovery](docs/guides/recovery.md), [integrations](docs/guides/integrations.md)
- [Every command](docs/reference/README.md)
- [How releases are built, signed and checked](docs/release.md)
- [What changed](CHANGELOG.md)

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and propose a change. Commits
are signed off (`git commit -s`). We treat each other as
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) says.

**You found a security flaw in Kestiro?** Please do not open an issue. Follow
[SECURITY.md](SECURITY.md).

## Licence

[Apache License 2.0](LICENSE), with the notices in [NOTICE](NOTICE). The name, the logo,
the screenshots, sounds and 3D models have their own terms: [TRADEMARKS.md](TRADEMARKS.md)
and [ASSETS.md](ASSETS.md).
