# Kestiro documentation

The guides are also on [kestiro.io/docs](https://kestiro.io/docs), together with
the pages about Kestiro Cloud.

<img src="images/overview.webp" alt="The overview of the console: what is connected, what waits for a person, and the first three steps" width="1440">

<sub>The overview of the console, `kestiro ui`, with sample data.</sub>

## Start

| Guide | What it answers |
| --- | --- |
| [Install](guides/install.md) | How to install, update and remove the program |
| [Getting started](guides/getting-started.md) | Your first scan, your first fix and a guarded coding agent |
| [Support](guides/support.md) | Where to get help, and what to send us |

## Find, prove and fix

| Guide | What it answers |
| --- | --- |
| [Scanning](guides/scanning.md) | What a scan checks, how to limit it, and what makes a build fail |
| [Confirmed findings and proofs](guides/proofs.md) | What Confirmed, Likely and Unconfirmed mean |
| [How Kestiro reproduces findings](reproducing-findings.md) | What runs, where, what it may reach, and the limits |
| [Fixing](guides/fixing.md) | How a fix is written and tested, and what stays your decision |
| [From a fix to production](fixes-and-deploys.md) | Pull requests, merging, taking a fix back, and checking after a deploy |

## Guard AI agents and undo what they did

| Guide | What it answers |
| --- | --- |
| [Guard](guides/guard.md) | How agent actions are checked, held, blocked and recorded |
| [Approvals and Stop agents](guides/approvals.md) | How people answer, and how to stop everything |
| [Recovery](guides/recovery.md) | How to undo changes to files, databases and stores |
| [Threads](guides/threads.md) | How to give Kestiro a job in plain words |

## Setup and reference

| Page | What it answers |
| --- | --- |
| [Every command](reference/README.md) | Options, examples and output of each command |
| [Models and your own keys](guides/ai-credits.md) | Which model does the work, and who pays for it |
| [Integrations](guides/integrations.md) | Builds, code hosts, Slack and other alerts, findings from other scanners |
| [Privacy and data](guides/privacy.md) | What leaves your computer |
| [Output formats](schemas) | JSON Schema of each command's `--json` output |
| [Releases](release.md) | How a release is built, signed and checked |
| [Benchmarks](benchmarks/README.md) | How we measure, the results, and how to repeat them |

## For people who change Kestiro

[CONTRIBUTING.md](../CONTRIBUTING.md) says how to build and test it. The
screenshots in `images` show sample data; `web/console/e2e/pictures.mjs` makes
them from the running program.
