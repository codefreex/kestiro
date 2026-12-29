# Scanning

What a scan checks, how to limit it, what it costs, and how to run it on every change.

```sh
kestiro scan
```

## What it checks

| Check | Looks for |
| --- | --- |
| `code` | Injection, unsafe execution, path traversal, weak encryption, missing checks and similar flaws |
| `secrets` | Passwords and keys in files, and with `--history` in old commits |
| `deps` | Packages with known flaws, and packages known to be malicious |
| `config` | Docker, Compose, Kubernetes, Terraform and nginx settings |
| `ci` | Build files that let strangers run commands or read secrets |
| `ai` | AI features and model files |
| `mcp` | Settings of agent tools |
| `frontend` | Code and bundles that reach the browser |
| `cms` | WordPress and Shopify code |

Choose some of them with `--only`:

```sh
kestiro scan ./services/api --only code,secrets
```

## The model review

When a model is connected, it reads your entry points and the files that were flagged. It works inside a budget of 5 US dollars for each command; change it with `--budget`.

```sh
kestiro scan --plan
kestiro scan --budget 2
kestiro scan --no-review
```

`--plan` shows the files and the cost range and stops. `--no-review` leaves the model out.

Passwords, keys and personal data are masked before anything goes to a model, where Kestiro recognises them.

## Proofs after the scan

The scan then tries to reproduce the critical and high findings, in isolation. See [Confirmed findings and proofs](proofs.md).

## Only what changed

```sh
kestiro scan --diff origin/main
kestiro watch
```

`--diff` checks the files that changed since a branch, and the files they import. It also follows untrusted input from the rest of the project into the changed files, and out of them. `kestiro watch` scans again while you work; its model review is off, so it does not spend money in the background.

## In a build

`--fail-on` ends the scan with code 1 when a finding at or above a severity counts. These count:

- Confirmed and Likely findings.
- Unconfirmed findings where Kestiro followed untrusted input, such as a part of a request, all the way to the dangerous line. This works without an AI model.

Findings that somebody dismissed or accepted, and those that were not reproduced, never count.

```sh
kestiro scan --diff origin/main --format sarif -o kestiro.sarif --fail-on high
```

When other open findings at that severity did not count, the scan says how many and why. With `--json` the same is in `fail_on`. Add `--fail-on-unconfirmed` to count all of them:

```sh
kestiro scan --fail-on high --fail-on-unconfirmed
```

A scan that could not check everything is not a pass. When the advisory lists did not answer, the model review did not run, or a group of checks stopped because of an error, `--fail-on` ends with code 4 and says what is missing; with `--json` it is in `not_run` under `fail_on`. Code 4 wins over code 1, and the message still names the findings that count. With `--offline` you chose to leave the lists out, so packages without stored data are only noted.

A large WordPress or Joomla site can have more parts than one scan may ask the public NVD list about: 40, or 360 with a free key in `NVD_API_KEY`. The scan names how many were left out and does not fail because of them. The next scan on the same computer asks about those first. On a build machine that starts empty every time, set the key, or keep Kestiro's cache folder between builds; otherwise the same parts are left out each time. A free Wordfence key in `WORDFENCE_API_KEY` has no such limit for WordPress.

`kestiro ci init` writes the whole build file. See [Integrations](integrations.md).

## Accept a risk

Some findings are true and you decide to live with them. Give each one a reason, a name and an end date in a file, and pass it with `--suppressions`. The end date is at most 90 days away, so that somebody looks again.

## What the scan does not trust

Files in the project are data. A text in them that is worded as an instruction for Kestiro is not followed, and settings inside the project are read only when you pass `--repo-config`.

A scan that finds nothing is not a promise that there is nothing. It says which checks ran and what was left out.
