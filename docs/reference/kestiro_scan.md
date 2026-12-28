# kestiro scan

Scan code, secrets, dependencies, config and AI tooling

```text
Scan a project for security problems: secrets, vulnerable or malicious dependencies, risky code
(injection, unsafe execution, SSRF, path traversal, weak crypto, disabled TLS checks, JWT and CORS mistakes),
Docker, Compose, Kubernetes, Terraform and nginx settings, CI pipelines, AI features and model files,
front-end code and bundles, and WordPress or Shopify code.

The pattern checks run locally and cost nothing. If a model is set up (kestiro models connect), a model
review also reads your entry points and the flagged files, within your budget; use --plan to see the
cost first. Findings are stored so a re-scan only reports what is new.

Proof labels: Likely means two signals agree (for example an exact key format, an advisory for the exact
version, or the model review agreeing with a pattern check). Unconfirmed means one signal. A finding is only
shown as Confirmed after it was reproduced with a signed proof.

--fail-on counts the open findings that are Likely or Confirmed, and those where Kestiro followed untrusted
input all the way to the dangerous line, which needs no model. Kestiro says how many others at that severity
did not count; --fail-on-unconfirmed counts them too. Findings that somebody dismissed or accepted, or that
were not reproduced, never count. When a check could not run, for example because the advisory lists did not
answer, --fail-on ends with exit code 4 and says what is missing. Leaving the lists out with --offline is a
choice and not a failure.

After the scan Kestiro tries to reproduce the critical and high findings by itself, within the same budget.
That needs a model and Docker (or stronger isolation): your project's packages are installed and a new test
runs in isolation with the network off. Without them the scan still finishes and says what to do next. A
finding that could not be reproduced this way stays open. Use --verify=false to skip this step.

Scope, suppressions and context files are read from paths you give or from your own project settings in
~/.kestiro, never from the scanned repository unless you pass --repo-config.

Usage:
  kestiro scan [path] [flags]

Examples:
  kestiro scan
  kestiro scan ./services/api --only code,secrets
  kestiro scan --diff origin/main --format sarif -o kestiro.sarif --fail-on high
  kestiro scan --plan
  kestiro scan --resume scn_3f2a... --budget 10
  kestiro scan --verify=false
  kestiro scan --upload

Flags:
      --artifact string         scan a built package or image file (npm .tgz, .tar, .tar.gz, .zip, .jar, .whl, .nupkg or a container image tar) without running it
      --context string          file with extra background for the model review, such as a threat model or notes
      --diff string             only scan files changed since this git ref, plus the files they import
      --fail-on string          exit 1 if a finding at or above this severity (critical, high, medium, low) is Likely, Confirmed or reached by untrusted input
      --fail-on-unconfirmed     with --fail-on, count every open finding at that severity, Unconfirmed ones too
      --format string           report format: md, json, sarif, html, pdf or docx (default "md")
      --history                 also search git history for secrets that were committed and later removed
      --history-depth int       how many commits --history reads (default 500)
      --library                 for libraries: also treat the arguments of public Java methods as untrusted (more findings, more of them false)
      --no-review               skip the model review even when a model is set up
      --only string             comma-separated checks: code, secrets, deps, config, ci, ai, mcp, frontend, cms (default: all)
  -o, --output string           write the report to this file instead of standard output
      --passes int              scan this many times (1 to 5) and merge the results; each finding notes how many passes found it (default 1)
      --plan                    show the files, model review batches and cost range, then stop without spending
      --profile string          use a named set of scan settings (see kestiro profile list); other flags still win
      --repo-config             also read settings, scope and suppressions from the scanned repository's .kestiro folder
      --resume string           continue an interrupted scan; finished model review batches are not repeated
      --review-max-files int    most files the model review reads (default 300)
      --rules string            your own rules file or folder for --with semgrep or opengrep
      --scope string            file listing out-of-scope paths, checks, kinds or CWEs
      --suppressions string     file of accepted risks, each with a reason, an approver and an expiry at most 90 days away
      --upload                  also send the findings to your Kestiro Cloud organization (needs kestiro cloud login or link)
      --verify                  reproduce the critical and high findings in isolation after the scan, within the budget (--verify=false to skip) (default true)
      --verify-max int          most findings to reproduce after one scan (default 10)
      --verify-minutes int      stop starting new ones after this many minutes (default 30)
      --verify-sandbox string   isolation to use: auto, microvm, gvisor or docker (default "auto")
      --with strings            also run these installed scanners as separate programs and add what they find as unconfirmed: gitleaks, trivy, osv-scanner, checkov, semgrep, opengrep

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro](kestiro.md).
