# kestiro fix deployed

After a deploy: run the proofs again on the deployed system

```text
Run this after every deploy, from your terminal or your pipeline. Kestiro runs the check that showed each
flaw again, on the system or the version you just deployed, and marks the finding Fixed in production only when
the check ran and did not show the flaw. When the flaw is still there, the finding is open again.

Findings from live tests are checked on the running system. It must be registered and proven to be yours
(kestiro assets add, kestiro assets verify), and only harmless requests are sent to production. Findings in code,
packages and settings are checked in the deployed commit, in isolation.

Without findings it checks every finding with a merged fix, and every flaw that was seen on this target.
It exits with 1 when a flaw is still there and with 4 when something could not be checked.

Usage:
  kestiro fix deployed [finding]... [flags]

Examples:
  kestiro fix deployed --target https://staging.example.com --env staging --commit "$GITHUB_SHA"
  kestiro fix deployed --commit HEAD KST-12
  kestiro fix deployed --target https://www.example.com --env production --i-own-this-production-system \
    --commit "$CI_COMMIT_SHA" --findings kestiro-findings.json

Flags:
      --at-most int                    the most findings to check (default 50)
      --commit string                  the commit that was deployed
      --env string                     environment of the target: lab, staging or production
      --findings string                read findings from a file made with kestiro findings export first (for a pipeline)
      --i-own-this-production-system   confirm you own the production system (harmless checks only)
      --isolation string               isolation to use for tests: auto, microvm, gvisor or docker (default "auto")
      --target string                  address of the deployed system; it must be registered and verified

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

Part of [kestiro fix](kestiro_fix.md).
