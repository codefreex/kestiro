# kestiro bench page

Make or check a results page from signed results

```text
Makes a new version of a results page from signed result folders: a web page, a
text page and the data. It keeps the history of every result and shows where a
newer one is worse. A result is refused when its signature or its numbers do not
hold, or when it has no baseline. A result that the last version showed can only
be left out with a reason (--withdraw).

--check makes the page again from the results and compares every byte.

Usage:
  kestiro bench page [page folder] [flags]

Examples:
  kestiro bench page --results docs/benchmarks/results --out docs/benchmarks/page/v2 --before docs/benchmarks/page/v1
  kestiro bench page --check docs/benchmarks/page/v2 --results docs/benchmarks/results --key docs/benchmarks/kestiro-benchmark.pub

Flags:
      --before string          folder of the last version
      --check                  check a page instead of making one
      --key strings            publisher's public key (base64 or file)
      --out string             new folder for this version
      --permissions string     file with decisions to publish measurements of tools whose terms leave it open
      --results string         folder with the signed results
      --withdraw stringArray   leave out a result of the last version: digest=reason

Global Flags:
      --baseline string   baseline to compare with, or several separated by commas: no-guard, claude-code, codex-cli, gemini-cli, mini-swe-agent, bandit, gosec, opengrep, semgrep
      --budget float      spending cap for this command in USD (default 5)
      --config string     config file (default ~/.kestiro/config.yaml)
      --json              machine-readable output
      --model string      model for this command, as provider:model
      --no-color          plain output
      --no-update         never contact the update server
      --offline           no network except the local model endpoint
      --project string    project folder (default: current folder)
  -v, --verbose count     more logging (-v, -vv)
      --yes               answer yes to confirmations (never skips scope checks)
```

Part of [kestiro bench](kestiro_bench.md).
