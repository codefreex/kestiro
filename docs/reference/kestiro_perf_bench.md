# kestiro perf bench

Time a command before and after your change

```text
Run a command from an older version of your code and from the current folder,
in turns, and compare the times. The older version is checked out into a
temporary folder that is removed afterwards. Your folder is not changed.

--setup runs once in both folders first, for example to install or build. Give
--before and --after to compare two commands in the current folder.

Usage:
  kestiro perf bench [flags]

Examples:
  kestiro perf bench --base main --setup "npm ci" --command "npm run build"
  kestiro perf bench --base HEAD~1 --command "go run ./cmd/import testdata/big.csv" --runs 30
  kestiro perf bench --before "./app-1.4 --self-test" --after "./app-1.5 --self-test"

Flags:
      --after string     command for the new side
      --base string      version to compare with: a branch, tag or commit
      --before string    command for the old side
      --command string   command to time
      --limit float      smallest slowdown to report, in percent (default 10)
      --runs int         how often to run each side (default 20)
      --setup string     command to run once in both folders first
      --strict           also fail when the measurements do not settle it
      --warmup int       runs that do not count, first (default 1)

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

Part of [kestiro perf](kestiro_perf.md).
