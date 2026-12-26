# kestiro watch

Scan continuously on commit or schedule

```text
Keep scanning a project while you work. When files change, only those files (and the files they
import) are scanned again, which usually takes a second or two. With --on-commit, each new commit's files
are scanned. With --interval, a full scan also runs on that schedule. New findings are printed as they
appear and stored like any scan.

The model review is off in watch mode so it never spends money in the background; add --review to turn it
on (each run is still limited by your budget). Stop with Ctrl+C.

Usage:
  kestiro watch [path] [flags]

Examples:
  kestiro watch
  kestiro watch --on-commit
  kestiro watch --interval 1h --only code,secrets,deps

Flags:
      --interval duration   also run a full scan this often (for example 1h); off by default
      --on-commit           scan the files of each new commit instead of every saved change
      --only string         comma-separated checks to run (default: all)
      --poll duration       how often to look for changed files (default 2s)
      --review              allow the model review on each run (spends from your budget)
      --skip-initial        do not run a full scan when starting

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
