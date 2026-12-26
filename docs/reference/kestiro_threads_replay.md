# kestiro threads replay

Run a thread again from its recording and compare its actions

```text
Runs a thread again with the AI answers, decisions and results that were recorded. No model is asked, no tool
runs and nothing changes. The same actions must come out; any difference is listed and ends with exit code 1.
The recording is checked first: one that was changed later is not replayed.

Usage:
  kestiro threads replay <thread-id> [flags]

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

Part of [kestiro threads](kestiro_threads.md).
