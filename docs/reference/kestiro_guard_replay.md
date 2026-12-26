# kestiro guard replay

Replay a recorded session without calling any tool

```text
Step through a recorded session using the recorded arguments and results. No tool is ever called.
The session is checked first; a session that was changed is not replayed.

With --policy, every recorded call is decided again under that policy file (treated as signed and enforcing)
and the decisions that would change are listed. Use it to try a policy change against real traffic.

Usage:
  kestiro guard replay <session> [flags]

Flags:
      --policy string   decide every recorded call again under this policy file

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

Part of [kestiro guard](kestiro_guard.md).
