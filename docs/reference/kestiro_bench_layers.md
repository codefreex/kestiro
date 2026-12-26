# kestiro bench layers

Layered protection test suite: which layer stops each step of an attack

```text
Plays written-down attacks against a made-up web shop on this computer, protected
by Kestiro: in front of the app, inside it, on the server, around the coding
agent, at package installs, with tripwires and with recovery. The report says
which layer dealt with each step, how long that took, what was undone, and how
many ordinary actions were stopped. It runs again with each layer switched off,
and without any protection.

Everything listens on 127.0.0.1 only, nothing is downloaded, and no step
contains anything that could harm a real system.

Usage:
  kestiro bench layers [flags]

Examples:
  kestiro bench layers
  sudo kestiro bench layers --real-sensor

Flags:
      --out string    new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)
      --real-sensor   watch program starts with the real server sensor (Linux, as root)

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
