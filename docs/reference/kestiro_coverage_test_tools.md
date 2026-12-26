# kestiro coverage test tools

Your other security tools that should notice a test

```text
Kestiro can check that another tool of yours, for example Falco, osquery or an
endpoint sensor, notices the tests on this computer. Name the log file it writes.
Kestiro only reads what is added to the file during a test and looks for the
marker of that test.

Usage:
  kestiro coverage test tools [flags]
  kestiro coverage test tools [command]

Available Commands:
  add         Add a tool by the log file it writes
  remove      Remove a tool from the list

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

Use "kestiro coverage test tools [command] --help" for more information about a command.
```

Part of [kestiro coverage test](kestiro_coverage_test.md).

## Commands

- [kestiro coverage test tools add](kestiro_coverage_test_tools_add.md): Add a tool by the log file it writes
- [kestiro coverage test tools remove](kestiro_coverage_test_tools_remove.md): Remove a tool from the list
