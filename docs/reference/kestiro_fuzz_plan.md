# kestiro fuzz plan

List the fuzz targets, and parsers that have none yet with a starting harness

```text
Lists the fuzz targets already in the project, then functions that read raw input (Parse..., Decode...,
parse_...) and have no fuzz target yet, each with a starting harness you can review and save. It reads
Go, C, C++, Rust, C#, PHP, Ruby, Python, JavaScript and TypeScript. Nothing is written to the project.

Usage:
  kestiro fuzz plan [flags]

Examples:
  kestiro fuzz plan
  kestiro fuzz plan --show-harness

Flags:
      --show-harness   print a starting harness for each suggestion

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

Part of [kestiro fuzz](kestiro_fuzz.md).
