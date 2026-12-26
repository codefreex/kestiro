# kestiro findings variants

Look for the same flaw elsewhere, starting from a confirmed finding

```text
Takes the risky call a confirmed finding is about (for example db.Query built from input, strcpy or
exec.Command) and looks for the same call across the project. Every match is saved as an unconfirmed
finding linked to the confirmed one, with its severity capped at medium until it is verified on its own.

Run it again with --rescan after the fix is merged: matches that are gone are closed as fixed.

Usage:
  kestiro findings variants <finding> [flags]

Examples:
  kestiro variants KST-12
  kestiro variants KST-12 --rescan
  kestiro variants KST-12 --list

Flags:
      --list      list the recorded variants instead of looking again
      --max int   most variants to look for (1 to 200) (default 50)
      --rescan    also close earlier variants that no longer match (after a fix)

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

Part of [kestiro findings](kestiro_findings.md).
