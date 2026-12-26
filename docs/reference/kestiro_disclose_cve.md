# kestiro disclose cve

Ask for a CVE number for one accepted flaw

```text
Writes the CVE record and the answers for the request form to files, or with --github asks GitHub through the
advisory (this needs the maintainers' right in the repository).

Usage:
  kestiro disclose cve <report> [flags]

Flags:
      --github   ask through the GitHub advisory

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

Part of [kestiro disclose](kestiro_disclose.md).
