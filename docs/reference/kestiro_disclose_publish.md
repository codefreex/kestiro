# kestiro disclose publish

Make the public page of one flaw, after the fix or the disclosure date

```text
Writes the page, the list of findings, the CVE table, a badge and a short text for your own channels as files.
Nothing is uploaded. It is refused before the fix is out or the disclosure date has passed, and where the
programme does not allow publishing.

Usage:
  kestiro disclose publish <report> [flags]

Flags:
      --preview string   only write the page to this file and look at it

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
