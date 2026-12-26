# kestiro packages update

Download the latest lists of malicious packages and vulnerabilities

```text
Download the OSV lists for npm and PyPI (malicious-package reports and vulnerabilities) into
~/.kestiro/pkgfw. The firewall, check and watch use them. The previous lists stay in place if a
download fails.

Usage:
  kestiro packages update [flags]

Flags:
      --ecosystem string   which lists to download (default "npm,pypi")
      --source string      where the OSV exports are published (default "https://osv-vulnerabilities.storage.googleapis.com")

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

Part of [kestiro packages](kestiro_packages.md).
