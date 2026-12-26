# kestiro packages

Block malicious and brand-new packages before they install

```text
The package firewall sits between npm or pip and the public registries. It refuses releases
reported as malicious and holds back releases younger than a set age (48 hours by default), which is
where hijacked versions hide. Installs then fall back to the newest acceptable release; a direct
request for a refused release fails with the reason.

Kestiro ships a small built-in list of known malicious releases. Download the full OSV list of
malicious packages and vulnerabilities with kestiro packages update.

Usage:
  kestiro packages [command]

Examples:
  kestiro packages update
  kestiro packages serve
  kestiro packages check npm:event-stream@3.3.6
  kestiro packages check --lockfile package-lock.json
  kestiro packages watch --every 30m

Available Commands:
  check       Check packages or a lockfile against the firewall rules
  log         Show packages the firewall refused or warned about
  serve       Run the package firewall for npm and pip
  update      Download the latest lists of malicious packages and vulnerabilities
  watch       Open a finding when a new advisory affects a dependency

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

Use "kestiro packages [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro packages check](kestiro_packages_check.md): Check packages or a lockfile against the firewall rules
- [kestiro packages log](kestiro_packages_log.md): Show packages the firewall refused or warned about
- [kestiro packages serve](kestiro_packages_serve.md): Run the package firewall for npm and pip
- [kestiro packages update](kestiro_packages_update.md): Download the latest lists of malicious packages and vulnerabilities
- [kestiro packages watch](kestiro_packages_watch.md): Open a finding when a new advisory affects a dependency
