# kestiro coverage intel

Threat intelligence: match public advisories to your dependencies

```text
Pulls public advisories (OSV.dev, GitHub Advisory Database, NVD), the CISA
list of vulnerabilities exploited in the wild and FIRST exploit likelihood
scores, keeps one record per real vulnerability, and matches them against the
lockfiles in your project. New matches raise alerts; a flaw that is being
exploited in the wild is raised to "Act now".

Only public sources are used, each can be turned off, and nothing is sent
except package names and versions (see kestiro coverage intel sources). For
machines without internet access, export a signed bundle on a connected
machine and import it.

Usage:
  kestiro coverage intel [command]

Aliases:
  intel, advisories

Examples:
  kestiro coverage intel check
  kestiro coverage intel check --save --internet-exposed
  kestiro coverage intel sources disable github
  kestiro coverage intel export ./advisories-2026-12-20
  kestiro coverage intel import ./advisories-2026-12-20

Available Commands:
  alerts      List early-warning alerts for this project
  check       Match advisories to this project's dependencies
  export      Write every stored advisory to a signed offline bundle
  import      Import a signed offline bundle, or a feed file from one source
  show        Show one advisory (GHSA, CVE or OSV identifier)
  sources     Show where threat information comes from, and turn sources on or off
  sync        Update advisories for this project's dependencies without matching
  watch       Keep checking for new advisories and open findings and alerts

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

Use "kestiro coverage intel [command] --help" for more information about a command.
```

Part of [kestiro coverage](kestiro_coverage.md).

## Commands

- [kestiro coverage intel alerts](kestiro_coverage_intel_alerts.md): List early-warning alerts for this project
- [kestiro coverage intel check](kestiro_coverage_intel_check.md): Match advisories to this project's dependencies
- [kestiro coverage intel export](kestiro_coverage_intel_export.md): Write every stored advisory to a signed offline bundle
- [kestiro coverage intel import](kestiro_coverage_intel_import.md): Import a signed offline bundle, or a feed file from one source
- [kestiro coverage intel show](kestiro_coverage_intel_show.md): Show one advisory (GHSA, CVE or OSV identifier)
- [kestiro coverage intel sources](kestiro_coverage_intel_sources.md): Show where threat information comes from, and turn sources on or off
- [kestiro coverage intel sync](kestiro_coverage_intel_sync.md): Update advisories for this project's dependencies without matching
- [kestiro coverage intel watch](kestiro_coverage_intel_watch.md): Keep checking for new advisories and open findings and alerts
