# kestiro sbom check

Check dependencies for vulnerabilities, malicious packages and license problems

```text
Check the project's dependencies (or an existing SBOM file) against the OSV advisory database, which
includes known malicious packages. It also flags names that imitate popular packages, npm packages that
run code when installed, and licenses that do not fit the project.

Advisory results are cached in ~/.kestiro/cache/osv; with --offline only the cache is used.
Exit code 1 when a problem is at or above --fail-on (default high), and 4 when packages could not be looked
up because the database did not answer. With --fail-on none neither happens.

Usage:
  kestiro sbom check [path] [flags]

Examples:
  kestiro sbom check
  kestiro sbom check --sbom vendor-sbom.cdx.json --fail-on critical
  kestiro sbom check --policy proprietary

Flags:
      --fail-on string   exit 1 if a problem is at or above this severity (or none) (default "high")
      --no-licenses      do not read installed packages to fill in missing licenses
      --policy string    license policy: auto (from the project's license), proprietary or open-source (default "auto")
      --sbom string      check this CycloneDX or SPDX JSON file instead of the project's lockfiles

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

Part of [kestiro sbom](kestiro_sbom.md).
