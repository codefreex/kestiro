# kestiro sbom generate

Write a CycloneDX or SPDX SBOM

```text
Write a CycloneDX or SPDX SBOM

Usage:
  kestiro sbom generate [path] [flags]

Examples:
  kestiro sbom generate -o sbom.cdx.json
  kestiro sbom generate --format spdx -o sbom.spdx.json

Flags:
      --format string    cyclonedx or spdx (default "cyclonedx")
      --no-ai            leave out AI components
      --no-licenses      do not read installed packages to fill in missing licenses
  -o, --output string    write to this file instead of standard output
      --version string   version of this project to record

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
