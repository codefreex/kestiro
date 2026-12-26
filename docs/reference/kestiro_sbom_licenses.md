# kestiro sbom licenses

List dependency licenses and flag ones that do not fit the project

```text
List the license of every dependency, grouped by kind, and flag licenses that do not fit the project.
For a proprietary project (no open-source license, "UNLICENSED" or a private package) GPL, AGPL and SSPL are
flagged as high. Licenses are read from lockfiles and from installed packages on this machine (node_modules,
the Go module cache, Cargo registry, virtualenvs, NuGet and Maven caches); nothing is sent over the network.

Usage:
  kestiro sbom licenses [path] [flags]

Aliases:
  licenses, licences

Flags:
      --all              list every package with its license
      --fail-on string   exit 1 if a license problem is at or above this severity
      --policy string    auto (from the project's license), proprietary or open-source (default "auto")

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
