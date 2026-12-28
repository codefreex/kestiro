# kestiro coverage intel check

Match advisories to this project's dependencies

```text
Reads the project's lockfiles (Cargo.lock, Gemfile.lock, Pipfile.lock, bun.lock, composer.lock, constraints.txt, go.mod, gradle.lockfile, npm-shrinkwrap.json, package-lock.json, packages.lock.json, pdm.lock, pnpm-lock.yaml, poetry.lock, pom.xml, requirements-dev.txt, requirements-lock.txt, requirements-prod.txt, requirements-test.txt, requirements.lock, requirements.txt, requirements_dev.txt, uv.lock, yarn.lock)
and, without a lockfile, the exact versions in manifests such as package.json and build.gradle,
updates advisories from the enabled sources (unless --no-sync or --offline),
and lists every dependency with a known flaw, ranked by how exposed you are.
"Used by your code" means an import of the package was found, not that the
flawed function is called.

--save records each match as a finding (KST-n). Exit code 1 when a match is at
or above --fail-on.

Usage:
  kestiro coverage intel check [flags]

Flags:
      --fail-on string                   exit 1 when a match is at or above this severity
      --handles-money-or-personal-data   this project handles money or personal data (raises scores)
      --include-dev                      also check development-only dependencies
      --internet-exposed                 this project is reachable from the internet (raises scores)
      --no-sync                          use only advisories already stored
      --nvd int                          also fetch up to this many CVE records from NVD for matches without a score (slow without NVD_API_KEY)
      --save                             record matches as findings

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

Part of [kestiro coverage intel](kestiro_coverage_intel.md).
