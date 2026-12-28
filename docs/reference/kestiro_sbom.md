# kestiro sbom

Generate a software bill of materials and check licenses

```text
Work with the project's software bill of materials (SBOM):

  generate   write a CycloneDX 1.6 or SPDX 2.3 SBOM from the lockfiles and the exact versions in
             manifests, including AI components (model files, models used by name, datasets and
             MCP servers)
  check      check dependencies for known vulnerabilities, malicious or look-alike packages,
             install scripts and license problems
  licenses   list dependency licenses and flag ones that do not fit the project

Supported lockfiles: package-lock.json, pnpm-lock.yaml, yarn.lock, go.mod, go.sum, requirements*.txt,
poetry.lock, uv.lock, Pipfile.lock, composer.lock, Gemfile.lock, Cargo.lock, pom.xml, gradle.lockfile and
packages.lock.json.

Without a lockfile, the exact versions in package.json, composer.json, Gemfile, pyproject.toml, Pipfile,
Cargo.toml, build.gradle(.kts), gradle/libs.versions.toml, .csproj, .fsproj, .vbproj and
Directory.Packages.props are used. Ranges are not guessed: the output says which files have packages that
are missing from the result, and how to get their lockfile.

Usage:
  kestiro sbom [command]

Available Commands:
  cbom        List the cryptography the project uses as a CycloneDX 1.6 CBOM
  check       Check dependencies for vulnerabilities, malicious packages and license problems
  generate    Write a CycloneDX or SPDX SBOM
  licenses    List dependency licenses and flag ones that do not fit the project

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

Use "kestiro sbom [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro sbom cbom](kestiro_sbom_cbom.md): List the cryptography the project uses as a CycloneDX 1.6 CBOM
- [kestiro sbom check](kestiro_sbom_check.md): Check dependencies for vulnerabilities, malicious packages and license problems
- [kestiro sbom generate](kestiro_sbom_generate.md): Write a CycloneDX or SPDX SBOM
- [kestiro sbom licenses](kestiro_sbom_licenses.md): List dependency licenses and flag ones that do not fit the project
