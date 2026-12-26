# kestiro skills registry

Choose the signed registries you trust, or publish one

```text
A registry is a folder or an https address with skills and Guard policies, an index with the hash
of every file, and the signatures of its maintainers. You decide whose keys you trust and how many
of them have to sign. Kestiro's own registry needs two maintainers.

To publish your own: put each skill in skills/<id>/<version>/ and each Guard policy in
guard-policies/<id>/<version>/, then run build, and have each maintainer run sign. The same folder
always builds the same index, so every maintainer can check what the others signed.

Usage:
  kestiro skills registry [flags]
  kestiro skills registry [command]

Available Commands:
  add         Trust a registry and its maintainers' keys
  build       Write the index of a registry folder (then sign it)
  keygen      Make a maintainer's signing key
  list        List the registries
  remove      Stop trusting a registry (what you installed stays)
  sign        Add a maintainer's signature to the index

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

Use "kestiro skills registry [command] --help" for more information about a command.
```

Part of [kestiro skills](kestiro_skills.md).

## Commands

- [kestiro skills registry add](kestiro_skills_registry_add.md): Trust a registry and its maintainers' keys
- [kestiro skills registry build](kestiro_skills_registry_build.md): Write the index of a registry folder (then sign it)
- [kestiro skills registry keygen](kestiro_skills_registry_keygen.md): Make a maintainer's signing key
- [kestiro skills registry list](kestiro_skills_registry_list.md): List the registries
- [kestiro skills registry remove](kestiro_skills_registry_remove.md): Stop trusting a registry (what you installed stays)
- [kestiro skills registry sign](kestiro_skills_registry_sign.md): Add a maintainer's signature to the index
