# kestiro skills

Manage the skills Kestiro's agent may load

```text
A skill is a folder with a SKILL.md file: a short guide the agent can load for one kind of job
(for example a dependency review). Built-in skills ship with Kestiro. Others install from a git
repository pinned to a full commit, from a folder, or from a signed registry, and start turned
off. Nothing in a skill is run when it is installed, and a repository's own .kestiro folder is
never loaded on its own.

Usage:
  kestiro skills [flags]
  kestiro skills [command]

Available Commands:
  add         Install a skill from a pinned commit or a folder (it starts turned off)
  browse      List what a signed registry offers
  disable     Turn a skill off
  enable      Turn a skill on
  export      Write a skill's folder as a zip file
  install     Install a skill or a Guard policy from a signed registry
  list        List skills
  registry    Choose the signed registries you trust, or publish one
  remove      Remove an installed skill
  show        Show a skill's details and instructions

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

Use "kestiro skills [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro skills add](kestiro_skills_add.md): Install a skill from a pinned commit or a folder (it starts turned off)
- [kestiro skills browse](kestiro_skills_browse.md): List what a signed registry offers
- [kestiro skills disable](kestiro_skills_disable.md): Turn a skill off
- [kestiro skills enable](kestiro_skills_enable.md): Turn a skill on
- [kestiro skills export](kestiro_skills_export.md): Write a skill's folder as a zip file
- [kestiro skills install](kestiro_skills_install.md): Install a skill or a Guard policy from a signed registry
- [kestiro skills list](kestiro_skills_list.md): List skills
- [kestiro skills registry](kestiro_skills_registry.md): Choose the signed registries you trust, or publish one
- [kestiro skills remove](kestiro_skills_remove.md): Remove an installed skill
- [kestiro skills show](kestiro_skills_show.md): Show a skill's details and instructions
