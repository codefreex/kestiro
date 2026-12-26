# kestiro disclose programs

Bug bounty programmes, vendors and maintainers, with their rules

```text
A programme is the written permission of someone else: what is in scope, whether automated tools are allowed,
which safe harbour protects the tester, and whether results may be published. What a programme does not say
counts as no.

Usage:
  kestiro disclose programs [flags]
  kestiro disclose programs [command]

Aliases:
  programs, programmes

Available Commands:
  accept      Accept a change of rules or scope after reading it
  allow       Confirm that a programme allows live tests with Kestiro
  import      Read a programme with its scope
  remove      Remove a programme
  revoke      Take the confirmed permission back
  rules       Write down what a programme allows
  show        Show the rules and scope of a programme
  sync        Read rules and scope again now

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

Use "kestiro disclose programs [command] --help" for more information about a command.
```

Part of [kestiro disclose](kestiro_disclose.md).

## Commands

- [kestiro disclose programs accept](kestiro_disclose_programs_accept.md): Accept a change of rules or scope after reading it
- [kestiro disclose programs allow](kestiro_disclose_programs_allow.md): Confirm that a programme allows live tests with Kestiro
- [kestiro disclose programs import](kestiro_disclose_programs_import.md): Read a programme with its scope
- [kestiro disclose programs remove](kestiro_disclose_programs_remove.md): Remove a programme
- [kestiro disclose programs revoke](kestiro_disclose_programs_revoke.md): Take the confirmed permission back
- [kestiro disclose programs rules](kestiro_disclose_programs_rules.md): Write down what a programme allows
- [kestiro disclose programs show](kestiro_disclose_programs_show.md): Show the rules and scope of a programme
- [kestiro disclose programs sync](kestiro_disclose_programs_sync.md): Read rules and scope again now
