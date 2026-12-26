# kestiro profile

Named sets of scan settings, shared with your team

```text
A profile says which checks run, in which order and depth, for how much money, which folders are left
out and what the model review should look at. Kestiro has a few; your own are files in .kestiro/profiles
in the repository, so your team, CI and the console use the same ones and get the same plan.

Use one with kestiro scan --profile <name>. With --diff, the profile is read as it stands before the
change, so a change cannot alter how it is scanned.

Usage:
  kestiro profile [flags]
  kestiro profile [command]

Available Commands:
  list        List the profiles of this project
  new         Write a profile file into the repository
  show        Show what a scan with a profile does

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

Use "kestiro profile [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro profile list](kestiro_profile_list.md): List the profiles of this project
- [kestiro profile new](kestiro_profile_new.md): Write a profile file into the repository
- [kestiro profile show](kestiro_profile_show.md): Show what a scan with a profile does
