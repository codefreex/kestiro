# kestiro disclose programs import

Read a programme with its scope

```text
Reads a programme from HackerOne, Intigriti or YesWeHack with your own key (kestiro disclose connect), from a
file (the scope export of HackerOne, the brief of Bugcrowd, or a YAML file for any other), or from the
security.txt of a website. Platforms: hackerone, bugcrowd, intigriti, yeswehack, huntr, immunefi, hackenproof, github, vendor.

Usage:
  kestiro disclose programs import [platform] [handle] [flags]

Examples:
  kestiro disclose programs import hackerone acme
  kestiro disclose programs import bugcrowd acme --file brief.json
  kestiro disclose programs import --security-txt example.com

Flags:
      --file string           read the scope from this file
      --security-txt string   read the security.txt of this website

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

Part of [kestiro disclose programs](kestiro_disclose_programs.md).
