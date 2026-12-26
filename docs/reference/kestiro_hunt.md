# kestiro hunt

Search all your projects for one flaw

```text
Takes one real flaw and looks for it in every project Kestiro knows on this computer: a confirmed finding,
or the risky call that a report from outside describes (a bug bounty report, for example). What it finds is
saved in each project as unconfirmed. The search is kept, and every later scan of any project runs it too.

Usage:
  kestiro hunt [finding] [flags]
  kestiro hunt [command]

Examples:
  kestiro hunt KST-12
  kestiro hunt KST-30 --real
  kestiro hunt --call yaml.load --in python --title "Unsafe YAML load" --cwe CWE-502 --severity high
  kestiro hunt list

Available Commands:
  list        List the kept searches
  remove      Stop running a kept search

Flags:
      --call string       the risky call to look for, such as yaml.load
      --cwe string        with --call: its CWE number
      --in string         with --call: the language (go, python, javascript, java, c, ruby, php, csharp, rust)
      --max int           most places to look for in one project (1 to 200) (default 50)
      --real              start from a finding that is not confirmed, because you know the flaw is real
      --severity string   with --call: how bad it is (critical, high, medium, low)
      --title string      with --call: what the flaw is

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

Use "kestiro hunt [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro hunt list](kestiro_hunt_list.md): List the kept searches
- [kestiro hunt remove](kestiro_hunt_remove.md): Stop running a kept search
