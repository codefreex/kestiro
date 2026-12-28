# kestiro guard notices

List and answer what Guard noticed about your agents

```text
Guard notices unusual behaviour, two agents changing the same thing, ids the agent was not shown, orders
saved in an agent's memory, and browser steps outside your rules, when your policy asks for it.

Answer "normal" when the agent should do this: Guard then remembers it for this agent. Answer "problem" when
it should not. Answering needs an interactive terminal, so an agent cannot answer for itself.

Usage:
  kestiro guard notices [flags]
  kestiro guard notices [command]

Examples:
  kestiro guard notices
  kestiro guard notices answer 12 normal

Available Commands:
  answer      Say whether something Guard noticed is normal or a problem

Flags:
      --agent string   only this agent
      --all            include answered ones
      --limit int      most notices to list (default 50)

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

Use "kestiro guard notices [command] --help" for more information about a command.
```

Part of [kestiro guard](kestiro_guard.md).

## Commands

- [kestiro guard notices answer](kestiro_guard_notices_answer.md): Say whether something Guard noticed is normal or a problem
