# kestiro undo

Undo what a coding agent did to your files

```text
Brings back files, folders, Git branches and stashes that a coding agent changed or deleted, also
after git reset --hard or rm -rf. Kestiro keeps copies before each action of an agent whose hooks are
installed (kestiro guard hooks install), for 14 days.

Without --session it takes the newest agent session that changed this project. --call undoes one step
of a session; its number is in kestiro guard replay. What people changed later is kept: when both
changed the same lines, the current text stays unless you choose with --choose FILE=original.

Nothing is written until a person approves the plan. The undo can itself be undone.

Usage:
  kestiro undo [--session <id>] [--call <step>] [flags]

Flags:
      --approval string      an approved request id
      --approve              approve it yourself (needs an interactive terminal)
      --call string          undo only this step of the session
      --choose stringArray   choice for a file: files/PATH=keep|original|agent|skip (repeatable)
      --preview              show what would happen and change nothing
      --rows                 list every file
      --session string       the agent session to undo (default: the newest one that changed this project)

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

Part of [kestiro](kestiro.md).
