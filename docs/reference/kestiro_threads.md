# kestiro threads

List, show and continue threads

```text
Threads are conversations with Kestiro: jobs you gave it in plain words (kestiro ask, or a thread in the console).
Each keeps its plan, answers, actions, approvals and spending.

Usage:
  kestiro threads [flags]
  kestiro threads [command]

Available Commands:
  list        List threads, newest first
  replay      Run a thread again from its recording and compare its actions
  resume      Continue a thread with a follow-up message, or retry it after a failure
  show        Show one thread: plan, answers, actions and findings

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

Use "kestiro threads [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro threads list](kestiro_threads_list.md): List threads, newest first
- [kestiro threads replay](kestiro_threads_replay.md): Run a thread again from its recording and compare its actions
- [kestiro threads resume](kestiro_threads_resume.md): Continue a thread with a follow-up message, or retry it after a failure
- [kestiro threads show](kestiro_threads_show.md): Show one thread: plan, answers, actions and findings
