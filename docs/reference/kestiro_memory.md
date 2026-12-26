# kestiro memory

See and manage what Kestiro has learned from fixes and your decisions

```text
Kestiro remembers two things on this computer:

  Fix memory: how earlier findings were fixed (root cause, a summary of the change
  with secrets removed, and whether the failing test passed afterwards). When a
  similar finding is fixed, the best 3 earlier fixes that passed every check are
  shown to the fixing model as reference. An entry is retired after 5 fixes that
  reused it did not pass every check.

  Remembered decisions: when you mark a finding "not reproduced" or accept its
  risk, the same code flagged by the same rule later gets the same decision, with
  a note in its history saying why and how to undo it.

Memory stays in this project unless you turn on sharing across your projects,
and it is never shared across organizations. Benchmark runs freeze it.

Usage:
  kestiro memory [command]

Examples:
  kestiro memory list
  kestiro memory show mem_3f2a...
  kestiro memory forget pat_91c0...
  kestiro memory stats --all-projects
  kestiro memory export -o memory.json
  kestiro memory settings --share-across-projects on

Available Commands:
  export      Write fix memory as JSON (secrets were removed when it was saved)
  forget      Forget an entry or a remembered decision, or all fix memory of this project
  list        List fix memory entries and remembered decisions for this project
  restore     Bring back a retired fix memory entry
  settings    Show or change fix memory settings
  show        Show one fix memory entry (mem_...) or remembered decision (pat_...)
  stats       Count what fix memory holds and how often reuse helped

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

Use "kestiro memory [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro memory export](kestiro_memory_export.md): Write fix memory as JSON (secrets were removed when it was saved)
- [kestiro memory forget](kestiro_memory_forget.md): Forget an entry or a remembered decision, or all fix memory of this project
- [kestiro memory list](kestiro_memory_list.md): List fix memory entries and remembered decisions for this project
- [kestiro memory restore](kestiro_memory_restore.md): Bring back a retired fix memory entry
- [kestiro memory settings](kestiro_memory_settings.md): Show or change fix memory settings
- [kestiro memory show](kestiro_memory_show.md): Show one fix memory entry (mem_...) or remembered decision (pat_...)
- [kestiro memory stats](kestiro_memory_stats.md): Count what fix memory holds and how often reuse helped
