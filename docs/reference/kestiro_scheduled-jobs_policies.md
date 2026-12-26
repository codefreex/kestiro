# kestiro scheduled-jobs policies

List the Guard policies a job can use

```text
Lists the Guard policies a scheduled job can use. The policies in force on this computer always
apply. The one you choose for a job applies on top of them, so it can only make the job stricter.
Changing a policy pauses the jobs that use it until you review them again.

Usage:
  kestiro scheduled-jobs policies [flags]
  kestiro scheduled-jobs policies [command]

Available Commands:
  add         Check a Guard policy file and let jobs use it
  remove      Remove a policy you added (jobs that use it are paused)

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

Use "kestiro scheduled-jobs policies [command] --help" for more information about a command.
```

Part of [kestiro scheduled-jobs](kestiro_scheduled-jobs.md).

## Commands

- [kestiro scheduled-jobs policies add](kestiro_scheduled-jobs_policies_add.md): Check a Guard policy file and let jobs use it
- [kestiro scheduled-jobs policies remove](kestiro_scheduled-jobs_policies_remove.md): Remove a policy you added (jobs that use it are paused)
