# kestiro scheduled-jobs

Custom agents that run on a schedule, on each pull request or on an event

```text
A scheduled job starts a Kestiro thread on a schedule (cron with a time zone, at least five
minutes apart), on each new pull request in a repository, or when something happens: a new finding,
a finding close to its due date, a new dependency advisory, an advisory about a flaw that is being
exploited, an action that Guard holds, an incident, or a restore check that failed.

You choose its scope, skills, extensions, Guard policy, the most it can do on its own, its budget,
and how many pull requests, protection rules and database rows a run may make. A run that would go
over one of these stops, and the job is paused until you resume it. So does a job that fails several
times in a row. The people on your alert channels are told (kestiro alerts).

A job starts paused and runs only after you review it. Changing anything a review covers pauses it
again: its settings, a new version of a skill or extension, the Guard policy, and the model.
Stop agents (kestiro guard kill) stops every running job within a second.

Jobs run while kestiro ui, kestiro scheduled-jobs serve or kestiro service is running. kestiro scheduled-jobs run
starts one run here and now.

Usage:
  kestiro scheduled-jobs [flags]
  kestiro scheduled-jobs [command]

Available Commands:
  create      Create a scheduled job for this project (it starts paused)
  delete      Delete a scheduled job (its past runs stay on record)
  list        List scheduled jobs
  notes       Show the job's memory: notes from its runs
  pause       Pause a scheduled job and stop its run in progress
  policies    List the Guard policies a job can use
  presets     List ready-made jobs
  resume      Let a reviewed job run
  review      Record that you reviewed the job as it is now
  run         Run a reviewed job once, here and now, and follow it
  runs        List a job's runs, newest first
  serve       Run scheduled jobs and send alerts until you stop it, without the console
  set         Change a scheduled job (a change a review covers pauses it)
  show        Show a scheduled job and the fingerprint to review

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

Use "kestiro scheduled-jobs [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro scheduled-jobs create](kestiro_scheduled-jobs_create.md): Create a scheduled job for this project (it starts paused)
- [kestiro scheduled-jobs delete](kestiro_scheduled-jobs_delete.md): Delete a scheduled job (its past runs stay on record)
- [kestiro scheduled-jobs list](kestiro_scheduled-jobs_list.md): List scheduled jobs
- [kestiro scheduled-jobs notes](kestiro_scheduled-jobs_notes.md): Show the job's memory: notes from its runs
- [kestiro scheduled-jobs pause](kestiro_scheduled-jobs_pause.md): Pause a scheduled job and stop its run in progress
- [kestiro scheduled-jobs policies](kestiro_scheduled-jobs_policies.md): List the Guard policies a job can use
- [kestiro scheduled-jobs presets](kestiro_scheduled-jobs_presets.md): List ready-made jobs
- [kestiro scheduled-jobs resume](kestiro_scheduled-jobs_resume.md): Let a reviewed job run
- [kestiro scheduled-jobs review](kestiro_scheduled-jobs_review.md): Record that you reviewed the job as it is now
- [kestiro scheduled-jobs run](kestiro_scheduled-jobs_run.md): Run a reviewed job once, here and now, and follow it
- [kestiro scheduled-jobs runs](kestiro_scheduled-jobs_runs.md): List a job's runs, newest first
- [kestiro scheduled-jobs serve](kestiro_scheduled-jobs_serve.md): Run scheduled jobs and send alerts until you stop it, without the console
- [kestiro scheduled-jobs set](kestiro_scheduled-jobs_set.md): Change a scheduled job (a change a review covers pauses it)
- [kestiro scheduled-jobs show](kestiro_scheduled-jobs_show.md): Show a scheduled job and the fingerprint to review
