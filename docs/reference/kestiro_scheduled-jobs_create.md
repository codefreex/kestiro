# kestiro scheduled-jobs create

Create a scheduled job for this project (it starts paused)

```text
Create a scheduled job for this project (it starts paused)

Usage:
  kestiro scheduled-jobs create [flags]

Examples:
  kestiro scheduled-jobs create --preset dependency-watcher
  kestiro scheduled-jobs create --preset pr-reviewer --on-pull-request acme/shop
  kestiro scheduled-jobs create --name "Nightly auth check" --instructions "Review the auth code for access control gaps" --cron "0 2 * * *" --skill auth-review

Flags:
      --asset strings              registered, verified asset it may send traffic to (repeat)
      --cron string                schedule as five-part cron, for example "0 7 * * 1-5"
      --env string                 environment: lab, staging or production
      --extension strings          extension the job may use (repeat)
      --guard-policy string        Guard policy that applies to its runs on top of the ones in force (see kestiro scheduled-jobs policies)
      --instructions string        what the job should do on each run
      --max-level string           most it can do on its own: "watch only", "suggest", "ask first", "act and tell me"
      --max-new-rules int          most protection rules one run may add (default 5)
      --max-open-prs int           most pull requests the job may have open at once (default 3)
      --max-rows int               most database rows one run may change (default 1000)
      --model-choice string        provider:model for its threads (default: the model in your settings)
      --name string                name of the job
      --no-memory                  do not keep notes between runs
      --no-schedule                run only on triggers or by hand
      --on-advisory                run when a new dependency advisory appears
      --on-due-soon                run when a finding comes close to its due date (kestiro alerts rules --due)
      --on-exploited               run when an advisory says that a flaw in a package you use is being exploited
      --on-finding                 run when a new finding appears
      --on-guard-hold              run when Guard holds an action
      --on-incident                run when an incident is opened
      --on-pull-request strings    run on each new pull request in this repository (owner/name)
      --on-restore-failed          run when a restore check fails
      --path strings               folder or file in the project it may look at (repeat; default the whole project)
      --pause-after-failures int   pause the job after this many failed runs in a row (default 3)
      --per-day float              USD cap for a day
      --per-month float            USD cap for a month
      --per-run float              USD cap for one run
      --preset string              start from a ready-made job (see kestiro scheduled-jobs presets)
      --send-result                send what each run reports to the alert channels
      --skill strings              skill the job may load (repeat)
      --timezone string            time zone of the schedule, for example Europe/Berlin (default UTC)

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

Part of [kestiro scheduled-jobs](kestiro_scheduled-jobs.md).
