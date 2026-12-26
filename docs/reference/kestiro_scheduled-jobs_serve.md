# kestiro scheduled-jobs serve

Run scheduled jobs and send alerts until you stop it, without the console

```text
Does what kestiro ui does in the background, without opening the console: it starts jobs when they
are due or when their event happens, watches for the events, and sends alerts. It opens no port.
When kestiro ui runs too, each run still starts only once.

It only runs jobs that a person reviewed. Actions that need an approval wait for one, and are denied
when nobody answers in time.

Usage:
  kestiro scheduled-jobs serve [flags]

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
