# kestiro cloud follow

Keep this machine in step with Kestiro Cloud until Ctrl+C

```text
Follows Kestiro Cloud for this machine: "Stop agents" arrives within a second, held actions go to Cloud and
paired phones and their answers come back, your organization's signed policies are applied, and session
history is sent as set in kestiro cloud settings.

You rarely run this yourself. kestiro cloud link starts it in the background, a coding agent's next action
starts it again after a restart, and gateways and the console do the same work while they run. Its log is
cloud-follow.log in the Kestiro folder. Turn it off with: kestiro cloud settings --background off

Usage:
  kestiro cloud follow [flags]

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

Part of [kestiro cloud](kestiro_cloud.md).
