# kestiro cloud settings

Choose what this machine sends to Kestiro Cloud

```text
Shows or changes what this machine sends to Kestiro Cloud. Only a person at this machine can change it; Cloud
cannot.

  --approvals   held actions, with a masked one-line summary, so they can be answered in Cloud and on phones
  --history     sessions: which agent used which tool when, the decision, the rule and the time it took
  --content     also what the tools were given and returned and which files or rows changed, with passwords,
                keys and personal data masked (off unless you turn it on)
  --background  a small program that keeps following Cloud while no gateway or console runs, so a stop also
                reaches coding agents that use only hooks
  --hook-wait   seconds a coding agent waits for an answer from Cloud or a phone before it asks here. Hooks
                installed by an older Kestiro wait 25 at most: run kestiro guard hooks install again

Stops and policies always arrive; they are not a setting.

Usage:
  kestiro cloud settings [flags]

Examples:
  kestiro cloud settings
  kestiro cloud settings --content on
  kestiro cloud settings --hook-wait 0

Flags:
      --approvals string    on or off
      --background string   on or off
      --content string      on or off
      --history string      on or off
      --hook-wait int       seconds a coding agent's held action waits for an answer from Cloud or a phone before it asks here (0 to 120) (default 45)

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
