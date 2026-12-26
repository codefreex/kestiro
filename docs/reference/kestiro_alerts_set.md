# kestiro alerts set

Change a channel

```text
Change a channel

Usage:
  kestiro alerts set <id> [flags]

Flags:
      --from string            email: sender address
      --host string            email: SMTP server
      --ignore-quiet-hours     send to this channel in quiet hours too
      --name string            name of the channel
      --new-secret             give the channel new secrets
      --off                    turn the channel off
      --on                     turn the channel on
      --only strings           alerts it gets: approvals, agents, findings, advisories, attacks, incidents, budget, jobs, recovery, fixes, protection ("all" for everything)
      --port int               email: port (default 587)
      --secret-env strings     read a secret from an environment variable each time, as name=VARIABLE (repeat)
      --security string        email: starttls (default) or tls
      --slack-channel string   slack-app: channel the app posts in, for example "#security"
      --to strings             email: who gets it (repeat); approvers with an address get held actions too
      --url string             webhook: address that takes the signed alerts
      --username string        email: user name at the server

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

Part of [kestiro alerts](kestiro_alerts.md).
