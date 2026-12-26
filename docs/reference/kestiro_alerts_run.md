# kestiro alerts run

Send alerts until you stop it, without the console

```text
Reads what happens on this computer and sends the alerts, as kestiro ui does while it is open.
Only one Kestiro program sends at a time; the others wait and take over when it ends.

Slack buttons need no public address: Kestiro opens a connection to Slack (Socket Mode). If your
team's Slack app posts to an address instead, give --slack-requests an address on this computer
and put your own HTTPS address in front of it. Every request must carry Slack's signature.

Usage:
  kestiro alerts run [flags]

Flags:
      --slack-channel-id string   the Kestiro channel those clicks belong to (default "slack-app")
      --slack-requests string     take signed button clicks from Slack at this address on this computer, for example 127.0.0.1:7421
      --until-idle                end when nothing waits any more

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
