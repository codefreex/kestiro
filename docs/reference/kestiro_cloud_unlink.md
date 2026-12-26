# kestiro cloud unlink

Disconnect this machine from your organization

```text
Disconnects this machine: its credential, your organization's signed policies and its key are removed from
this machine, and nothing is sent to Kestiro Cloud any more. Guard keeps working with your local policy.
Stops that are active stay active until you lift them here (kestiro guard resume).

An Owner or Admin can also remove the machine from the list in Kestiro Cloud under Machines.

Usage:
  kestiro cloud unlink [flags]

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
