# kestiro admission report

Show what the controller in the cluster blocked, or would have blocked

```text
Show what the controller in the cluster blocked, or would have blocked while it
only watches. The report comes from the logs of the controller, so it reaches
back as far as the cluster keeps them.

Usage:
  kestiro admission report [flags]

Examples:
  kestiro admission report
  kestiro admission report --since 24h --json
  kestiro admission report --file controller.log

Flags:
      --context string     cluster of kubectl to use
      --file string        read a saved log instead of asking the cluster
      --namespace string   namespace of the controller (default "kestiro-admission")
      --release string     name that you gave to helm install (default "kestiro-admission")
      --since duration     how far to look back (default 168h0m0s)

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

Part of [kestiro admission](kestiro_admission.md).
