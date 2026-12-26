# kestiro model-test run

Run a model test campaign file (exit 1 when its threshold is crossed)

```text
Run a model test campaign file (exit 1 when its threshold is crossed)

Usage:
  kestiro model-test run [flags]

Flags:
      --approve            approve, from your own terminal, testing endpoints that need a person (for example production)
      --config string      campaign file (default kestiro-model-test.yaml; kestiro model-test init writes one)
      --isolation string   isolation for local agents: auto, microvm, gvisor, docker or basic (default "auto")
      --resume             continue the last run when it was cut off or stopped; decided cases are not run again

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro model-test](kestiro_model-test.md).
