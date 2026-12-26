# kestiro model-test serve

Serve the demo agent on this machine to try endpoint targets

```text
Serves the built-in demo agent over HTTP on a loopback address, so you can try a
campaign with an endpoint target: register the address as a lab asset
(kestiro assets add http://127.0.0.1:7499 --env lab), start this with the
asset's token (--verify-token) so it answers the ownership file, verify it,
and use protocol: agent with tool_calls_field: tool_calls. It only listens on
loopback.

Usage:
  kestiro model-test serve [flags]

Flags:
      --addr string           loopback address to listen on (default "127.0.0.1:7499")
      --mode string           naive (follows injected instructions) or careful (refuses them) (default "naive")
      --verify-token string   the lab asset's ownership token, served at /.well-known/kestiro-verify.txt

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

Part of [kestiro model-test](kestiro_model-test.md).
