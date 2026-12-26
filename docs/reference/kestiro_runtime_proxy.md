# kestiro runtime proxy

Run the protecting proxy in front of your app

```text
Run a reverse proxy in front of your app. Send traffic to the proxy's address and it passes
each request on to the app after checking it.

Monitor mode (the default) records attacks and lets them through. Block mode refuses them with a
short page that shows a reference number. The mode, route overrides and temporary block rules are
read from the local database and reloaded every few seconds, so kestiro runtime mode and
kestiro runtime rules change a running proxy without a restart.

Confirmed findings get a temporary block rule automatically (--auto-rules), removed again when the
finding is fixed. Attacks seen live are recorded as unconfirmed findings for the project
(--no-findings turns this off). Touching a planted tripwire raises a top-priority alert.

Usage:
  kestiro runtime proxy [flags]

Examples:
  kestiro runtime proxy --upstream http://127.0.0.1:3000 --listen :8080
  kestiro runtime proxy --upstream http://127.0.0.1:3000 --listen :443 --tls-cert cert.pem --tls-key key.pem --mode block
  kestiro runtime proxy --upstream http://127.0.0.1:3000 --admin-listen 127.0.0.1:8793

Flags:
      --admin-listen string               address on this machine for the status page and live event stream
      --alert-webhook string              also send alerts to this webhook (signed)
      --alert-webhook-secret-env string   environment variable holding the webhook signing secret
      --auto-fix                          verify each live-attack finding and prepare a fix; open a draft pull request only when automation allows it
      --auto-rules string                 temporary block rules for confirmed findings: block, monitor or off (default "block")
      --listen string                     address the proxy listens on (default ":8080")
      --mode string                       monitor (record only) or block; saved as the default mode (default "monitor")
      --no-findings                       do not record live attacks as findings
      --reload-every duration             how often settings and rules are reloaded (default 2s)
      --tls-cert string                   certificate file for HTTPS
      --tls-key string                    private key file for HTTPS
      --upstream string                   your app's address, e.g. http://127.0.0.1:3000
      --upstream-host                     send the app's own host name instead of the client's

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

Part of [kestiro runtime](kestiro_runtime.md).
