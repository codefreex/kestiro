# kestiro runtime settings

Show or change rate limits, body checks and trusted proxies

```text
Show or change the proxy settings that are not modes: the rate limit per client address, how much
of each request body is checked, whether a larger body is refused in block mode, and which
proxies in front of Kestiro may report the client address in X-Forwarded-For.

Usage:
  kestiro runtime settings [flags]

Aliases:
  settings, policy

Examples:
  kestiro runtime settings
  kestiro runtime settings --rate 20 --burst 40
  kestiro runtime settings --rate-limit=false
  kestiro runtime settings --trust-proxy 10.0.0.0/8,192.168.1.5 --fail-closed

Flags:
      --burst int            short bursts allowed above the rate (default 100)
      --fail-closed          in block mode, refuse bodies larger than --max-body
      --max-body int         how many bytes of each request body are checked (default 1048576)
      --rate float           requests a second allowed per client address (default 50)
      --rate-limit           turn the rate limit on or off (default true)
      --trust-proxy string   comma-separated addresses or prefixes of proxies in front of Kestiro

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
