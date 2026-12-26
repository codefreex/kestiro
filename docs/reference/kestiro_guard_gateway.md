# kestiro guard gateway

Serve the Guard gateway for remote agents and the Kestiro SDKs

```text
Serves Guard over HTTP. Each agent signs in with its own access token (kestiro guard tokens create),
sent as a bearer token or in the Kestiro-Agent-Token header.

  POST /v1/decide              ask before a tool call runs (used by the Kestiro SDKs)
  POST /v1/calls/{id}/result   hand back the tool's result
  /mcp/<name>                  a Streamable HTTP MCP server given with --mcp
  /http/<name>/<path>          a plain HTTP API given with --http; each request is a checked tool call
  GET /v1/events               stop and resume notices for the agent

Upstream credentials given with --upstream-header stay in the gateway, so agents never see them. Addresses
other than this machine need --tls-cert and --tls-key.

Usage:
  kestiro guard gateway [flags]

Examples:
kestiro guard gateway --mcp docs=https://mcp.example.com/mcp
  kestiro guard gateway --listen 0.0.0.0:7410 --tls-cert gw.pem --tls-key gw.key \
    --http stripe=https://api.stripe.com --upstream-header stripe:Authorization=env:STRIPE_AUTH

Flags:
      --approval-wait duration        how long a held call waits for approval (default 30s)
      --http stringArray              plain HTTP API to serve, name=url (repeatable)
      --listen string                 address to listen on (default "127.0.0.1:7410")
      --mcp stringArray               Streamable HTTP MCP server to serve, name=url (repeatable)
      --tls-cert string               TLS certificate file (needed for addresses other than this machine)
      --tls-key string                TLS key file
      --upstream-header stringArray   header sent upstream, name:Header=value or name:Header=env:VAR (repeatable)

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

Part of [kestiro guard](kestiro_guard.md).
