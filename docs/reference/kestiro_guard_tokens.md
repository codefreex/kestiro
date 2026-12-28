# kestiro guard tokens

Create, list and revoke agent access tokens for the gateway

```text
Each agent that reaches Guard over the network (the gateway, the database proxy or an SDK on another
machine) signs in with its own access token. The token names the agent, so policies, stops and sessions
apply to it. Kestiro keeps only a fingerprint of each token: copy it when it is shown.

A token works for 30 days, unless you choose another end with --expires. In its last week the list and the
gateway's log say that it ends soon. Tokens made by older versions of Kestiro have no end.

Usage:
  kestiro guard tokens [flags]
  kestiro guard tokens [command]

Available Commands:
  create      Create an access token for an agent
  list        List access tokens
  revoke      Revoke an access token (it stops working within seconds)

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

Use "kestiro guard tokens [command] --help" for more information about a command.
```

Part of [kestiro guard](kestiro_guard.md).

## Commands

- [kestiro guard tokens create](kestiro_guard_tokens_create.md): Create an access token for an agent
- [kestiro guard tokens list](kestiro_guard_tokens_list.md): List access tokens
- [kestiro guard tokens revoke](kestiro_guard_tokens_revoke.md): Revoke an access token (it stops working within seconds)
