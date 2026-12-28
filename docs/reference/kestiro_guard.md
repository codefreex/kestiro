# kestiro guard

Guard AI agents: policies, kill switch, recorded sessions

```text
Guard sits between AI agents and the tools they call. Every call is checked against your policy,
recorded in a tamper-evident session log, and can be stopped at once with the kill switch.

A new policy starts in monitor mode: nothing is blocked, and every call is recorded with what enforce
mode would have done. Switch to enforce mode and sign the policy when you are happy with it.

Guard's rules hold back tool results with instructions aimed at the agent, but miss orders worded as
ordinary requests. The AI check asks a model you choose about each result the rules let through. It is
off by default, because it sends those results to that model. Secrets and email addresses are masked first.

  kestiro config set guard.ai_check.model <provider:model>
  kestiro config set guard.ai_check.enabled true

Restart Guard afterwards. Each checked result waits for the model (up to 10 seconds; change it with
guard.ai_check.timeout_seconds). If there is no answer, the rules' decision stands and the session says so.
Its cost counts towards your daily and monthly budget; a model with no price under "prices" in the settings
file is counted at a high estimate. The check covers the proxy, the gateway and guard run, not the
coding-agent hooks, which only see what an agent is about to do.

Usage:
  kestiro guard [command]

Available Commands:
  approvals   List, approve and deny agent calls waiting for approval
  db-proxy    Guard an agent's PostgreSQL, MySQL or MariaDB access
  devices     Show and change what you confirm important approvals with
  gateway     Serve the Guard gateway for remote agents and the Kestiro SDKs
  hook        Checks one coding-agent action (run by the agents, not by people)
  hooks       Guard coding agents: install, check, pause or remove the pre-action hooks
  init        Create a starter policy from an agent's MCP config
  kill        Stop agents now
  memory      List, keep and remove entries in your agents' memory
  notices     List and answer what Guard noticed about your agents
  policy      Check, sign and show Guard policies
  proxy       Run a stdio MCP server with every tool call checked by Guard
  replay      Replay a recorded session without calling any tool
  resume      Let stopped agents run again
  run         Start an agent with every tool call checked and recorded by Guard
  sessions    List recorded agent sessions
  status      Show stopped agents, the policy mode and waiting approvals
  tokens      Create, list and revoke agent access tokens for the gateway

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

Use "kestiro guard [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro guard approvals](kestiro_guard_approvals.md): List, approve and deny agent calls waiting for approval
- [kestiro guard db-proxy](kestiro_guard_db-proxy.md): Guard an agent's PostgreSQL, MySQL or MariaDB access
- [kestiro guard devices](kestiro_guard_devices.md): Show and change what you confirm important approvals with
- [kestiro guard gateway](kestiro_guard_gateway.md): Serve the Guard gateway for remote agents and the Kestiro SDKs
- [kestiro guard hook](kestiro_guard_hook.md): Checks one coding-agent action (run by the agents, not by people)
- [kestiro guard hooks](kestiro_guard_hooks.md): Guard coding agents: install, check, pause or remove the pre-action hooks
- [kestiro guard init](kestiro_guard_init.md): Create a starter policy from an agent's MCP config
- [kestiro guard kill](kestiro_guard_kill.md): Stop agents now
- [kestiro guard memory](kestiro_guard_memory.md): List, keep and remove entries in your agents' memory
- [kestiro guard notices](kestiro_guard_notices.md): List and answer what Guard noticed about your agents
- [kestiro guard policy](kestiro_guard_policy.md): Check, sign and show Guard policies
- [kestiro guard proxy](kestiro_guard_proxy.md): Run a stdio MCP server with every tool call checked by Guard
- [kestiro guard replay](kestiro_guard_replay.md): Replay a recorded session without calling any tool
- [kestiro guard resume](kestiro_guard_resume.md): Let stopped agents run again
- [kestiro guard run](kestiro_guard_run.md): Start an agent with every tool call checked and recorded by Guard
- [kestiro guard sessions](kestiro_guard_sessions.md): List recorded agent sessions
- [kestiro guard status](kestiro_guard_status.md): Show stopped agents, the policy mode and waiting approvals
- [kestiro guard tokens](kestiro_guard_tokens.md): Create, list and revoke agent access tokens for the gateway
