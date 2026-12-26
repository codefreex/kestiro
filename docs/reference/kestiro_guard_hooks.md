# kestiro guard hooks

Guard coding agents: install, check, pause or remove the pre-action hooks

```text
Guard checks what coding agents (Claude Code, Cursor, Gemini CLI, Windsurf, GitHub Copilot CLI,
opencode) are about to do before they do it: shell commands, file reads and writes, web requests and
MCP tool calls. It blocks piping downloads into a shell, destructive commands, pushes to protected
branches and secrets sent over the network, and holds reads of credential files and mass deletes for
your approval. Every decision is recorded in the agent's session.

The hooks start in monitor mode: nothing is blocked, and you can see what would have been with
kestiro guard sessions. Switch to enforcing with: kestiro guard hooks mode enforce

Usage:
  kestiro guard hooks [flags]
  kestiro guard hooks [command]

Available Commands:
  alerts      Show problems the hooks ran into (Guard unavailable, unreadable input)
  install     Add the Guard hook to each coding agent found on this machine
  mode        Switch between monitor (record only) and enforce (block and hold)
  pause       Stop checking for a while (at most 24 hours); it resumes by itself
  policy      Print the rules the hooks apply
  resume      End a pause now
  status      Show which agents are guarded, the mode, and recent problems
  uninstall   Remove the Guard hooks and restore the agents' original settings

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

Use "kestiro guard hooks [command] --help" for more information about a command.
```

Part of [kestiro guard](kestiro_guard.md).

## Commands

- [kestiro guard hooks alerts](kestiro_guard_hooks_alerts.md): Show problems the hooks ran into (Guard unavailable, unreadable input)
- [kestiro guard hooks install](kestiro_guard_hooks_install.md): Add the Guard hook to each coding agent found on this machine
- [kestiro guard hooks mode](kestiro_guard_hooks_mode.md): Switch between monitor (record only) and enforce (block and hold)
- [kestiro guard hooks pause](kestiro_guard_hooks_pause.md): Stop checking for a while (at most 24 hours); it resumes by itself
- [kestiro guard hooks policy](kestiro_guard_hooks_policy.md): Print the rules the hooks apply
- [kestiro guard hooks resume](kestiro_guard_hooks_resume.md): End a pause now
- [kestiro guard hooks status](kestiro_guard_hooks_status.md): Show which agents are guarded, the mode, and recent problems
- [kestiro guard hooks uninstall](kestiro_guard_hooks_uninstall.md): Remove the Guard hooks and restore the agents' original settings
