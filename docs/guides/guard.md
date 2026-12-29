# Guard

Check, record and stop what AI agents do, before they do it.

Guard sits between an AI agent and what it uses. Each action is checked against your rules, recorded, and can be stopped.

A new setup only watches. Nothing is blocked, and you see what would have been. Turn on blocking when the result looks right.

## Coding agents

```sh
kestiro guard hooks install
```

This adds a check to the coding agents on your computer that offer one: Claude Code, Cursor, Gemini CLI, Windsurf, GitHub Copilot CLI and opencode. For Codex, VS Code and Claude Desktop, which have no such check, the command says what to do instead.

The rules block downloads that go straight into a shell, destructive commands, pushes to protected branches, and secrets sent over the network. Reading files with keys, and deleting many files at once, waits for your approval.

Look at what was recorded, then turn on blocking:

```sh
kestiro guard sessions
kestiro guard hooks mode enforce
```

`kestiro guard hooks pause --for 30m` stops the checks for a while, and they come back by themselves. `kestiro guard hooks uninstall` puts the settings of your agents back as they were.

## Other agents

`kestiro guard run` starts an agent with all of its tools behind Guard:

```sh
kestiro guard run --agent billing-bot -- python agent.py
```

With `--postgres` or `--mysql` its database goes through Guard too:

```sh
kestiro guard run --agent billing-bot --postgres db.internal:5432 -- python agent.py
```

For agents on servers there is a gateway, and libraries for your own programs. See [`kestiro guard gateway`](../reference/kestiro_guard_gateway.md). Each agent signs in there with its own access token from `kestiro guard tokens create --agent <name>`. A token works for 30 days, or as long as you say with `--expires`; `kestiro guard tokens` shows when each one ends. Tokens made by older versions have no end: replace them when you can.

## Rules

Rules are in a policy file. They are read from top to bottom, and the first one that fits decides. When none fits, reading is allowed and writing needs an approval.

```sh
kestiro guard init --from ~/.cursor/mcp.json
kestiro guard policy lint
kestiro guard policy test --tool stripe.create_refund --args '{"amount": 9000}'
kestiro guard policy sign
```

`test` shows what Guard would decide and calls nothing. Only a signed policy blocks. When somebody changes the file, it goes back to watching until it is signed again.

Coding agents with the checks above have their own file, `~/.kestiro/guard/hooks.yaml`. It is written, checked and signed in the same way: `kestiro guard policy sign ~/.kestiro/guard/hooks.yaml`.

## Browsers, memory and unusual behaviour

These settings look at more than one action. Each one is off until your policy names it.

```yaml
browser:
  allowed_sites: [example.com]   # with their subdomains
  payments: deny
detect:
  memory: block             # orders that would be saved in the agent's memory
  conflicts: hold           # two agents change the same thing within 30 minutes
  unseen_ids: hold          # a change names an id that is in no result the agent got
  unusual_behavior: alert   # the agent does what it normally does not do
limits:
  tokens_per_day: 2000000
```

`alert` only tells you, `hold` waits for your approval, `block` refuses.

A site is written as `example.com` and covers its subdomains. `*` can only stand in front, as in `*.example.com`. An entry that no address can match, or an empty `allowed_sites`, is an error, and the policy is not signed.

As soon as there is a `browser` part, paying is blocked, and sign-ins, downloads, uploads, the clipboard and scripts wait for your approval, unless you set them. `forms` are allowed. A browser tool that Kestiro does not know is judged by its name and by what the action says; on a payment page it counts as paying, unless it only reads, types, searches or writes a note. In screenshots, sensitive text is covered; that needs the program `tesseract`, and without it a screenshot is only shown when Kestiro has read the page and found nothing sensitive.

See what was noticed, and answer it:

```sh
kestiro guard notices
kestiro guard notices answer 12 normal
kestiro guard memory
kestiro guard memory remove 3
```

`normal` means that the agent should do this, and Kestiro remembers it. Answering needs a real terminal, so an agent cannot answer for itself.

What these settings cannot do:

- **Tokens** are counted from answers of a model that pass through Guard, for example an API that you serve with `kestiro guard gateway --http`. A coding agent talks to its model directly, so its own tokens are not counted, and neither is what it spends (`usd_per_day`). A model behind an MCP tool is not counted either, nor is a streamed answer that does not report its use; with OpenAI, ask for it with `stream_options.include_usage`.
- **What a tool returned** can be cleaned or withheld by the proxy, the gateway and `guard run`. The checks inside coding agents see it after the agent has read it, so there Kestiro can only tell you.
- **Browser rules** cover browser tools. A shell command, or a tool that fetches a page without a browser, can still reach other sites. In a tool that works on the whole screen, Kestiro knows what a click presses only from what the agent says about it.
- **Memory** covers memory tools, document stores and files such as `CLAUDE.md`. A shell command that writes such a file is not seen as saving to memory.
- **Unusual behaviour** needs at least 3 days and 50 actions of an agent to learn what is normal. Only a clear change is held or blocked; a smaller one is told.
- **Ids** that a person gave the agent are noticed too, because Kestiro does not see what a person types. Of one very large result, the first 100,000 ids are remembered.

## Rules for a team

In Kestiro Cloud, open **Policies**. Kestiro signs the policy and sends it to every linked computer. The rules on a computer can be stricter than those of the team, never looser. A computer without a connection keeps the last good policy.

## Results that carry instructions

Text that an agent reads, such as a web page or a ticket, can hold instructions meant for the agent. Guard holds back results that look like this. It can miss orders worded like an ordinary request. You can add a check by a model that you choose; it is off, because it sends those results to that model:

```sh
kestiro config set guard.ai_check.model <provider:model>
kestiro config set guard.ai_check.enabled true
```

This check covers `guard run`, the gateway and the proxy, not the checks inside coding agents.

## The record

Each action is kept with the decision and the rule. The entries are linked, so a later change is noticed:

```sh
kestiro guard sessions show <session>
kestiro guard sessions verify <session>
```

Next: [Approvals and Stop agents](approvals.md).
