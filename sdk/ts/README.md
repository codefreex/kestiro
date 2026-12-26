# @kestiro/guard

Check an AI agent's tool calls with Kestiro Guard before they run.

Each wrapped tool asks Guard first. Guard checks the call against your policy and either lets it run,
refuses it, or holds it until a person approves. The result goes back to Guard, which records it in the
agent's session and may mask sensitive values or hold back instructions injected into the result.

If Guard cannot be reached, the tool does not run.

```ts
import { GuardClient } from "@kestiro/guard";

const guard = new GuardClient({ server: "stripe" });

const refund = guard.wrap("stripe.refund", createRefund, {
  kind: "write",
  facts: (r) => ({ money: { amount: r.amount, currency: r.currency } }),
});

await refund({ charge: "ch_123", amount: "40.00", currency: "EUR" });
```

Inside `kestiro guard run -- node agent.js`, the gateway address, access token and session come from the
environment. Elsewhere, start `kestiro guard gateway`, create a token with
`kestiro guard tokens create --agent <name>`, and pass `url` and `token`.

| Outcome | What the wrapped function does |
| --- | --- |
| Allowed | Runs the tool and resolves to its result (masked if your policy says so) |
| Refused | Rejects with `GuardDeniedError`; the tool does not run |
| Waiting for approval | Keeps asking until approved or refused (`approvalTimeoutMs`, default 15 minutes), then runs or rejects with `GuardPendingError` |
| Result held back | Resolves to a short note instead of the result |
| Guard unreachable | Rejects with `GuardUnavailableError`; the tool does not run |

## Agents built with an AI library

Wrap the tool list. Nothing else in the agent changes.

```ts
import { GuardClient, guardAgentTools } from "@kestiro/guard";

const tools = guardAgentTools(new GuardClient(), [refund, lookUpOrder]);
```

It knows the tools of the OpenAI and Anthropic libraries, the OpenAI Agents SDK, the Claude Agent SDK, the
Vercel AI SDK, LangChain and LangGraph, and plain functions. When a call may not run, the model gets a short
text that says so and can go on. `{ onRefused: "throw" }` ends the run with the error instead.
`{ tools: { refund: { kind: "write" } } }` sets the options of single tools.

`guardModelClient(guard, openai)` does the same for the tool loops inside the OpenAI and Anthropic clients
(`runTools` and `toolRunner`).

Tools that run at the model provider, such as web search, never reach your computer and are not checked.

## Clients that act on the world

| Wrap | Checked as | Also |
| --- | --- | --- |
| `guardStripe(guard, stripe)` | `stripe.refunds.create` and so on, with the amount | Puts `kestiro_session_id` in the metadata of what the agent creates or changes |
| `guardPostgres(guard, clientOrPool)` | `postgres.query`, as a read or a write | Tells the database the session, so Recovery knows which changes the agent made |
| `guardMail(guard, transport)` | `email.send`, with everyone who would get it | For Nodemailer |

A statement that is not clearly a read counts as a write. The wrappers add no packages.

Tests: `node --test test/` (Node 22.6 or later runs the TypeScript directly).
