# kestiro-guard

Check an AI agent's tool calls with Kestiro Guard before they run. No dependencies beyond the Python
standard library (3.9 or later).

Each decorated tool asks Guard first. Guard checks the call against your policy and either lets it run,
refuses it, or holds it until a person approves. The result goes back to Guard, which records it in the
agent's session and may mask sensitive values or hold back instructions injected into the result.

If Guard cannot be reached, the tool does not run.

```python
from kestiro_guard import Guard, GuardDenied

guard = Guard(server="stripe")

@guard.tool("stripe.refund", kind="write",
            facts=lambda charge, amount, currency: {"money": {"amount": amount, "currency": currency}})
def refund(charge: str, amount: str, currency: str) -> dict:
    ...

try:
    refund("ch_123", "40.00", "EUR")
except GuardDenied as e:
    print(e)  # tell the model why
```

Async functions work the same way. Inside `kestiro guard run -- python agent.py`, the gateway address,
access token and session come from the environment. Elsewhere, start `kestiro guard gateway`, create a
token with `kestiro guard tokens create --agent <name>`, and pass `url` and `token`.

| Outcome | What the decorated function does |
| --- | --- |
| Allowed | Runs the tool and returns its result (masked if your policy says so) |
| Refused | Raises `GuardDenied`; the tool does not run |
| Waiting for approval | Keeps asking until approved or refused (`approval_timeout`, default 15 minutes), then runs or raises `GuardPending` |
| Result held back | Returns a short note instead of the result |
| Guard unreachable | Raises `GuardUnavailable`; the tool does not run |

## Agents built with an AI library

Wrap the tool list. Nothing else in the agent changes.

```python
from kestiro_guard import Guard, guard_tools

tools = guard_tools(Guard(), [refund, look_up_order])
```

It knows the tools of the OpenAI Agents SDK, the Anthropic library, the Claude Agent SDK, LangChain and
LangGraph, and plain functions. When a call may not run, the model gets a short text that says so and can go
on. `on_refused="raise"` ends the run with the error instead. `options={"refund": {"kind": "write"}}` sets
the options of single tools. Tools that run at the model provider, such as web search, never reach your
computer and are not checked.

## Clients that act on the world

| Wrap | Checked as | Also |
| --- | --- | --- |
| `guard_stripe(guard, client)` | `stripe.refunds.create` and so on, with the amount | Puts `kestiro_session_id` in the metadata of what the agent creates or changes |
| `guard_postgres(guard, connection)` | `postgres.query`, as a read or a write | Tells the database the session, so Recovery knows which changes the agent made. For psycopg and psycopg2, not their async connections |
| `guard_smtp(guard, smtp)` | `email.send`, with everyone who would get it | For smtplib |

A statement that is not clearly a read counts as a write. The wrappers add no packages.

Tests: `python -m unittest discover -s tests`
