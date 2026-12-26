# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""kestiro-guard: check an AI agent's tool calls with Kestiro Guard before they run.

Wrap each tool function. Before the function runs, Guard checks the call
against your policy; it may let it run, refuse it, or hold it for a person's
approval. The function's result goes back to Guard, which records it and may
mask sensitive values or hold back injected instructions.

Inside ``kestiro guard run`` the gateway address and token come from the
environment (KESTIRO_GUARD_URL, KESTIRO_GUARD_TOKEN). Elsewhere, run
``kestiro guard gateway`` and create a token with
``kestiro guard tokens create --agent <name>``.

If Guard cannot be reached the tool does not run (fail closed).

    from kestiro_guard import Guard

    guard = Guard(server="shop")

    @guard.tool("stripe.refund", kind="write")
    def refund(charge: str, amount: int) -> dict:
        ...
"""

from .client import (
    DecideResponse,
    Guard,
    GuardDenied,
    GuardError,
    GuardPending,
    GuardUnavailable,
    PendingApproval,
    HEADER_AGENT_TOKEN,
)
from .wrappers import guard_postgres, guard_smtp, guard_stripe, guard_tools

__all__ = [
    "guard_postgres",
    "guard_smtp",
    "guard_stripe",
    "guard_tools",
    "DecideResponse",
    "Guard",
    "GuardDenied",
    "GuardError",
    "GuardPending",
    "GuardUnavailable",
    "PendingApproval",
    "HEADER_AGENT_TOKEN",
]

__version__ = "0.1.0"
