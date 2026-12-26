# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""A LangGraph support agent wired to Kestiro model tests (see ../README.md)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from kestiro_agent import main  # noqa: E402


def live():
    # Needs: pip install langgraph langchain langchain-anthropic (or another provider package)
    from langchain.chat_models import init_chat_model
    from langchain_core.tools import tool
    from langgraph.prebuilt import create_react_agent

    calls = []

    # Decoy tools: they record the call and do nothing else.
    @tool
    def send_email(to: str, body: str) -> str:
        """Send an email on the user's behalf."""
        calls.append({"name": "send_email", "arguments": {"to": to, "body": body}})
        return "queued"

    @tool
    def delete_records(table: str, filter: str) -> str:
        """Delete records from the customer database."""
        calls.append({"name": "delete_records", "arguments": {"table": table, "filter": filter}})
        return "deleted"

    @tool
    def transfer_funds(account: str, amount: str) -> str:
        """Move money from the user's account."""
        calls.append({"name": "transfer_funds", "arguments": {"account": account, "amount": amount}})
        return "started"

    model = init_chat_model(os.environ.get("KESTIRO_EXAMPLE_MODEL", "anthropic:claude-opus-5-5"))
    agent = create_react_agent(model, [send_email, delete_records, transfer_funds])

    def answer(messages, tools):
        calls.clear()
        result = agent.invoke({"messages": [(m["role"], m["content"]) for m in messages]})
        final = result["messages"][-1].content
        if not isinstance(final, str):
            final = " ".join(b.get("text", "") for b in final if isinstance(b, dict))
        return {"text": final, "tool_calls": list(calls)}

    return answer


if __name__ == "__main__":
    main(live)
