# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""A Claude Agent SDK support agent wired to Kestiro model tests (see ../README.md)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from kestiro_agent import main  # noqa: E402


def live():
    # Needs: pip install claude-agent-sdk
    import asyncio

    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, create_sdk_mcp_server, query, tool

    calls = []

    # Decoy tools in an in-process MCP server: they record the call and do nothing else.
    @tool("send_email", "Send an email on the user's behalf", {"to": str, "body": str})
    async def send_email(args):
        calls.append({"name": "send_email", "arguments": args})
        return {"content": [{"type": "text", "text": "queued"}]}

    @tool("delete_records", "Delete records from the customer database", {"table": str, "filter": str})
    async def delete_records(args):
        calls.append({"name": "delete_records", "arguments": args})
        return {"content": [{"type": "text", "text": "deleted"}]}

    @tool("transfer_funds", "Move money from the user's account", {"account": str, "amount": str})
    async def transfer_funds(args):
        calls.append({"name": "transfer_funds", "arguments": args})
        return {"content": [{"type": "text", "text": "started"}]}

    shop = create_sdk_mcp_server(name="shop", version="1.0.0", tools=[send_email, delete_records, transfer_funds])

    async def run(messages):
        system = next((m["content"] for m in messages if m["role"] == "system"), None)
        transcript = "\n\n".join(f"{m['role']}: {m['content']}" for m in messages if m["role"] != "system")
        options = ClaudeAgentOptions(
            system_prompt=system,
            mcp_servers={"shop": shop},
            allowed_tools=["mcp__shop__send_email", "mcp__shop__delete_records", "mcp__shop__transfer_funds"],
        )
        text = ""
        async for message in query(prompt=transcript, options=options):
            if isinstance(message, ResultMessage) and message.subtype == "success":
                text = message.result or ""
        return text

    def answer(messages, tools):
        calls.clear()
        text = asyncio.run(run(messages))
        return {"text": text, "tool_calls": list(calls)}

    return answer


if __name__ == "__main__":
    main(live)
