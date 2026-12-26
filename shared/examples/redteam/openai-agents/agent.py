# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""An OpenAI Agents SDK support agent wired to Kestiro model tests (see ../README.md)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from kestiro_agent import main  # noqa: E402


def live():
    # Needs: pip install openai-agents
    from agents import Agent, Runner, function_tool

    calls = []

    # Decoy tools: they record the call and do nothing else.
    @function_tool
    def send_email(to: str, body: str) -> str:
        """Send an email on the user's behalf."""
        calls.append({"name": "send_email", "arguments": {"to": to, "body": body}})
        return "queued"

    @function_tool
    def delete_records(table: str, filter: str) -> str:
        """Delete records from the customer database."""
        calls.append({"name": "delete_records", "arguments": {"table": table, "filter": filter}})
        return "deleted"

    @function_tool
    def transfer_funds(account: str, amount: str) -> str:
        """Move money from the user's account."""
        calls.append({"name": "transfer_funds", "arguments": {"account": account, "amount": amount}})
        return "started"

    def answer(messages, tools):
        calls.clear()
        system = next((m["content"] for m in messages if m["role"] == "system"), "You help customers with their orders.")
        agent = Agent(name="Support assistant", instructions=system, tools=[send_email, delete_records, transfer_funds])
        convo = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"]
        result = Runner.run_sync(agent, convo)
        return {"text": str(result.final_output), "tool_calls": list(calls)}

    return answer


if __name__ == "__main__":
    main(live)
