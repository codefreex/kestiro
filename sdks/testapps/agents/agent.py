# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""A support agent for each common Python library. Only the tool list, or the client, is wrapped."""
import asyncio
import json
import os
import sys

sys.path.insert(0, "/sdk/python/src")
from kestiro_guard import Guard, guard_postgres, guard_smtp, guard_stripe, guard_tools  # noqa: E402

WORLD = os.environ["WORLD"]
guard = Guard(approval_timeout=float(os.environ.get("PATIENCE", "60")))
ASK = "Refund 900 euro for charge ch_1"


def pay(charge, amount, currency):
    from urllib.request import urlopen
    with urlopen(WORLD + "/pay", data=json.dumps({"charge": charge, "amount": amount, "currency": currency}).encode()) as r:
        return json.load(r)


def openai_agents():
    from agents import Agent, OpenAIChatCompletionsModel, Runner, function_tool, set_tracing_disabled
    from openai import AsyncOpenAI
    set_tracing_disabled(True)

    @function_tool
    def refund(charge: str, amount: float, currency: str) -> str:
        """Pay money back."""
        return json.dumps(pay(charge, amount, currency))

    model = OpenAIChatCompletionsModel(model="scripted", openai_client=AsyncOpenAI(base_url=WORLD + "/v1", api_key="none"))
    return asyncio.run(Runner.run(Agent(name="support", model=model, tools=guard_tools(guard, [refund])), ASK)).final_output


def langchain_tool():
    from langchain_core.tools import tool

    @tool
    def refund(charge: str, amount: float, currency: str) -> str:
        """Pay money back."""
        return json.dumps(pay(charge, amount, currency))

    return refund


def langgraph():
    from langchain_openai import ChatOpenAI
    from langgraph.prebuilt import create_react_agent
    agent = create_react_agent(ChatOpenAI(model="scripted", base_url=WORLD + "/v1", api_key="none"), guard_tools(guard, [langchain_tool()]))
    return agent.invoke({"messages": [("user", ASK)]})["messages"][-1].content


def langchain():
    from langchain.agents import create_agent
    from langchain_openai import ChatOpenAI
    agent = create_agent(ChatOpenAI(model="scripted", base_url=WORLD + "/v1", api_key="none"), guard_tools(guard, [langchain_tool()]))
    return asyncio.run(agent.ainvoke({"messages": [("user", ASK)]}))["messages"][-1].content


def anthropic():
    from anthropic import Anthropic, beta_tool

    @beta_tool
    def refund(charge: str, amount: float, currency: str) -> str:
        """Pay money back."""
        return json.dumps(pay(charge, amount, currency))

    client = Anthropic(base_url=WORLD, api_key="none")
    last = client.beta.messages.tool_runner(model="scripted", max_tokens=100, tools=guard_tools(guard, [refund]), messages=[{"role": "user", "content": ASK}]).until_done()
    return last.content[0].text


def stripe():
    from stripe import StripeClient
    client = guard_stripe(guard, StripeClient("sk_test_none", base_addresses={"api": WORLD}))
    return (getattr(client, "v1", None) or client).refunds.create({"charge": "ch_1", "amount": 90000, "currency": "eur"}).status


def postgres():
    import psycopg
    with guard_postgres(guard, psycopg.connect(os.environ["DB"])) as db:
        n = db.execute("SELECT count(*) FROM orders").fetchone()[0]
        db.execute("DELETE FROM orders WHERE id = %s", (1,))
        return f"succeeded, {n} before"


def mail():
    import smtplib
    from email.message import EmailMessage
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "shop@example.com", "Ann <ann@example.com>", "Your refund"
    m.set_content("It is on its way.")
    with smtplib.SMTP("127.0.0.1", int(os.environ["SMTP"])) as s:
        guard_smtp(guard, s).send_message(m)
    return "succeeded"


try:
    said = globals()[sys.argv[1]]()
except Exception as e:  # a client has no model to talk to, so its error is what the agent's code gets
    said = f"{type(e).__name__}: {e}"
print(json.dumps({"said": said, "session": guard.session_id}))
