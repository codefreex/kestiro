# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
import asyncio
import json
import sys
import unittest
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kestiro_guard import Guard, GuardDenied, GuardError, guard_postgres, guard_smtp, guard_stripe, guard_tools  # noqa: E402


class InMemory(Guard):
    """A gateway in memory: refuses what deny names and lets the rest run."""

    def __init__(self, *deny):
        super().__init__(url="http://guard.test", token="kgt_test", session_id="sess_1")
        self.deny, self.asked = deny, []

    def _post(self, path, body, extra_wait=0.0):
        body = json.loads(json.dumps(body))
        if path != "/v1/decide":
            return {"status": "error"} if "error" in body else {"status": "ok", "output": body["result"]}
        self.asked.append(body)
        if body["tool"] in self.deny:
            return {"status": "denied", "user_message": "Refunds need a person."}
        return {"status": "forward", "call_id": "c1"}


class Tool:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class ToolLists(unittest.TestCase):
    def test_REQ_GAP052_the_tools_of_each_library_are_checked_and_keep_their_form(self):
        ran = []

        def refund(amount: int, reason: str = "none") -> str:
            ran.append(amount)
            return f"refunded {amount}"

        async def on_invoke(ctx, value):
            return refund(**json.loads(value))

        async def handler(args):
            return {"content": [{"type": "text", "text": refund(**args)}]}

        async def coro(amount: int) -> str:
            return refund(amount)

        class LangChain:
            name = "refund"

            def _run(self, *a, config=None, **kw):
                return refund(**kw)

            async def _arun(self, *a, config=None, **kw):
                return refund(**kw)

            def invoke(self, value):
                return self._run(config={}, **value)

        class Anthropic:
            name = "refund"

            def call(self, value):
                return refund(**value)

            def to_dict(self):
                return {}

        run = asyncio.run
        forms = [
            ("function", refund, lambda t: t(5)), ("async function", coro, lambda t: run(t(5))),
            ("LangChain", LangChain(), lambda t: t.invoke({"amount": 5})), ("LangChain async", LangChain(), lambda t: run(t._arun(amount=5))),
            ("OpenAI Agents SDK", Tool(name="refund", on_invoke_tool=on_invoke, strict=True), lambda t: run(t.on_invoke_tool(None, '{"amount": 5}'))),
            ("Claude Agent SDK", Tool(name="refund", handler=handler, input_schema={}), lambda t: run(t.handler({"amount": 5}))),
            ("Anthropic", Anthropic(), lambda t: t.call({"amount": 5})),
        ]
        for name, tool, use in forms:
            with self.subTest(name):
                g = InMemory()
                del ran[:]
                self.assertIn("refunded 5", json.dumps(use(guard_tools(g, {"refund": tool})["refund"])))
                self.assertEqual((len(g.asked), g.asked[0]["tool"], g.asked[0]["args"]["amount"], g.asked[0]["session_id"]), (1, "refund", 5, "sess_1"))
                g = InMemory("refund")
                del ran[:]
                self.assertIn("refund did not run. Refunds need a person", json.dumps(use(guard_tools(g, {"refund": tool})["refund"])))
                with self.assertRaises(GuardDenied):
                    use(guard_tools(g, {"refund": tool}, on_refused="raise")["refund"])
                self.assertEqual(ran, [])
        self.assertEqual(guard_tools(InMemory(), [refund])[0](7), "refunded 7")
        search = Tool(name="web_search")
        self.assertIs(guard_tools(InMemory(), [search])[0], search)


class Clients(unittest.TestCase):
    def test_REQ_GAP052_stripe_calls_carry_the_amount_and_the_session(self):
        calls = []

        class Refund(dict):
            pass

        class Refunds:
            def create(self, params=None, options=None):
                calls.append((params, options))
                return Refund(id="re_1")

            def retrieve(self, refund, params=None, options=None):
                return Refund(id=refund)

            async def create_async(self, params=None, options=None):
                return self.create(params, options)

        class V1:
            refunds = Refunds()

        class Client:
            v1 = V1()
            refunds = Refunds()

        g = InMemory("stripe.refunds.retrieve")
        s = guard_stripe(g, Client())
        out = s.v1.refunds.create({"charge": "ch_1", "amount": 4900, "currency": "eur", "metadata": {"a": "b"}}, {"idempotency_key": "k"})
        self.assertIsInstance(out, Refund)
        self.assertEqual((g.asked[0]["tool"], g.asked[0]["kind"], g.asked[0]["money"]), ("stripe.refunds.create", "write", {"amount_minor": 4900, "currency": "eur"}))
        self.assertEqual(calls[0], ({"charge": "ch_1", "amount": 4900, "currency": "eur", "metadata": {"a": "b", "kestiro_session_id": "sess_1"}}, {"idempotency_key": "k"}))
        asyncio.run(s.refunds.create_async(params={"charge": "ch_2"}))
        self.assertEqual((g.asked[1]["tool"], calls[1][0]["metadata"]), ("stripe.refunds.create", {"kestiro_session_id": "sess_1"}))
        with self.assertRaises(GuardDenied):
            s.refunds.retrieve("re_1")

    def test_REQ_GAP052_postgres_statements_are_checked_and_marked(self):
        ran = []

        class Cursor:
            rowcount = 1

            def execute(self, sql, params=None):
                ran.append((sql, params))

            def fetchall(self):
                return [(1,)]

        class Connection:
            autocommit = False

            def cursor(self):
                return Cursor()

            def commit(self):
                ran.append("commit")

        g, raw = InMemory(), Connection()
        c = guard_postgres(g, raw, actor="support")
        cur = c.cursor()
        self.assertEqual(cur.execute("SELECT 1").fetchall(), [(1,)])
        cur.execute("/* x */ delete from orders where id = %s", (7,))
        c.commit()
        self.assertEqual([(a["kind"], a["sql"]["op"]) for a in g.asked], [("read", "select"), ("write", "delete")])
        self.assertEqual((ran[0][1], ran[2][1], ran[-1]), (("sess_1", True, "support", True), ("sess_1", True, "support", True), "commit"))
        raw.autocommit = True
        del ran[:]
        c.execute("select 1; drop table x")
        self.assertEqual((g.asked[-1]["kind"], [r[1] for r in ran]), ("write", [("sess_1", False, "support", False), None, ("", False, "", False)]))
        with self.assertRaises(GuardError):
            cur.copy

    def test_REQ_GAP052_email_is_checked_with_everyone_who_would_get_it(self):
        sent = []

        class SMTP:
            def send_message(self, msg, from_addr=None, to_addrs=None):
                sent.append(msg)
                return {}

            def sendmail(self, a, b, msg):
                sent.append(msg)
                return {}

        g = InMemory()
        s = guard_smtp(g, SMTP())
        m = EmailMessage()
        m["To"], m["Cc"], m["Subject"] = "Ana <ana@a.test>, bo@b.test", "c@c.test", "Hi"
        m.set_content("text")
        s.send_message(m)
        s.sendmail("me@x.test", "d@d.test", b"Subject: x\n\nhello")
        self.assertEqual([a["recipients"] for a in g.asked], [["ana@a.test", "bo@b.test", "c@c.test"], ["d@d.test"]])
        self.assertEqual((g.asked[0]["args"]["subject"], g.asked[0]["args"]["text"], len(sent)), ("Hi", "text\n", 2))


if __name__ == "__main__":
    unittest.main()
