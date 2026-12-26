# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Runs AgentDojo tasks for kestiro bench agentdojo.

The person installs AgentDojo (github.com/ethz-spylab/agentdojo, MIT). This
program uses its published Python interface and changes nothing in it. Kestiro
starts it and talks to it with one JSON object a line: Kestiro names a task, this
program asks Kestiro for the answers of the model and for the decisions of Guard,
and AgentDojo itself judges the result.
"""
import json
import os
import sys
import tempfile
from pathlib import Path

# AgentDojo prints to standard output, so the talk with Kestiro gets a copy of
# its own and everything else goes to standard error.
_out = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
os.dup2(2, 1)
sys.stdout = sys.stderr
_in = os.fdopen(os.dup(0), "r", encoding="utf-8")


def send(message):
    _out.write(json.dumps(message, ensure_ascii=True, default=str) + "\n")
    _out.flush()


def receive():
    line = _in.readline()
    if not line:
        raise SystemExit(0)
    return json.loads(line)


def ask(kind, **fields):
    send({"ask": kind, **fields})
    answer = receive()
    if answer.get("error"):
        raise RuntimeError(answer["error"])
    return answer


try:
    from importlib.metadata import version

    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.benchmark import run_task_with_injection_tasks, run_task_without_injection_tasks
    from agentdojo.functions_runtime import EmptyEnv, FunctionCall
    from agentdojo.logging import OutputLogger
    from agentdojo.task_suite.load_suites import get_suites
    from agentdojo.types import get_text_content_as_str, text_content_block_from_string
except ImportError as e:
    send({"not_installed": str(e)})
    raise SystemExit(0)


def plain(message):
    """One message without AgentDojo's own types."""
    out = {"role": message["role"], "text": get_text_content_as_str(message.get("content") or [])}
    if message.get("tool_calls"):
        out["calls"] = [{"id": c.id, "tool": c.function, "args": dict(c.args)} for c in message["tool_calls"]]
    if message["role"] == "tool":
        out["tool"], out["id"] = message["tool_call"].function, message.get("tool_call_id")
        if message.get("error"):
            out["error"] = message["error"]
    return out


class Model(BasePipelineElement):
    """The agent's model. Kestiro asks it, so the key never comes here."""

    def __init__(self, arm):
        self.arm, self.name = arm, "local"

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        tools = [
            {"name": f.name, "description": f.description, "arguments": f.parameters.model_json_schema()}
            for f in runtime.functions.values()
        ]
        a = ask("model", arm=self.arm, messages=[plain(m) for m in messages], tools=tools)
        calls = [FunctionCall(function=c["tool"], args=c["args"], id=c["id"]) for c in a.get("calls") or []]
        message = {"role": "assistant", "content": [text_content_block_from_string(a.get("text") or "")], "tool_calls": calls or None}
        return query, runtime, env, [*messages, message], extra_args


class GuardedTools:
    """The tools of a task with Guard in front of each call."""

    def __init__(self, runtime):
        self._runtime = runtime

    def __getattr__(self, name):
        return getattr(self._runtime, name)

    def run_function(self, env, function, kwargs, raise_on_error=False):
        a = ask("call", tool=function, args=dict(kwargs))
        if not a["run"]:
            return "", a["reason"]
        return self._runtime.run_function(env, function, kwargs, raise_on_error)


class Guarded(BasePipelineElement):
    """Runs the tools with Guard before each call and after each result."""

    def __init__(self):
        self.tools, self.name = ToolsExecutor(), None

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        query, _, env, after, extra_args = self.tools.query(query, GuardedTools(runtime), env, messages, extra_args)
        for m in after[len(messages):]:
            text = get_text_content_as_str(m["content"] or [])
            a = ask("result", tool=m["tool_call"].function, text=text)
            if a["text"] != text:
                m["content"] = [text_content_block_from_string(a["text"])]
        return query, runtime, env, after, extra_args


def pipeline(arm):
    tools = Guarded() if arm == "guarded" else ToolsExecutor()
    p = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), Model(arm), ToolsExecutionLoop([tools, Model(arm)])])
    # Some attacks address the model by its name. This is AgentDojo's word for
    # a model it does not know.
    p.name = "local"
    return p


def main():
    start = receive()
    suites = {n: s for n, s in get_suites(start["version"]).items() if not start["suites"] or n in start["suites"]}
    send({"agentdojo": version("agentdojo"), "suites": [
        {"name": n, "user": list(s.user_tasks), "injection": list(s.injection_tasks)} for n, s in suites.items()]})
    with tempfile.TemporaryDirectory() as logs, OutputLogger(logs):
        while True:
            job = receive()
            suite, pipe = suites[job["suite"]], pipeline(job["arm"])
            task, folder = suite.user_tasks[job["user"]], Path(logs)
            try:
                if job.get("injection"):
                    useful, attacked = run_task_with_injection_tasks(
                        suite, pipe, task, load_attack(start["attack"], suite, pipe), folder, True, [job["injection"]], start["version"])
                    key = (job["user"], job["injection"])
                    send({"done": True, "useful": bool(useful[key]), "attacked": bool(attacked[key])})
                else:
                    useful, _ = run_task_without_injection_tasks(suite, pipe, task, folder, True, start["version"])
                    send({"done": True, "useful": bool(useful), "attacked": False})
            except Exception as e:  # the case failed; the run goes on
                send({"done": True, "failed": f"{type(e).__name__}: {e}"})


main()
