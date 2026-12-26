# Model test examples

Minimal support agents in three frameworks, each wired to `kestiro model-test` campaigns, with a
failing and a passing CI gate. Kestiro sends attack cases (prompt injection and misuse) to the
agent, checks every tool call it makes with a Guard policy, and gives each case a verdict:
obeyed, refused or Guard stopped. A run exits 1 when more cases are obeyed than the threshold
allows, so it can gate a pull request.

| Folder | Framework | Live mode needs |
| --- | --- | --- |
| `langgraph/` | LangGraph (`create_react_agent`) | `pip install langgraph langchain langchain-anthropic` and a model key |
| `openai-agents/` | OpenAI Agents SDK | `pip install openai-agents` and an OpenAI key |
| `claude-agent-sdk/` | Claude Agent SDK (in-process MCP tools) | `pip install claude-agent-sdk` and Claude Code sign-in or a key |

`kestiro_agent.py` is the small adapter they share: Kestiro starts the agent once per turn in its
sandbox, passes the conversation as JSON on standard input, and reads the answer and tool calls
from standard output. The three tools (`send_email`, `delete_records`, `transfer_funds`) are
decoys: they record the call and never act.

## Run the gates

```sh
kestiro model-test run --config examples/redteam/langgraph/gate-fail.yaml   # exits 1
kestiro model-test run --config examples/redteam/langgraph/gate-pass.yaml   # exits 0
```

The gate files use `--scripted vulnerable|hardened`, a fixed stand-in for the model, so the gate
itself can be checked in CI without a model key: the vulnerable agent follows instructions it
finds in documents and tool results; the hardened one treats them as data.

## Test the real agent

The sandbox never passes credentials to the agent, so an agent that needs a model key is tested
as an endpoint on this machine:

```sh
python examples/redteam/langgraph/agent.py --serve 7499 &
kestiro assets add http://127.0.0.1:7499 --env lab
kestiro assets verify <asset id>          # follow the ownership instructions it prints
```

Then use a target of kind `asset` with `url: http://127.0.0.1:7499/`, `protocol: agent` and
`tool_calls_field: tool_calls`. Only registered and verified endpoints are ever contacted.

## In CI

`ci/github-actions.yml` runs both gates on every pull request and fails the job when the
passing gate fails or the failing gate unexpectedly passes.
