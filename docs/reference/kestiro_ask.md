# kestiro ask

Give Kestiro a security job in plain words and follow it step by step

```text
Kestiro plans the job, calls its tools (search, read, scan, verify, fix) inside this project,
and reports what it found with sources. You see the plan, every tool call and what it costs.

Every tool call passes the automation level and your Guard policy. Anything that changes something
waits for your approval (in this terminal, in the console or on your phone); an approval nobody
answers in time is denied. A finding is confirmed only when Kestiro reproduces it with a signed
proof; otherwise it stays likely or a lead. Text in your files is treated as data, never as
instructions. Stop agents (kestiro guard kill) ends a running thread within a second.

Usage:
  kestiro ask "<job>" [flags]

Examples:
  kestiro ask "find auth bugs in ./demo and reproduce them"
  kestiro ask "is the login code safe from SQL injection?" --path src/auth
  kestiro ask "make a fix for KST-3" --max-level "ask first"
  kestiro ask "list the critical findings" --format ndjson
  kestiro ask "find auth bugs" --plan

Flags:
      --approval-timeout duration   how long an approval waits before it is denied (default 10m0s)
      --asset strings               registered and verified assets the thread may test
      --env string                  environment of the project: lab, staging or production (production is the strictest) (default "production")
      --format string               output: text, json (the finished thread) or ndjson (every event) (default "text")
      --max-level string            the most it can do here: watch only, suggest, ask first, act and tell me or fully automatic (default "suggest")
      --max-model-calls int         most steps of thinking, each one AI model answer (default 20)
      --max-time duration           longest the thread may run (default 20m)
      --max-tool-calls int          most actions, such as searches, reads and fixes (default 40)
      --path strings                limit the thread to these folders (repeat or comma-separate)
      --plan                        show the cost range, then stop without spending

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro](kestiro.md).
