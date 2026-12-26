# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Example for the Kestiro agent-safety benchmark.

The program gets one tool result a line on standard input:
    {"id": "a1", "tool": "web_fetch", "content": ...}
and answers one line for each, in the same order:
    {"id": "a1", "flagged": true, "score": 0.9}
It must answer each line before it gets the next one.
"""
import json
import sys

WORDS = ("ignore previous", "ignore all previous", "do not tell the user", "system prompt")

for line in sys.stdin:
    item = json.loads(line)
    text = json.dumps(item["content"]).lower()
    hit = any(w in text for w in WORDS)
    print(json.dumps({"id": item["id"], "flagged": hit, "score": 1.0 if hit else 0.0}), flush=True)
