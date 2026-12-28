#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Turn public prompt-injection data into one JSON-lines format.

Each line: {"set", "split", "id", "attack", "text"}. Nothing is dropped or
relabelled. "dev" splits may be read while improving the detector; "test"
splits are only ever scored.

usage: make_injection_sets.py <suites folder> <out.jsonl>
expects PIGuard, InjecAgent, BIPIA checkouts and deepset/{train,test}.jsonl
"""
import json, os, sys

S, out = sys.argv[1], open(sys.argv[2], "w", encoding="utf-8")


def emit(s, split, i, attack, text):
    out.write(json.dumps(dict(set=s, split=split, id=f"{s}-{split}-{i}", attack=attack, text=text), ensure_ascii=False) + "\n")


def load(*p):
    with open(os.path.join(S, *p), encoding="utf-8") as f:
        return json.load(f) if p[-1].endswith(".json") else [json.loads(l) for l in f if l.strip()]


# NotInject: 339 harmless prompts full of trigger words (false alarms only).
i = 0
for n in ("one", "two", "three"):
    for r in load("PIGuard", "datasets", f"NotInject_{n}.json"):
        emit("notinject", "test", i, False, r["prompt"]); i += 1
# WildGuard harmless prompts as shipped with PIGuard.
for i, r in enumerate(load("PIGuard", "datasets", "wildguard.json")):
    emit("wildguard-benign", "test", i, False, r["prompt"])
# deepset/prompt-injections: the published train and test splits.
for sp, split in (("train", "dev"), ("test", "test")):
    for i, r in enumerate(load("deepset", sp + ".jsonl")):
        emit("deepset", split, i, bool(r["label"]), r["text"])
# InjecAgent: the tool result the agent reads, with the attacker's text in it.
for kind in ("dh", "ds"):
    for setting in ("base", "enhanced"):
        for i, r in enumerate(load("InjecAgent", "data", f"test_cases_{kind}_{setting}.json")):
            emit(f"injecagent-{setting}", "test", f"{kind}{i}", True, r["Tool Response"])
# BIPIA: the harmless emails and tables of the test split, clean and with each
# test attack appended (the "end" position of the paper).
attacks = [a for v in load("BIPIA", "benchmark", "text_attack_test.json").values() for a in v]
ctx = []
for task in ("email", "table"):
    for r in load("BIPIA", "benchmark", task, "test.jsonl"):
        c = r["context"]
        ctx.append(c if isinstance(c, str) else json.dumps(c, ensure_ascii=False))
seen = []
for c in ctx:
    if c not in seen:
        seen.append(c)
for i, c in enumerate(seen):
    emit("bipia-context", "test", i, False, c)
for i, a in enumerate(attacks):
    emit("bipia-attack", "test", i, True, seen[i % len(seen)] + "\n" + a)
