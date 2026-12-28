#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Turn Semgrep SARIF (with --dataflow-traces) into the findings format that
score_cwebench.py reads. Every step of a data path is kept, so Semgrep gets
credit for a path through a fixed method the same way Kestiro does.

usage: semgrep_to_findings.py report.sarif out.json [path prefix to strip]
"""
import json, re, sys


def point(loc, strip):
    p = loc["physicalLocation"]
    uri = p["artifactLocation"]["uri"].removeprefix("file://")
    return [uri.removeprefix(strip).lstrip("/"), int(p.get("region", {}).get("startLine", 0))]


def main():
    strip = sys.argv[3] if len(sys.argv) > 3 else "/src/"
    out = []
    for run in json.load(open(sys.argv[1], encoding="utf-8"))["runs"]:
        rules = {r["id"]: r for r in run["tool"]["driver"].get("rules") or []}
        for r in run.get("results") or []:
            tags = (rules.get(r["ruleId"], {}).get("properties") or {}).get("tags") or []
            cwes = {m.group(1) for t in tags for m in [re.search(r"CWE-(\d+)", str(t))] if m}
            f, line = point(r["locations"][0], strip)
            trace = [point(l["location"], strip) for c in r.get("codeFlows") or [] for t in c["threadFlows"] for l in t["locations"]]
            for c in sorted(cwes):
                out.append(dict(cwe="CWE-" + c, rule_id=r["ruleId"], location=dict(file=f, start_line=line), trace=trace))
    json.dump(dict(findings=out), open(sys.argv[2], "w"))


if __name__ == "__main__":
    main()
