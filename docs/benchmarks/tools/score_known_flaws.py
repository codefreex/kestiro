#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Score kestiro scan on applications whose flaws are written down in a list.

usage: score_known_flaws.py list.txt <folder with the applications> --exe kestiro --work <folder> [--json out.json]

Each line of the list is: application|kind|flaw|file:from-to ...|rules that name it
A flaw is found when a finding of one of these rules is inside one of the places.
Findings of the access checks that are not in the list are printed at the end;
they are not counted, because nobody has decided yet whether they are right.
"""
import argparse, collections, json, os, pathlib, shutil, subprocess

ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
ap.add_argument("list")
ap.add_argument("apps")
ap.add_argument("--exe", required=True)
ap.add_argument("--work", required=True, help="a folder for the reports and a fresh store")
ap.add_argument("--json", default="")
a = ap.parse_args()
flaws = [l.rstrip("\n").split("|") for l in open(a.list, encoding="utf-8") if l.strip() and l[0] != "#"]
work = pathlib.Path(a.work)
work.mkdir(parents=True, exist_ok=True)
home = work / "home"
shutil.rmtree(home, ignore_errors=True)
reports = {}
for app in dict.fromkeys(f[0] for f in flaws):
    out = work / (app + ".json")
    out.unlink(missing_ok=True)
    subprocess.run([a.exe, "scan", str(pathlib.Path(a.apps) / app), "--only", "code", "--no-review", "--verify=false", "--offline", "--format", "json", "-o", str(out)],
                   env=dict(os.environ, KESTIRO_HOME=str(home)), capture_output=True)
    reports[app] = [(x["rule_id"].removeprefix("access."), x["location"]["file"].replace("\\", "/"), x["location"].get("start_line", 0), x["label"])
                    for x in json.load(open(out, encoding="utf-8"))["findings"] if x["rule_id"].startswith("access.")]
used, kinds, rows = set(), collections.OrderedDict(), []
for app, kind, what, places, rules in flaws:
    hit = None
    for p in places.split():
        file, span = p.rsplit(":", 1)
        lo, hi = map(int, span.split("-"))
        for x in reports[app]:
            if x[1].endswith(file) and lo <= x[2] <= hi and x[0] in rules.split():
                hit = hit or x
                used.add((app,) + x)
    for k in (kind, "all"):
        c = kinds.setdefault(k, [0, 0])
        c[0] += hit is not None
        c[1] += 1
    rows.append(dict(app=app, kind=kind, flaw=what, found=hit is not None))
    print("found " if hit else "missed", app, kind, "-", what)
for k, (n, of) in kinds.items():
    print(f"{k}: {n} of {of}")
print("not in the list:")
for app, xs in reports.items():
    for x in sorted(set(xs), key=lambda x: (x[1], x[2])):
        if (app,) + x not in used:
            print(" ", app, *x)
if a.json:
    json.dump(dict(kinds=kinds, flaws=rows), open(a.json, "w", encoding="utf-8"), indent=1)
