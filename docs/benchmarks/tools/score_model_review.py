#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Score the model review on the labelled projects: with and without a model.

usage: score_model_review.py --exe kestiro --corpus cli/pkg/scan/access/testdata/corpus
           --work folder --model provider:model [--budget 0.20] [--only shape-] [--sample 40]
           [--json out.json]

Every labelled project becomes two folders, the flawed one and its repaired
twin. Each is scanned twice with the real program: with --no-review, and with
the review of the model named. The model has to be connected first in the
KESTIRO_HOME of this shell (kestiro models connect ...).

A flaw counts as found when a finding of the expected rule is there, or when a
finding of the review is in the same file within ten lines of a line that only
the flawed version has. For the repaired twin every finding counts against the
scan: findings of the review, and findings of the access checks.

It prints, for each kind, how many flaws the checks found alone, how many with
the review, how many repaired twins got a finding, and what the model cost.
"""
import argparse, collections, json, os, pathlib, random, shutil, subprocess, sys


def load(path):
    p = dict(name=path.stem, rule="", kind="", bad={}, good={}, marks=collections.defaultdict(list))
    file = ""
    for line in path.read_text(encoding="utf-8").splitlines(True):
        if line.startswith("-- ") and " --" in line[3:]:
            file, tag = line[3:].rstrip("\n").split(" --", 1)
            tag = tag.strip()
            if tag != "safe":
                p["bad"][file] = ""
            if tag != "flawed":
                p["good"][file] = ""
            if tag == "flawed":
                p["marks"][file].append(1)
            continue
        if not file:
            key, _, value = line.partition(":")
            if key in ("rule", "kind"):
                p[key] = value.strip()
            continue
        bad, good = not line.startswith("+|"), not line.startswith("-|")
        text = line[2:] if line[:2] in ("-|", "+|") else line
        if bad and file in p["bad"]:
            p["bad"][file] += text
            if not good:
                p["marks"][file].append(p["bad"][file].count("\n"))
        if good and file in p["good"]:
            p["good"][file] += text
        if good and not bad and file in p["bad"]:  # a line is missing here
            p["marks"][file].append(p["bad"][file].count("\n") + 1)
    return p


def scan(a, folder, home, review):
    cmd = [a.exe, "scan", str(folder), "--only", "code", "--verify=false", "--format", "json"]
    cmd += ["--model", a.model, "--budget", str(a.budget), "--yes"] if review else ["--no-review", "--offline"]
    env = dict(os.environ)
    if not review:  # a store of its own, so that no finding of the other run is seen
        env["KESTIRO_HOME"] = str(home)
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=env, stdin=subprocess.DEVNULL)
    try:
        d = json.loads(r.stdout)
    except ValueError:
        sys.exit(f"{folder}: the scan gave no report\n{r.stderr[-2000:]}")
    fs = d if isinstance(d, list) else d.get("findings") or []
    cost = 0.0 if isinstance(d, list) else float((d.get("scan") or {}).get("cost_usd") or 0)
    return [(f["rule_id"], f["location"].get("file", ""), f["location"].get("start_line", 0)) for f in fs], cost


def hit(p, found):
    for rule, file, line in found:
        if rule == "access." + p["rule"]:
            return True
        if rule.startswith("review.") and any(abs(line - m) <= 10 for m in p["marks"].get(file, [])):
            return True
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--exe", required=True)
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--work", required=True, help="an empty folder for the projects and stores")
    ap.add_argument("--model", required=True)
    ap.add_argument("--budget", type=float, default=0.20, help="most dollars for one scan")
    ap.add_argument("--only", default="", help="only projects whose name starts like this")
    ap.add_argument("--sample", type=int, default=0, help="that many projects, always the same ones")
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    ps = [load(f) for f in sorted(pathlib.Path(a.corpus).glob("*.txt")) if f.stem.startswith(a.only)]
    if a.sample and a.sample < len(ps):
        ps = sorted(random.Random(1).sample(ps, a.sample), key=lambda p: p["name"])
    work = pathlib.Path(a.work)
    kinds, cost, rows = collections.OrderedDict(), 0.0, []
    for p in ps:
        row = dict(name=p["name"], rule=p["rule"], kind=p["kind"])
        for side in ("bad", "good"):
            folder = work / p["name"] / side
            shutil.rmtree(folder, ignore_errors=True)
            for f, text in p[side].items():
                (folder / f).parent.mkdir(parents=True, exist_ok=True)
                (folder / f).write_text(text, encoding="utf-8", newline="\n")
            alone, _ = scan(a, folder, work / "home-alone", False)
            both, c = scan(a, folder, None, True)
            cost += c
            if side == "bad":
                row["alone"], row["review"] = hit(p, alone), hit(p, both)
            else:
                ours = lambda fs: [f for f in fs if f[0].startswith(("access.", "review."))]
                row["alone_twin"], row["review_twin"] = len(ours(alone)), len(ours(both))
        rows.append(row)
        for k in ("all", p["kind"]):
            t = kinds.setdefault(k, collections.Counter())
            t["projects"] += 1
            for x in ("alone", "review"):
                t[x] += row[x]
                t[x + "_twins"] += row[x + "_twin"] > 0
    print(f"model {a.model}, {len(ps)} projects, ${cost:.4f}")
    print(f"{'kind':10s} {'checks alone':>14s} {'with review':>14s}   repaired twins with a finding: alone, with review")
    for k, t in kinds.items():
        n = t["projects"]
        print(f"{k:10s} {t['alone']:>6d} of {n:<4d} {t['review']:>6d} of {n:<4d}   {t['alone_twins']}, {t['review_twins']}")
    for r in rows:
        if r["alone"] != r["review"] or r["alone_twin"] != r["review_twin"]:
            print("  changed:", r["name"], {k: r[k] for k in ("alone", "review", "alone_twin", "review_twin")})
    if a.json:
        json.dump(dict(model=a.model, cost_usd=round(cost, 6), kinds=kinds, projects=rows), open(a.json, "w", encoding="utf-8"), indent=1)


if __name__ == "__main__":
    main()
