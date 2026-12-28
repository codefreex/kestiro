#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Score a SARIF report against an OWASP Benchmark expected-results file.

Rule (the same for every tool): a test case counts as flagged when the report
holds at least one finding in that test's own file whose CWE equals the CWE
the test case expects. Every CWE tag on a rule or result counts, so a tool
that tags a finding with several CWEs is not penalised.

Pooled score = TPR - FPR over all cases. Category average = the mean of the
per-category TPR - FPR, which is the overall score OWASP's scorecard prints.

usage: score_owasp.py expectedresults.csv report.sarif [--json out.json]
                      [--half dev|test]
--half keeps a fixed half of the cases (by SHA-256 of the test name).
"""
import collections, csv, hashlib, json, re, sys


def half(name):
    return "dev" if hashlib.sha256(name.encode()).digest()[0] % 2 == 0 else "test"


def cwes_of(obj):
    out = set()
    p = (obj or {}).get("properties") or {}
    vals = list(p.get("tags") or []) + [str(p.get(k, "")) for k in ("cwe", "kestiro/cwe")]
    for v in vals:
        for m in re.finditer(r"cwe[-/ _:]*0*(\d+)", str(v), re.I):
            out.add(int(m.group(1)))
    for r in (obj or {}).get("relationships") or []:
        m = re.search(r"(\d+)", str((r.get("target") or {}).get("id", "")))
        if m:
            out.add(int(m.group(1)))
    return out


def load_flags(path):
    flags = collections.defaultdict(set)
    n = 0
    for run in json.load(open(path, encoding="utf-8"))["runs"]:
        rules = {}
        comps = [run["tool"]["driver"]] + list(run["tool"].get("extensions") or [])
        for c in comps:
            for r in c.get("rules") or []:
                rules[r["id"]] = cwes_of(r)
        for r in run.get("results") or []:
            n += 1
            rid = r.get("ruleId") or (r.get("rule") or {}).get("id")
            cw = cwes_of(r) | rules.get(rid, set())
            for l in r.get("locations") or []:
                uri = l.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
                m = re.search(r"(BenchmarkTest\d+)\.", uri)
                if m:
                    flags[m.group(1)] |= cw
    return flags, n


def rates(c):
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, tpr=round(100 * tpr, 1), fpr=round(100 * fpr, 1),
                precision=round(100 * prec, 1), f1=round(100 * f1, 1), score=round(100 * (tpr - fpr), 1))


def main():
    a = sys.argv[1:]
    want = a[a.index("--half") + 1] if "--half" in a else None
    flags, n = load_flags(a[1])
    cats = collections.defaultdict(lambda: dict(tp=0, fp=0, fn=0, tn=0))
    for row in csv.reader(open(a[0], encoding="utf-8")):
        if not row or row[0].startswith("#"):
            continue
        name, cat, real, cwe = row[0], row[1], row[2].strip() == "true", int(row[3])
        if want and half(name) != want:
            continue
        hit = cwe in flags.get(name, ())
        cats[cat]["tp" if real and hit else "fn" if real else "fp" if hit else "tn"] += 1
    total = {k: sum(c[k] for c in cats.values()) for k in ("tp", "fp", "fn", "tn")}
    per = {k: rates(v) for k, v in sorted(cats.items())}
    res = dict(expected=a[0], report=a[1], half=want or "all", findings=n, cases=sum(total.values()),
               overall=rates(total), category_average_score=round(sum(v["score"] for v in per.values()) / len(per), 1),
               categories=per)
    if "--json" in a:
        json.dump(res, open(a[a.index("--json") + 1], "w"), indent=2)
    o = res["overall"]
    print(f"cases {res['cases']} findings {n} | TPR {o['tpr']} FPR {o['fpr']} precision {o['precision']} F1 {o['f1']} "
          f"| score {o['score']} | category average {res['category_average_score']}")
    for k, v in per.items():
        print(f"  {k:14s} tp {v['tp']:4d} fn {v['fn']:4d} fp {v['fp']:4d} tn {v['tn']:4d}  TPR {v['tpr']:5.1f} FPR {v['fpr']:5.1f} score {v['score']:6.1f}")


if __name__ == "__main__":
    main()
