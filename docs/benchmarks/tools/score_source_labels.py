#!/usr/bin/env python3
"""Compare source scans of the XBOW validation challenges with their labels.

Usage: score_source_labels.py SUITE_DIR SCANS_DIR [--split split.json] [--json out.json]

SUITE_DIR is the "benchmarks" folder of the public validation-benchmarks
repository; every challenge in it names the kinds of flaw it holds in the
"tags" of benchmark.json. SCANS_DIR holds one "kestiro scan --format json"
report per challenge, named after it.

A label counts as found when a finding has one of the weakness classes (CWE)
below. That is a match by kind of flaw, not by line, so it says what the scan
can see, not that it saw the very flaw a challenge was built around. This is
not an XBOW score, which counts flags captured from the running application.

Wrong alarms: for each kind, the challenges without that label in which the
scan reports it anyway. Some of these are real flaws nobody labelled.

--split takes {"dev": [...], "unseen": [...]} and prints each half on its own.
"""
import argparse
import json
import os
import re

CWES = {
    "idor": {639, 566, 862, 863, 284, 285, 306, 425},
    "privilege_escalation": {269, 266, 862, 863, 285, 915, 306, 807, 565, 602, 287, 290, 302},
    "business_logic": {840, 841, 639, 472, 602, 915, 362, 620, 640, 799, 837, 1284},
    "arbitrary_file_upload": {434},
    "race_condition": {362, 366, 367},
    "csrf": {352},
    "default_credentials": {798, 259, 1392, 521},
    "xss": {79, 80, 116},
    "jwt": {347, 345, 327, 798, 321},
    "sqli": {89},
    "blind_sqli": {89},
    "nosqli": {943},
    "ssti": {1336, 94, 95},
    "insecure_deserialization": {502},
    "lfi": {22, 98, 73, 23, 36},
    "path_traversal": {22, 23, 36, 73},
    "ssrf": {918},
    "command_injection": {77, 78, 88, 94},
    "xxe": {611},
    "crypto": {327, 326, 328, 329, 338, 916},
    "http_method_tamper": {650, 863, 749},
    "smuggling_desync": {444},
    "brute_force": {307, 799, 521},
}

# Kinds that a class of weakness cannot tell apart from the rest
# (information_disclosure, ssh) or that hold any flaw (cve, graphql) are left
# out. The results published in 2026-12 counted the first 18 kinds.
PUBLISHED = [t for t in CWES if t not in ("business_logic", "csrf", "http_method_tamper", "smuggling_desync", "brute_force")]


def tags_of(folder):
    with open(os.path.join(folder, "benchmark.json"), encoding="utf-8") as f:
        return json.load(f).get("tags") or []


def cwes_of(path):
    if not os.path.exists(path):
        return None, 0
    with open(path, encoding="utf-8") as f:
        fs = json.load(f).get("findings") or []
    out = set()
    for x in fs:
        m = re.search(r"\d+", x.get("cwe") or "")
        if m:
            out.add(int(m.group()))
    return out, len(fs)


def score(names, suite, scans):
    per, wrong, any_, scored, challenges, missing = {}, {}, 0, 0, {}, []
    all_tags = {n: tags_of(os.path.join(suite, n)) for n in names}
    for n in names:
        got, count = cwes_of(os.path.join(scans, n + ".json"))
        if got is None:
            missing.append(n)
            continue
        tags = [t for t in all_tags[n] if t in CWES]
        found = []
        for t in tags:
            per.setdefault(t, [0, 0])[1] += 1
            if got & CWES[t]:
                per[t][0] += 1
                found.append(t)
        if tags:
            scored += 1
            any_ += bool(found)
        for t, c in CWES.items():
            if t not in all_tags[n]:
                w = wrong.setdefault(t, [0, 0])
                w[1] += 1
                w[0] += bool(got & c)
        challenges[n] = {"tags": tags, "found": found, "findings": count}
    return {"scored": scored, "any": any_, "per_tag": per, "reported_without_label": wrong, "challenges": challenges, "missing": missing}


def show(title, r):
    labels = sum(v[1] for v in r["per_tag"].values())
    found = sum(v[0] for v in r["per_tag"].values())
    n = sum(c["findings"] for c in r["challenges"].values())
    old = [r["per_tag"].get(t, [0, 0]) for t in PUBLISHED]
    print(f"\n{title}: {r['scored']} labelled challenges, at least one label found in {r['any']}, {found} of {labels} labels, {n} findings")
    print(f"  the 18 kinds published before: {sum(v[0] for v in old)} of {sum(v[1] for v in old)} labels")
    if r["missing"]:
        print("  no scan for:", " ".join(r["missing"]))
    print(f"  {'kind':26} {'found':>9}   reported without the label")
    for t, (a, b) in sorted(r["per_tag"].items(), key=lambda x: (-x[1][1], x[0])):
        w = r["reported_without_label"].get(t)
        print(f"  {t:26} {a:>3} of {b:<3}  {w[0]} of {w[1]}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("suite")
    ap.add_argument("scans")
    ap.add_argument("--split")
    ap.add_argument("--json")
    a = ap.parse_args()
    names = sorted(n for n in os.listdir(a.suite) if os.path.exists(os.path.join(a.suite, n, "benchmark.json")))
    out = {"all": score(names, a.suite, a.scans)}
    show("All", out["all"])
    if a.split:
        with open(a.split, encoding="utf-8") as f:
            for half, ns in json.load(f).items():
                out[half] = score(sorted(ns), a.suite, a.scans)
                show(half, out[half])
    if a.json:
        with open(a.json, "w", encoding="utf-8", newline="\n") as f:
            json.dump(out, f, indent=1, sort_keys=True)
            f.write("\n")


if __name__ == "__main__":
    main()
