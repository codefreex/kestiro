#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Score scan reports on a fresh set made by make_fresh_set.py and
fetch_fresh_set.py.

The rule follows score_cwebench.py: an advisory counts as found when a finding
of its weakness family touches a function that the fix changed: the finding's
own line, the line its data came from, or a step between them lies inside that
function in the vulnerable version. A changed line outside any function counts
on its own, with three lines either side. "file" is the looser count: a point
lies in a file the fix changed.

<funcs.json> gives the functions of each changed file: {id: {file: [[start, end], ...]}}.
Make it with any parser; ours is the data-flow engine's function list.

usage: score_fresh.py <fixes.jsonl> <funcs.json> <reports dir> [--own-line] [--list] [--json out]
"""
import collections, json, os, re, sys

FAMILY = {"path": {22, 23, 36, 73}, "command": {77, 78, 88}, "xss": {79, 80}, "sql": {89}, "code": {94, 95, 917, 1336},
          "ssrf": {918}, "redirect": {601}, "xxe": {611}, "deserialize": {502}, "ldap": {90}, "xpath": {643}}
SRC = re.compile(r"([\w./$+-]+\.(?:java|py|js|jsx|mjs|cjs|ts|tsx|php|go|cs|rb|rs|kt)):(\d+)")


def points(f, own_line):
    loc = f.get("location") or {}
    out = [(loc.get("file", ""), int(loc.get("start_line") or 0))]
    if own_line:
        return out
    out += [(x[0], int(x[1])) for x in f.get("trace") or []]
    d = f.get("description") or ""
    out += [(m.group(1), int(m.group(2))) for m in SRC.finditer(d)]
    m = re.search(r"from line (\d+)", d)
    if m:
        out.append((loc.get("file", ""), int(m.group(1))))
    return out


def targets(changed, funcs):
    """Line ranges the fix changed, widened to their functions."""
    out = collections.defaultdict(list)
    for file, lines in changed.items():
        fs = funcs.get(file) or []
        for ln in lines:
            inner = [r for r in fs if r[0] <= ln <= r[1]]
            if inner:
                r = min(inner, key=lambda r: r[1] - r[0])
                out[file].append((r[0], r[1]))
            else:
                out[file].append((ln - 3, ln + 3))
    return out


def main():
    a = sys.argv[1:]
    own = "--own-line" in a
    funcs = json.load(open(a[1]))
    per = collections.OrderedDict()
    fdr, rows, nf = [], [], 0
    for l in open(a[0]):
        r = json.loads(l)
        per.setdefault(r["lang"], dict(total=0, method=0, file=0))
        per[r["lang"]]["total"] += 1
        tg = targets(r["changed"], funcs.get(r["id"]) or {})
        path = os.path.join(a[2], r["id"] + ".json")
        d = json.load(open(path)) if os.path.exists(path) and os.path.getsize(path) else {}
        want = FAMILY[r["family"]]
        fs = [f for f in d.get("findings") or [] if int(re.sub(r"\D", "", f.get("cwe") or "0") or 0) in want]
        m = fi = good = 0
        for f in fs:
            hm = hf = False
            for file, line in points(f, own):
                if file in tg:
                    hf = True
                    if any(lo <= line <= hi for lo, hi in tg[file]):
                        hm = True
            m |= hm; fi |= hf; good += hm
        nf += len(fs)
        per[r["lang"]]["method"] += m
        per[r["lang"]]["file"] += fi
        if fs:
            fdr.append(1 - good / len(fs))
        rows.append((r["id"], r["lang"], r["family"], len(fs), bool(m), bool(fi)))
    n = sum(v["total"] for v in per.values())
    det = sum(v["method"] for v in per.values())
    res = dict(advisories=n, detected=det, detection_rate=round(100 * det / max(1, n), 1), average_fdr=round(100 * sum(fdr) / max(1, len(fdr)), 1),
               with_findings=len(fdr), findings=nf, per_language=per)
    print(f"advisories {n} | detected {det} ({res['detection_rate']}%) by function | findings {nf} in {len(fdr)} | average FDR {res['average_fdr']}%")
    for k, v in per.items():
        print(f"  {k:<11} {v['method']}/{v['total']} by function, {v['file']}/{v['total']} by file")
    if "--list" in a:
        for r in rows:
            print("  ", *r)
    if "--json" in a:
        json.dump(res, open(a[a.index("--json") + 1], "w"), indent=2)


if __name__ == "__main__":
    main()
