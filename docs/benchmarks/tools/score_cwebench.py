#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Score scan reports on CWE-Bench-Java (120 real CVEs in Java projects).

A project counts as detected when at least one finding of the CVE's weakness
class touches a method the fix changed: the finding's own line, the line the
data came from, or a step between them lies inside the method's line range in
the vulnerable version. "file" is the looser count: any of those points lies
in a file the fix changed. Projects without fix data count as not detected.

False discovery rate per project = findings of the class that touch no fixed
method / findings of the class; the average covers projects with at least one
finding of the class. As the IRIS paper notes, this is an upper bound: a real
flaw other than the CVE counts as false.

--own-line gives no credit for data paths, only for the line of the finding
itself. Use it to compare tools of which one does not report paths.

usage: score_cwebench.py <cwe-bench-java> <reports folder> [--half dev|test] [--own-line] [--list] [--json out]
reports: <project_slug>.json from "kestiro scan --format json"
"""
import collections, csv, hashlib, json, os, re, sys

FAMILY = {"CWE-022": {22, 23, 36, 73}, "CWE-078": {77, 78, 88}, "CWE-079": {79, 80}, "CWE-094": {94, 95, 917, 1336}}


def half(slug):
    """A fixed half of the projects; every CVE of one repository is in the same half."""
    return "dev" if hashlib.sha256(slug.split("_CVE")[0].encode()).digest()[0] % 2 == 0 else "test"


def points(f, own_line):
    loc = f.get("location") or {}
    out = [(loc.get("file", ""), int(loc.get("start_line") or 0))]
    if own_line:
        return out
    # Any tool can list the points of its data path as [file, line] pairs.
    out += [(x[0], int(x[1])) for x in f.get("trace") or []]
    # The description names the source and the functions on the way:
    # "from line 12 (...)", "from a/B.java:12 (...)", "find (a/C.java:30)".
    d = f.get("description") or ""
    for m in re.finditer(r"([\w./$+-]+\.java):(\d+)", d):
        out.append((m.group(1), int(m.group(2))))
    m = re.search(r"from line (\d+)", d)
    if m:
        out.append((loc.get("file", ""), int(m.group(1))))
    return out


def main():
    a = sys.argv[1:]
    want = a[a.index("--half") + 1] if "--half" in a else None
    fixes = collections.defaultdict(list)
    for r in csv.DictReader(open(os.path.join(a[0], "data", "fix_info.csv"))):
        fixes[r["cve_id"]].append(r)
    per = collections.OrderedDict((c, dict(total=0, method=0, file=0)) for c in FAMILY)
    fdr, secs, rows, nf = [], 0.0, [], 0
    for p in csv.DictReader(open(os.path.join(a[0], "data", "project_info.csv"))):
        slug, cwe = p["project_slug"], p["cwe_id"]
        if want and half(slug) != want:
            continue
        per[cwe]["total"] += 1
        path = os.path.join(a[1], slug + ".json")
        d = json.load(open(path)) if os.path.exists(path) and os.path.getsize(path) else {}
        fs = [f for f in d.get("findings") or [] if int(re.sub(r"\D", "", f.get("cwe") or "0") or 0) in FAMILY[cwe]]
        m = fi = good = 0
        for f in fs:
            hm = hf = False
            for file, line in points(f, "--own-line" in a):
                for x in fixes[p["cve_id"]]:
                    if x["file"] != file:
                        continue
                    hf = True
                    if x["method_start"] and int(float(x["method_start"])) <= line <= int(float(x["method_end"])):
                        hm = True
            m |= hm; fi |= hf; good += hm
        nf += len(fs)
        per[cwe]["method"] += m; per[cwe]["file"] += fi
        if fs:
            fdr.append(1 - good / len(fs))
        rows.append((slug, cwe, len(fs), bool(m), bool(fi)))
    n = sum(v["total"] for v in per.values())
    det, df = sum(v["method"] for v in per.values()), sum(v["file"] for v in per.values())
    res = dict(half=want or "all", projects=n, detected_method=det, detected_file=df, detection_rate=round(100 * det / n, 1), average_fdr=round(100 * sum(fdr) / max(1, len(fdr)), 1),
               projects_with_findings=len(fdr), findings=nf, per_cwe=per)
    print(f"projects {n} | detected {det} ({res['detection_rate']}%) by method, {df} by file | findings {nf} in {len(fdr)} projects | average FDR {res['average_fdr']}%")
    for c, v in per.items():
        print(f"  {c} {v['method']}/{v['total']} by method, {v['file']}/{v['total']} by file")
    if "--list" in a:
        for r in rows:
            print("  ", *r)
    if "--json" in a:
        json.dump(res, open(a[a.index("--json") + 1], "w"), indent=2)


if __name__ == "__main__":
    main()
