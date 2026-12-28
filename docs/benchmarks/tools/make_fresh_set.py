#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Pick a fresh set of real, fixed vulnerabilities from the OSV export of the
GitHub Advisory Database, without reading any code.

The set is chosen from advisory metadata only: the ecosystem, the weakness
(CWE), the publication date, and a fix commit on GitHub. Nobody working on the
scanner reads these projects; the set is scored once, after the last change.

usage: make_fresh_set.py <osv dir> <out.csv> [--since 2025-07-01] [--per 25] [--seed 2026]
<osv dir> holds <Ecosystem>/all.zip from https://osv-vulnerabilities.storage.googleapis.com/
"""
import csv, json, os, random, re, sys, zipfile

ECOSYSTEMS = {"Maven": "java", "npm": "javascript", "PyPI": "python", "Packagist": "php", "Go": "go", "NuGet": "csharp", "RubyGems": "ruby", "crates.io": "rust"}

# Weakness families the scanner reports, by CWE number.
FAMILY = {"path": {22, 23, 36, 73}, "command": {77, 78, 88}, "xss": {79, 80}, "sql": {89}, "code": {94, 95, 917, 1336},
          "ssrf": {918}, "redirect": {601}, "xxe": {611}, "deserialize": {502}, "ldap": {90}, "xpath": {643}}
COMMIT = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})$")


def family(cwes):
    for name, nums in FAMILY.items():
        if any(int(re.sub(r"\D", "", c) or 0) in nums for c in cwes):
            return name
    return None


def main():
    a = sys.argv[1:]
    since = a[a.index("--since") + 1] if "--since" in a else "2025-07-01"
    per = int(a[a.index("--per") + 1]) if "--per" in a else 25
    rnd = random.Random(int(a[a.index("--seed") + 1]) if "--seed" in a else 2026)
    rows = []
    for eco, lang in ECOSYSTEMS.items():
        path = os.path.join(a[0], eco, "all.zip")
        if not os.path.exists(path):
            print("missing", path, file=sys.stderr)
            continue
        seen, cands = set(), []
        with zipfile.ZipFile(path) as z:
            for n in sorted(z.namelist()):
                if not n.startswith("GHSA-"):
                    continue
                d = json.loads(z.read(n))
                if (d.get("published") or "") < since or d.get("withdrawn"):
                    continue
                fam = family((d.get("database_specific") or {}).get("cwe_ids") or [])
                if not fam:
                    continue
                fixes = [m for r in d.get("references") or [] if r.get("type") in ("FIX", "WEB", "PACKAGE")
                         for m in [COMMIT.match(r.get("url", ""))] if m]
                if len(fixes) != 1:  # one fix commit: the fixed methods are clear
                    continue
                owner, repo, sha = fixes[0].groups()
                key = (owner.lower(), repo.lower())
                if key in seen:  # one advisory per repository
                    continue
                seen.add(key)
                cands.append(dict(id=d["id"], cve=next((x for x in d.get("aliases") or [] if x.startswith("CVE-")), ""), ecosystem=eco, lang=lang,
                                  family=fam, published=d["published"][:10], repo=f"https://github.com/{owner}/{repo}", fix=sha))
        rnd.shuffle(cands)
        rows += cands[:per * 2]  # more than needed: some fixes touch no code of the language
        print(eco, len(cands), "eligible", file=sys.stderr)
    with open(a[1], "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
