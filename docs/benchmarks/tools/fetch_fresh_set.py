#!/usr/bin/env python3
# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
"""Fetch each advisory of a fresh set at its vulnerable version and record
which lines its fix changed. Nothing here reads the code beyond the diff
line numbers.

For each row of <set.csv> the fix commit and its parent are fetched; the
project is checked out at the parent (the vulnerable version) into
<out>/projects/<id>; the fix's changed lines in source files of the
advisory's language (tests excluded), numbered as in the vulnerable version,
go to <out>/fixes.jsonl. Rows whose fix changes no such file, or more than
<max files>, are dropped. At most <per> rows per language are kept, in the
order of the set.

usage: fetch_fresh_set.py <set.csv> <out dir> [--per 25] [--max-files 8]
"""
import csv, json, os, re, subprocess, sys

EXT = {"java": (".java",), "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"), "python": (".py",), "php": (".php",),
       "go": (".go",), "csharp": (".cs",), "ruby": (".rb",), "rust": (".rs",)}
TEST = re.compile(r"(^|/)(tests?|spec|__tests__|testdata|fixtures?)(/|$)|_test\.go$|Test\.java$|Tests?\.cs$|\.(test|spec)\.[jt]sx?$|_spec\.rb$|test_[^/]*\.py$")
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@")


def git(*a, cwd=None, timeout=900):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, timeout=timeout, errors="replace")


def main():
    a = sys.argv[1:]
    per = int(a[a.index("--per") + 1]) if "--per" in a else 25
    maxf = int(a[a.index("--max-files") + 1]) if "--max-files" in a else 8
    out = a[1]
    os.makedirs(os.path.join(out, "projects"), exist_ok=True)
    kept = {}
    done = set()
    fx_path = os.path.join(out, "fixes.jsonl")
    if os.path.exists(fx_path):
        for l in open(fx_path):
            r = json.loads(l)
            done.add(r["id"])
            kept[r["lang"]] = kept.get(r["lang"], 0) + 1
    fx = open(fx_path, "a")
    for row in csv.DictReader(open(a[0])):
        lang = row["lang"]
        if row["id"] in done or kept.get(lang, 0) >= per:
            continue
        d = os.path.join(out, "projects", row["id"])
        os.makedirs(d, exist_ok=True)
        try:
            if not os.path.exists(os.path.join(d, ".git")):
                git("init", "-q", cwd=d)
                git("remote", "add", "origin", row["repo"] + ".git", cwd=d)
            if git("fetch", "-q", "--depth", "2", "origin", row["fix"], cwd=d).returncode != 0:
                print("fetch failed", row["id"], file=sys.stderr)
                continue
            diff = git("diff", "--unified=0", "--no-color", "FETCH_HEAD~1", "FETCH_HEAD", cwd=d).stdout
        except subprocess.TimeoutExpired:
            print("timeout", row["id"], file=sys.stderr)
            continue
        files, cur = {}, None
        for l in diff.splitlines():
            if l.startswith("--- "):
                p = l[4:]
                cur = p[2:] if p.startswith("a/") else None
                if cur and (not cur.endswith(EXT[lang]) or TEST.search(cur)):
                    cur = None
            elif cur and (m := HUNK.match(l)):
                start, n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                # A pure insertion (n == 0) is placed after line "start".
                lines = list(range(start, start + n)) if n else [start, start + 1]
                files.setdefault(cur, []).extend(lines)
        if not files or len(files) > maxf:
            print("dropped", row["id"], len(files), "files", file=sys.stderr)
            subprocess.run(["rm", "-rf", d])
            continue
        git("checkout", "-q", "FETCH_HEAD~1", cwd=d)
        subprocess.run(["rm", "-rf", os.path.join(d, ".git")])
        open(os.path.join(d, ".done"), "w").close()
        fx.write(json.dumps(dict(row, changed=files)) + "\n")
        fx.flush()
        kept[lang] = kept.get(lang, 0) + 1
        print("ok", row["id"], lang, row["family"], len(files), "files", file=sys.stderr)
    print(json.dumps(kept))


if __name__ == "__main__":
    main()
