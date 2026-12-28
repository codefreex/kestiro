# Scoring code scanners

`kestiro bench owasp` scores Kestiro on the
[OWASP Benchmark](https://owasp.org/www-project-benchmark/) for Java or Python.
`kestiro bench corpus` does the same with any folder of labelled code.

    git clone https://github.com/OWASP-Benchmark/BenchmarkJava
    kestiro bench owasp --path BenchmarkJava --part test

A case counts as flagged when a tool reports the weakness class the case was
made for, in the file of that case. The score is the share of real flaws found
minus the share of look-alikes flagged, as OWASP defines it.

## Your own labelled code

Put a `labels.json` next to the code:

    {
      "name": "our-code",
      "version": "2026-12",
      "licence": "MIT",
      "cases": [
        {"id": "login-1", "file": "src/login.py", "category": "sql-injection", "cwe": 89, "vulnerable": true},
        {"id": "login-2", "file": "src/login_fixed.py", "category": "sql-injection", "cwe": 89, "vulnerable": false}
      ]
    }

One file holds one case. `vulnerable: false` marks code that looks like a flaw
and is not.

## The unseen part

The cases are split once, by a hash of their number. We improve Kestiro on
`--part dev` and publish `--part test`. The part is written in the result.

## Other tools and plain AI models

- `--baseline bandit` starts a tool that is installed on this computer and
  whose licence allows publishing.
- `--tool-report name@version=file` reads a SARIF report you made with any
  tool.
- `--baseline claude-code`, `codex-cli`, `gemini-cli` or `mini-swe-agent`,
  together with `--model <model>` and `--budget <dollars>`, starts that agent on
  this computer. It gets the same files, the same model and the same amount of
  money, and no Kestiro tools. Its own login pays for the model.

A tool is only shown on a results page when its terms allow it.
`kestiro bench terms` lists what each licence says and when we read it. Where a
licence leaves it open, a person decides and writes the decision with a reason
into [publish-decisions.json](publish-decisions.json).
