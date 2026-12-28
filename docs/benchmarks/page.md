# The results page

`kestiro bench page` makes a web page, a text page and a data file from signed
result folders, and signs them together.

    R=docs/benchmarks/results
    KEYS="--key docs/benchmarks/kestiro-benchmark.pub --key $R/2026-12/machine-signed/test-computer-1.pub --key $R/2026-12/machine-signed/test-computer-2.pub"
    kestiro bench page --results $R --out page/v1 --permissions docs/benchmarks/publish-decisions.json $KEYS
    kestiro bench page --check page/v1 --results $R $KEYS --key page-maker.pub

The published results were signed on three computers, so all three keys are
named. The page has a signature of its own: `page-maker.pub` is the public key of
whoever made it, from `keys/evidence_ed25519.pub` in their Kestiro folder.

- Every number is read from a signed folder. `--check` works the page out again
  from the folders and reports each difference.
- A new page names the one it replaces with `--before`. A result that was on
  the page before cannot disappear: it stays in the history, or is withdrawn
  with a reason.
- A number that got worse is marked as worse.
- A number is never shown without a baseline. When the terms of the only baseline
  keep it off the page, the page is refused until a person decides or another
  baseline is added.
- Suites we did not run are listed as "not run", with the reason.
