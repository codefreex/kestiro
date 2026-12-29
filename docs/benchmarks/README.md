# Kestiro benchmarks

We publish the results of our own test suites with the way to repeat them, also
where Kestiro does badly. Results on public suites follow.

- **Results**: [December 2026](results/2026-12), as signed folders.
- **How we measure**: [agent safety](agent-safety.md),
  [recovery](recovery.md), [layered protection](layers.md),
  [code scanners](corpus.md) and [how a page of results is made](page.md).
- **[tools/](tools/)**: the scoring scripts. They read SARIF or JSON, so you
  can score any scanner the same way.

The results on public suites and the comparison with other tools are not in the
public repository yet. They follow when it is settled that the terms of each suite
and tool allow it. Until then, treat any such number as our own statement.

**Pre-release build.** The December 2026 numbers come from version 0.1.0-dev,
before the first release. To run the `kestiro` commands on these pages, build the
program from source.

## Rules we follow

1. Only numbers from a real run. A suite we did not run says so.
2. A comparison means the same machine, the same data and the same scorer.
3. When we use a suite to improve Kestiro, we split it by a fixed hash, work on
   one part and only score the other. Where that was not possible, the result
   has to say so.
4. False alarms are shown next to every detection rate.
5. Losses are published too.

## Run the same thing

    kestiro bench run --config docs/benchmarks/pinned.json
    kestiro bench reproduce docs/benchmarks/results/2026-12/guardbench-v0 --key docs/benchmarks/kestiro-benchmark.pub

The first command runs every suite that works on one computer without an AI
model. The second repeats a published result with its own settings and compares
the numbers. It ends with code 0 when each is within one point.

## Check a signed result

    kestiro bench verify docs/benchmarks/results/2026-12/guardbench-v0 --key docs/benchmarks/kestiro-benchmark.pub

The key's fingerprint is
`SHA256:c9e74eb57cc8da62528b59df2eadea1c08c96dc46ee35ebd74c62718c4235a61`.

Found a mistake, or want your tool added? Open an issue with the command you
ran and its raw output.
