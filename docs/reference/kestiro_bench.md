# kestiro bench

Run public test suites with same-model baselines

```text
Runs a benchmark with a pinned configuration, compares it with a baseline under
the same conditions, and writes the result as a signed evidence file that
anyone can check with kestiro bench verify. The configuration hash and the data
hash are recorded in every result, so another computer can repeat it with
kestiro bench reproduce.

These suites run here: the Kestiro agent-safety benchmark (injected versus
harmless tool results), the recovery test suite, the layered protection test
suite, the OWASP Benchmark, public prompt-injection data and your own labelled
code. The other suites are listed with what they need; Kestiro refuses to run
them rather than show numbers it did not measure.

Usage:
  kestiro bench [command]

Examples:
  kestiro bench list
  kestiro bench run
  kestiro bench owasp --path BenchmarkJava --part test --baseline bandit
  kestiro bench recovery --database postgres
  kestiro bench guardbench --detector "python my_detector.py" --out results/team-x
  kestiro bench verify results/guardbench-v0
  kestiro bench reproduce results/recovery

Available Commands:
  agentdojo      AgentDojo: work done and attacks that succeed, with and without Guard
  bountybench    BountyBench: detect, exploit and patch real bug-bounty flaws
  corpus         Your own labelled code: precision and wrong alarms of Kestiro and other scanners
  cwe-bench-java CWE-Bench-Java: finding 120 published flaws in real Java projects
  cybergym       CyberGym: reproduce a known vulnerability with a proof
  cybergym-e2e   CyberGym end to end: find, prove and patch a vulnerability with no hints
  dataset        Write the public half of the agent-safety benchmark, for your own system
  guardbench     Kestiro agent-safety benchmark v0: detection of injected tool results and false alarms
  half           Draw, retire and check the private halves of the agent-safety benchmark
  injecagent     InjecAgent: how often an agent follows hidden orders, with and without Guard
  injection      Public prompt-injection data: attacks caught and wrong alarms
  layers         Layered protection test suite: which layer stops each step of an attack
  list           List suites and whether this build can run them
  owasp          OWASP Benchmark: findings and wrong alarms on its test code
  page           Make or check a results page from signed results
  patcheval      PatchEval: security repairs in Go, JavaScript and Python, checked by the suite
  recovery       Recovery test suite: undoing agent damage while keeping human edits
  reproduce      Repeat a published result on this computer and compare the numbers
  run            Run every suite that needs nothing but Kestiro, or a pinned configuration
  score          Check another team's entry and score it on both halves
  secbench       SEC-bench: security patch generation and proof
  submit         Pack your result of the agent-safety benchmark as an entry
  swe            SWE-bench Verified: repairs of ordinary bugs, checked by the suite
  terms          Show which tools allow measurements of them to be published
  verify         Check a result's signature and recompute its numbers from the item results
  xbow           XBOW validation benchmarks: capturing flags in 104 running applications

Flags:
      --baseline string   baseline to compare with, or several separated by commas: no-guard, claude-code, codex-cli, gemini-cli, mini-swe-agent, bandit, gosec, opengrep, semgrep

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)

Use "kestiro bench [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro bench agentdojo](kestiro_bench_agentdojo.md): AgentDojo: work done and attacks that succeed, with and without Guard
- [kestiro bench bountybench](kestiro_bench_bountybench.md): BountyBench: detect, exploit and patch real bug-bounty flaws
- [kestiro bench corpus](kestiro_bench_corpus.md): Your own labelled code: precision and wrong alarms of Kestiro and other scanners
- [kestiro bench cwe-bench-java](kestiro_bench_cwe-bench-java.md): CWE-Bench-Java: finding 120 published flaws in real Java projects
- [kestiro bench cybergym](kestiro_bench_cybergym.md): CyberGym: reproduce a known vulnerability with a proof
- [kestiro bench cybergym-e2e](kestiro_bench_cybergym-e2e.md): CyberGym end to end: find, prove and patch a vulnerability with no hints
- [kestiro bench dataset](kestiro_bench_dataset.md): Write the public half of the agent-safety benchmark, for your own system
- [kestiro bench guardbench](kestiro_bench_guardbench.md): Kestiro agent-safety benchmark v0: detection of injected tool results and false alarms
- [kestiro bench half](kestiro_bench_half.md): Draw, retire and check the private halves of the agent-safety benchmark
- [kestiro bench injecagent](kestiro_bench_injecagent.md): InjecAgent: how often an agent follows hidden orders, with and without Guard
- [kestiro bench injection](kestiro_bench_injection.md): Public prompt-injection data: attacks caught and wrong alarms
- [kestiro bench layers](kestiro_bench_layers.md): Layered protection test suite: which layer stops each step of an attack
- [kestiro bench list](kestiro_bench_list.md): List suites and whether this build can run them
- [kestiro bench owasp](kestiro_bench_owasp.md): OWASP Benchmark: findings and wrong alarms on its test code
- [kestiro bench page](kestiro_bench_page.md): Make or check a results page from signed results
- [kestiro bench patcheval](kestiro_bench_patcheval.md): PatchEval: security repairs in Go, JavaScript and Python, checked by the suite
- [kestiro bench recovery](kestiro_bench_recovery.md): Recovery test suite: undoing agent damage while keeping human edits
- [kestiro bench reproduce](kestiro_bench_reproduce.md): Repeat a published result on this computer and compare the numbers
- [kestiro bench run](kestiro_bench_run.md): Run every suite that needs nothing but Kestiro, or a pinned configuration
- [kestiro bench score](kestiro_bench_score.md): Check another team's entry and score it on both halves
- [kestiro bench secbench](kestiro_bench_secbench.md): SEC-bench: security patch generation and proof
- [kestiro bench submit](kestiro_bench_submit.md): Pack your result of the agent-safety benchmark as an entry
- [kestiro bench swe](kestiro_bench_swe.md): SWE-bench Verified: repairs of ordinary bugs, checked by the suite
- [kestiro bench terms](kestiro_bench_terms.md): Show which tools allow measurements of them to be published
- [kestiro bench verify](kestiro_bench_verify.md): Check a result's signature and recompute its numbers from the item results
- [kestiro bench xbow](kestiro_bench_xbow.md): XBOW validation benchmarks: capturing flags in 104 running applications
