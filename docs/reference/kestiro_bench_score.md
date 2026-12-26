# kestiro bench score

Check another team's entry and score it on both halves

```text
Checks the signature and the numbers of an entry. With the team's program it runs
the program again on the public half, compares the numbers, and also runs it on
the private half in use. The signed score can go on a results page.

--image runs a container without a network connection, so the private half cannot
leave this computer. --program runs a program directly: use it only for code you
have read.

Usage:
  kestiro bench score <entry folder> [flags]

Examples:
  kestiro bench score entry --key team.pub
  kestiro bench score entry --key team.pub --image example/detector:2 --private half-2027-01.json --list docs/benchmarks/agent-safety/halves.json --out results/2027-01/example-team

Flags:
      --image string     container image with the team's program (needs Docker)
      --key string       the team's public key (base64 or file)
      --list string      the public list of halves; the hash of the private half must be in it (default "halves.json")
      --out string       new folder for the signed score
      --private string   private half in use
      --program string   the team's program and its arguments

Global Flags:
      --baseline string   baseline to compare with, or several separated by commas: no-guard, claude-code, codex-cli, gemini-cli, mini-swe-agent, bandit, gosec, opengrep, semgrep
      --budget float      spending cap for this command in USD (default 5)
      --config string     config file (default ~/.kestiro/config.yaml)
      --json              machine-readable output
      --model string      model for this command, as provider:model
      --no-color          plain output
      --no-update         never contact the update server
      --offline           no network except the local model endpoint
      --project string    project folder (default: current folder)
  -v, --verbose count     more logging (-v, -vv)
      --yes               answer yes to confirmations (never skips scope checks)
```

Part of [kestiro bench](kestiro_bench.md).
