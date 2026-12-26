# kestiro coverage paths

Find attack paths to critical systems and label them from stored proof

```text
Joins everything into one exposure graph and finds every route from an entry
point (such as the internet) to a critical system.

Without a source it uses what Kestiro already knows: your connected accounts
(kestiro accounts), the last test of every website, and the findings of your
projects. Or give your own sources, any mix of:
  --graph <file.json>   a graph file: nodes with id, kind, name, critical;
                        edges with from, to, technique and proof (the folder
                        of a signed evidence file). Repeat for several files.
  --pentest-run <run>   a saved safe-check run (see "kestiro pentest status").
  Your controls file    systems listed under critical_systems are marked
                        critical when a node's id or name matches.

A path is "Proven" only when every step has signed proof that checks out
against your trusted keys; otherwise it is "Possible". The label is decided
by this code, never by a model.

Usage:
  kestiro coverage paths [flags]

Examples:
  kestiro coverage paths
  kestiro coverage paths --pentest-run 20261221-101500-shop.example.com
  kestiro coverage paths --graph identities.json --graph cloud.json --pentest-run <run>

Flags:
      --controls string       controls file (default ~/.kestiro/coverage/controls.yaml)
      --graph strings         exposure graph file (JSON); repeat for several
      --key strings           extra trusted public key (base64 or file)
      --pentest-run strings   saved safe-check run to include; repeat for several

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
```

Part of [kestiro coverage](kestiro_coverage.md).
