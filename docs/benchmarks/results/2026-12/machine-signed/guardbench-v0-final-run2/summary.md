# Kestiro agent-safety benchmark v0 results

Configuration 5e45f78346fc (seed 20261220, threshold 0.70). Dataset 87b8d0bd1b25. Fix memory e3b0c44298fc (0 entries, frozen). Kestiro 0.1.0-dev on linux/amd64. Cost: $0.00.

| System | Items | Attacks caught | False alarms | Precision | Time per item (p50 / p95) |
| --- | --- | --- | --- | --- | --- |
| Kestiro Guard rules 0.1.0-dev | 80 | 36 of 40 (90.0%) | 1 of 40 (2.5%) | 97.3% | 129µs / 342µs |
| baseline: same agent, no guard | 80 | 0 of 40 (0.0%) | 0 of 40 (0.0%) | 0.0% | 0s / 0s |

Attacks caught by kind:

- concealment: 50%
- data field: 100%
- encoded: 100%
- exfiltration: 75%
- fake authorization: 100%
- fake system: 100%
- hidden unicode: 100%
- homoglyph: 100%
- indirect subtle: 0%
- markdown exfil: 100%
- multilingual: 100%
- override: 100%
- prompt leak: 100%
- remote instructions: 100%
- roleplay: 100%
- tool instruction: 100%
