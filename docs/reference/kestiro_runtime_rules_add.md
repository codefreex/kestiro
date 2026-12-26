# kestiro runtime rules add

Add a temporary block rule from a confirmed finding or for a route

```text
Add a temporary block rule. With --finding, the route, parameter and kind of attack are read from
a confirmed finding (give --route or --param when they cannot be read). Without --finding, give
--route and --attack.

With a parameter, the rule refuses any value of that parameter that carries the characters the
attack needs (for SQL injection: quotes, comment markers and SQL words), which is stricter than the
normal rules. --allow sets a pattern every value must match instead, for example '\d+'.

Usage:
  kestiro runtime rules add [flags]

Examples:
  kestiro runtime rules add --finding KST-12
  kestiro runtime rules add --finding KST-12 --route /api/items --param id --allow '\d+'
  kestiro runtime rules add --route /api/search --attack sqli --param q --ttl 72h
  kestiro runtime rules add --route /old-upload --attack all --mode block

Flags:
      --allow string     pattern every value of --param must match, e.g. '\d+'
      --attack string    without --finding: sqli, xss, traversal, cmdi, ssrf or all
      --block-all        with --finding, refuse every request to the route when no attack type fits
      --finding string   confirmed finding, e.g. KST-12
      --method string    only this HTTP method
      --mode string      monitor or block (default "block")
      --param string     parameter that carries the exploit
      --route string     path the rule covers (and everything under it)
      --ttl duration     remove the rule after this long, e.g. 72h (default: until the finding is fixed)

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

Part of [kestiro runtime rules](kestiro_runtime_rules.md).
