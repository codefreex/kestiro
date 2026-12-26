# kestiro runtime mode

Switch between monitor and block, for the app, a route or a kind of attack

```text
Without an argument, show the current modes. With monitor or block, change the default, a route
(--route) or a rule or kind of attack (--rule). "off" turns a route or rule off. A route setting
wins over a rule setting, which wins over the default. Running proxies pick the change up within
a few seconds; nothing needs a restart.

--call sets one kind of dangerous call inside connected apps: sql, shell, file, web, deserialize or
template. With --route it counts for that route only.

A change that protects less asks for the passphrase in a terminal, so an agent cannot make it.

Usage:
  kestiro runtime mode [monitor | block | off] [flags]

Examples:
  kestiro runtime mode
  kestiro runtime mode block
  kestiro runtime mode block --route /admin
  kestiro runtime mode monitor --route /legacy --method POST
  kestiro runtime mode block --rule sqli
  kestiro runtime mode off --rule bot.scanner
  kestiro runtime mode --clear --route /admin
  kestiro runtime mode block --call shell
  kestiro runtime mode block --call sql --route /search

Flags:
      --call string     apply to one kind of call inside connected apps: sql, shell, file, web, deserialize or template
      --clear           remove the setting for --route, --rule or --call
      --method string   with --route, only this HTTP method
      --route string    apply to this path and everything under it, e.g. /admin
      --rule string     apply to a rule ID or kind of attack (sqli, xss, traversal, cmdi, ssrf, smuggling, bot, rate)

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

Part of [kestiro runtime](kestiro_runtime.md).
