# kestiro disclose programs rules

Write down what a programme allows

```text
Write down what the programme's policy says. A yes needs the sentence that says it (--quote and the like), copied
from the policy. Changing a rule takes back a permission that was confirmed before.

Usage:
  kestiro disclose programs rules <programme> [flags]

Examples:
  kestiro disclose programs rules acme --automation yes --quote "Automated scanning is welcome."
  kestiro disclose programs rules acme --safe-harbour full --safe-harbour-quote "We will not pursue legal action." --rate 5

Flags:
      --ai-reports string           reports written with AI help: yes, no or unknown
      --ai-reports-quote string     the sentence about AI help
      --automation string           automated tools: yes, no or unknown
      --publish string              publishing after the fix: yes, no or unknown
      --publish-quote string        the sentence about publishing
      --quote string                the sentence of the policy about automated tools
      --rate float                  requests per second the programme allows
      --safe-harbour string         safe harbour: full, partial or none
      --safe-harbour-quote string   the safe-harbour clause
      --user-agent string           the identification the programme asks for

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

Part of [kestiro disclose programs](kestiro_disclose_programs.md).
