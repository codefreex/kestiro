# kestiro impact

Enter what a loss would cost, to see money at risk on findings

```text
With your own numbers Kestiro shows on each finding what the flaw could cost, and how it was worked out.
Kestiro never fills in or guesses a number: without yours, no amount is shown. The numbers stay on this
computer.

A flaw that can expose data counts the records, one that can stop the service counts the outage, and one
that can change payments counts one day of payments. A loss of at least --serious-loss raises the
priority of the finding.

Usage:
  kestiro impact [flags]

Examples:
  kestiro impact --currency EUR --records 20000 --cost-per-record 12.50
  kestiro impact --outage-hours 8 --outage-cost-per-hour 1500 --serious-loss 100000
  kestiro impact
  kestiro impact --clear

Flags:
      --clear                        remove the numbers
      --cost-per-record float        what one leaked record would cost
      --currency string              three-letter currency code, such as EUR
      --outage-cost-per-hour float   what an hour without the service costs
      --outage-hours float           how many hours an outage could last
      --payments-per-day float       money that goes through the project in a day
      --records float                how many people's records the project keeps
      --serious-loss float           the amount from which a loss is serious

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

Part of [kestiro](kestiro.md).
