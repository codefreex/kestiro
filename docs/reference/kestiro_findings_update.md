# kestiro findings update

Change a finding's status or proof label

```text
Change a finding's status or proof label. Every change is kept in the finding's history.

Accepting a risk needs a reason, the name of the person who approved it, and an expiry no more than
90 days away. When the acceptance expires the finding opens again on its own.
To mark a finding confirmed, attach a signed proof with: kestiro findings verify <KST-id> --evidence <folder>

Usage:
  kestiro findings update <KST-id> [flags]

Examples:
  kestiro findings update KST-12 --status fixing
  kestiro findings update KST-12 --status accepted --reason "Only reachable from the office network" --approver "Ana Ruiz" --expires 30d
  kestiro findings update KST-7 --status not-reproduced --reason "The test did not trigger it"

Flags:
      --approver string   who approved accepting the risk
      --expires string    when an acceptance ends: a date (2027-01-31) or a period (30d, 6w); at most 90 days
      --label string      new proof label: likely or unconfirmed
      --reason string     why (required to accept a risk or mark a finding not reproduced)
      --status string     new status: open, fixing, fixed, accepted or not-reproduced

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

Part of [kestiro findings](kestiro_findings.md).
