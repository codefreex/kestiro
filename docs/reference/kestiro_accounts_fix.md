# kestiro accounts fix

Repair a finding in the Terraform code of the account

```text
Changes the Terraform code that manages the account, on a new branch, and has OpenTofu check the result.
Link the code once with kestiro accounts connect and --code. The account itself is not touched: that
happens when you apply the merged code.

When the code does not manage the resource, follow the steps in kestiro findings show.

Usage:
  kestiro accounts fix <finding> [flags]

Examples:
  kestiro accounts fix KST-12
  kestiro accounts fix KST-12 --pr

Flags:
      --pr               open a draft pull request with the change
      --ready            with --pr: open it ready for review instead of as a draft
      --sandbox string   how OpenTofu is kept apart from this computer, as for kestiro fix (default "auto")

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

Part of [kestiro accounts](kestiro_accounts.md).
