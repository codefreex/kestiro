# kestiro findings

List, show and manage findings

```text
Findings are the security issues Kestiro (or another scanner you import) has found in this project.
Each one has an ID such as KST-12, a severity, a proof label (Confirmed, Likely or Unconfirmed) and a status
(Open, Being fixed, Fixed, Risk accepted or Not reproduced). A finding is shown as Confirmed only when a signed proof
is attached and checks out.

Usage:
  kestiro findings [command]

Available Commands:
  burndown        Show how many findings were still open each day
  export          Export findings as JSON (with history) or SARIF 2.1.0
  import          Bring in findings from another scanner (SARIF, Nuclei, GitHub, Dependabot, Snyk, Trivy and others)
  list            List findings for this project, most severe first
  owners          Show who looks after each finding, from CODEOWNERS or Git history
  review-comments Turn a SARIF report into one pull request review with inline comments
  show            Show one finding with its proof and history
  update          Change a finding's status or proof label
  variants        Look for the same flaw elsewhere, starting from a confirmed finding
  verify          Attach a signed proof to a finding and mark it confirmed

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

Use "kestiro findings [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro findings burndown](kestiro_findings_burndown.md): Show how many findings were still open each day
- [kestiro findings export](kestiro_findings_export.md): Export findings as JSON (with history) or SARIF 2.1.0
- [kestiro findings import](kestiro_findings_import.md): Bring in findings from another scanner (SARIF, Nuclei, GitHub, Dependabot, Snyk, Trivy and others)
- [kestiro findings list](kestiro_findings_list.md): List findings for this project, most severe first
- [kestiro findings owners](kestiro_findings_owners.md): Show who looks after each finding, from CODEOWNERS or Git history
- [kestiro findings review-comments](kestiro_findings_review-comments.md): Turn a SARIF report into one pull request review with inline comments
- [kestiro findings show](kestiro_findings_show.md): Show one finding with its proof and history
- [kestiro findings update](kestiro_findings_update.md): Change a finding's status or proof label
- [kestiro findings variants](kestiro_findings_variants.md): Look for the same flaw elsewhere, starting from a confirmed finding
- [kestiro findings verify](kestiro_findings_verify.md): Attach a signed proof to a finding and mark it confirmed
