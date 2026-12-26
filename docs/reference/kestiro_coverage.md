# kestiro coverage

Coverage map, response playbooks and control checks

```text
See which of the twelve security areas are protected, where Kestiro can act
through tools you already own, and where nothing covers you. Write response
playbooks, test them with a safety replay against past events (no vendor is
contacted), and carry out response actions through Cloudflare, Okta,
CrowdStrike, Entra ID, SentinelOne, Defender, Kubernetes, AWS WAF and AWS IAM.
Every action is a dry run unless you pass --live with your own credentials
and the name of the person approving it.

Files: ~/.kestiro/coverage/controls.yaml (your controls) and
~/.kestiro/coverage/playbooks/*.yaml (your playbooks). Files kept in the
folder older versions used are still read until you create new ones.

Usage:
  kestiro coverage [command]

Examples:
  kestiro coverage map --init
  kestiro coverage playbooks
  kestiro coverage simulate contain-bad-login --events last-30-days.jsonl --out replay/
  kestiro coverage act block_ip 203.0.113.7 --connector cloudflare --ttl 12h --reason "Incident 4"
  kestiro coverage intel check --save

Available Commands:
  act         Carry out a response action (a dry run unless --live)
  actions     List response actions and their state
  expire      Remove every block whose time limit has passed (run on a schedule)
  intel       Threat intelligence: match public advisories to your dependencies
  map         Show the coverage map of the twelve security areas
  outside     Check registered assets from the outside and give a grade
  paths       Find attack paths to critical systems and label them from stored proof
  playbooks   List and check response playbooks
  simulate    Safety replay: what a playbook would have done over past events
  status      Summary: coverage, playbooks and active response actions
  test        Test that your protection notices and stops attacks
  undo        Undo a live response action and confirm it is gone
  validate    Check that connected controls answer and your credentials work (read-only)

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

Use "kestiro coverage [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro coverage act](kestiro_coverage_act.md): Carry out a response action (a dry run unless --live)
- [kestiro coverage actions](kestiro_coverage_actions.md): List response actions and their state
- [kestiro coverage expire](kestiro_coverage_expire.md): Remove every block whose time limit has passed (run on a schedule)
- [kestiro coverage intel](kestiro_coverage_intel.md): Threat intelligence: match public advisories to your dependencies
- [kestiro coverage map](kestiro_coverage_map.md): Show the coverage map of the twelve security areas
- [kestiro coverage outside](kestiro_coverage_outside.md): Check registered assets from the outside and give a grade
- [kestiro coverage paths](kestiro_coverage_paths.md): Find attack paths to critical systems and label them from stored proof
- [kestiro coverage playbooks](kestiro_coverage_playbooks.md): List and check response playbooks
- [kestiro coverage simulate](kestiro_coverage_simulate.md): Safety replay: what a playbook would have done over past events
- [kestiro coverage status](kestiro_coverage_status.md): Summary: coverage, playbooks and active response actions
- [kestiro coverage test](kestiro_coverage_test.md): Test that your protection notices and stops attacks
- [kestiro coverage undo](kestiro_coverage_undo.md): Undo a live response action and confirm it is gone
- [kestiro coverage validate](kestiro_coverage_validate.md): Check that connected controls answer and your credentials work (read-only)
