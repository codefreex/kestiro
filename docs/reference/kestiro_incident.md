# kestiro incident

Run an incident with timeline and deadlines

```text
Open an incident, keep its timeline, and see every reporting deadline
that applies (GDPR, NIS2, EU Cyber Resilience Act, DORA, US SEC 8-K, India
CERT-In). Kestiro drafts each notice; a person reviews it with counsel and
files it, then records the filing here. Kestiro never sends a notice.

These deadlines are a convenience, not legal advice. Your counsel decides which rules apply and when each clock starts.

Usage:
  kestiro incident [command]

Examples:
  kestiro incident open "Customer data exported by an agent" --rules gdpr,nis2 --severity critical
  kestiro incident clocks 1
  kestiro incident note 1 "Agents stopped, API key rotated" --kind containment
  kestiro incident milestone 1 contained
  kestiro incident draft 1 gdpr notification --out gdpr-draft.md
  kestiro incident file 1 gdpr notification --by "Dana Lee" --reference ICO-12345
  kestiro incident close 1 --summary "Root cause fixed"

Available Commands:
  clocks      Show reporting deadlines (or the list of rules, with no incident)
  close       Close an incident (reports still owed stay on its clocks)
  draft       Write a draft notice for a person to review and file
  file        Record that a person filed a report (Kestiro never files it)
  list        List open incidents (--all for closed ones too)
  milestone   Record when a key moment happened (starts the clocks that depend on it)
  note        Add an entry to the timeline
  open        Open an incident and start its reporting clocks
  reopen      Reopen a closed incident
  rules       Set which reporting rules apply to an incident
  timeline    Show the timeline and check that no entry was changed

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

Use "kestiro incident [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro incident clocks](kestiro_incident_clocks.md): Show reporting deadlines (or the list of rules, with no incident)
- [kestiro incident close](kestiro_incident_close.md): Close an incident (reports still owed stay on its clocks)
- [kestiro incident draft](kestiro_incident_draft.md): Write a draft notice for a person to review and file
- [kestiro incident file](kestiro_incident_file.md): Record that a person filed a report (Kestiro never files it)
- [kestiro incident list](kestiro_incident_list.md): List open incidents (--all for closed ones too)
- [kestiro incident milestone](kestiro_incident_milestone.md): Record when a key moment happened (starts the clocks that depend on it)
- [kestiro incident note](kestiro_incident_note.md): Add an entry to the timeline
- [kestiro incident open](kestiro_incident_open.md): Open an incident and start its reporting clocks
- [kestiro incident reopen](kestiro_incident_reopen.md): Reopen a closed incident
- [kestiro incident rules](kestiro_incident_rules.md): Set which reporting rules apply to an incident
- [kestiro incident timeline](kestiro_incident_timeline.md): Show the timeline and check that no entry was changed
