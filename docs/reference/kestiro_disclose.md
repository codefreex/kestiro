# kestiro disclose

Research open-source projects and report flaws responsibly

```text
Kestiro looks for flaws in open-source projects and in systems whose bug bounty programme allows it, proves
them, writes the report and a tested fix, and keeps the disclosure dates.

Nothing is ever sent, published or requested on its own. Each report, CVE request, offered fix and public
page is one confirmed step by a person who has read it. There is no flag, job or API token for it.

Your own projects are never part of this: their findings cannot be read here.

Usage:
  kestiro disclose [command]

Examples:
  kestiro disclose on
  kestiro disclose research https://github.com/owner/project
  kestiro disclose list
  kestiro disclose send rpt_01k

Available Commands:
  answer        Ask the platform how a sent report stands (reads only)
  check         Ask whether an address may be tested
  connect       Store your key for a platform (typed, never shown)
  copies        Projects and systems that were looked at
  cve           Ask for a CVE number for one accepted flaw
  draft         Show a draft as it would be sent, or change it
  drop          Do not send this report
  extend        Give the maintainers more time
  fixed         Write down that the fix is out
  limit         Send fewer reports a day to a platform
  list          List drafts and reports
  log           What was done, by whom, in a log that shows any change
  mail          Choose the mail channel for reports to vendors
  not-duplicate Say why a report is not the duplicate it looks like
  not-submitted Write down that you did not submit a prepared report
  off           Turn disclosure off
  offer-fix     Put the tested fix into the private fork of the advisory
  on            Turn disclosure on
  outcome       Write down what they answered
  pages         List the public pages and where the files are
  pause         Stop drafting and sending, for one platform or all
  programs      Bug bounty programmes, vendors and maintainers, with their rules
  publish       Make the public page of one flaw, after the fix or the disclosure date
  research      Look for flaws in an open-source project, on a local copy
  restore       Take a dropped report back
  resume        End a pause
  send          Read one report and send it
  status        Show reports, disclosure dates, limits and pauses
  submitted     Write down that you submitted a prepared report yourself
  test          Test a live system that a programme allows
  unpublish     Take a page out of the prepared files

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

Use "kestiro disclose [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro disclose answer](kestiro_disclose_answer.md): Ask the platform how a sent report stands (reads only)
- [kestiro disclose check](kestiro_disclose_check.md): Ask whether an address may be tested
- [kestiro disclose connect](kestiro_disclose_connect.md): Store your key for a platform (typed, never shown)
- [kestiro disclose copies](kestiro_disclose_copies.md): Projects and systems that were looked at
- [kestiro disclose cve](kestiro_disclose_cve.md): Ask for a CVE number for one accepted flaw
- [kestiro disclose draft](kestiro_disclose_draft.md): Show a draft as it would be sent, or change it
- [kestiro disclose drop](kestiro_disclose_drop.md): Do not send this report
- [kestiro disclose extend](kestiro_disclose_extend.md): Give the maintainers more time
- [kestiro disclose fixed](kestiro_disclose_fixed.md): Write down that the fix is out
- [kestiro disclose limit](kestiro_disclose_limit.md): Send fewer reports a day to a platform
- [kestiro disclose list](kestiro_disclose_list.md): List drafts and reports
- [kestiro disclose log](kestiro_disclose_log.md): What was done, by whom, in a log that shows any change
- [kestiro disclose mail](kestiro_disclose_mail.md): Choose the mail channel for reports to vendors
- [kestiro disclose not-duplicate](kestiro_disclose_not-duplicate.md): Say why a report is not the duplicate it looks like
- [kestiro disclose not-submitted](kestiro_disclose_not-submitted.md): Write down that you did not submit a prepared report
- [kestiro disclose off](kestiro_disclose_off.md): Turn disclosure off
- [kestiro disclose offer-fix](kestiro_disclose_offer-fix.md): Put the tested fix into the private fork of the advisory
- [kestiro disclose on](kestiro_disclose_on.md): Turn disclosure on
- [kestiro disclose outcome](kestiro_disclose_outcome.md): Write down what they answered
- [kestiro disclose pages](kestiro_disclose_pages.md): List the public pages and where the files are
- [kestiro disclose pause](kestiro_disclose_pause.md): Stop drafting and sending, for one platform or all
- [kestiro disclose programs](kestiro_disclose_programs.md): Bug bounty programmes, vendors and maintainers, with their rules
- [kestiro disclose publish](kestiro_disclose_publish.md): Make the public page of one flaw, after the fix or the disclosure date
- [kestiro disclose research](kestiro_disclose_research.md): Look for flaws in an open-source project, on a local copy
- [kestiro disclose restore](kestiro_disclose_restore.md): Take a dropped report back
- [kestiro disclose resume](kestiro_disclose_resume.md): End a pause
- [kestiro disclose send](kestiro_disclose_send.md): Read one report and send it
- [kestiro disclose status](kestiro_disclose_status.md): Show reports, disclosure dates, limits and pauses
- [kestiro disclose submitted](kestiro_disclose_submitted.md): Write down that you submitted a prepared report yourself
- [kestiro disclose test](kestiro_disclose_test.md): Test a live system that a programme allows
- [kestiro disclose unpublish](kestiro_disclose_unpublish.md): Take a page out of the prepared files
