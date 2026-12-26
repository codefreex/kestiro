# kestiro coverage test

Test that your protection notices and stops attacks

```text
Each protection test is one small harmless action that a layer should notice or
stop, for example a web request with attack text, an invented key in outgoing
text, or a request for a package that is known to be bad. The tests contain no
harmful code, change no data, and clean up after themselves. They run only
against this computer and against websites that you registered and verified.

First make a plan. It lists every test, what it does and what it touches, and
sends nothing. Then run the plan. Stop agents ends a run at once. A test that
does not go as it should becomes a finding; the finding closes when the same
test passes again.

Usage:
  kestiro coverage test [flags]
  kestiro coverage test [command]

Examples:
  kestiro coverage test list
  kestiro coverage test plan --web https://staging.example.com
  kestiro coverage test run plan_1a2b3c
  kestiro coverage test schedule add plan_1a2b3c --every 24h --name "Every night"

Available Commands:
  list        List the protection tests and what each one does
  plan        Make a plan: what each test would do here. Nothing is sent
  results     List earlier runs
  run         Run a plan
  schedule    Run protection tests again and again
  show        Show one run
  tools       Your other security tools that should notice a test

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

Use "kestiro coverage test [command] --help" for more information about a command.
```

Part of [kestiro coverage](kestiro_coverage.md).

## Commands

- [kestiro coverage test list](kestiro_coverage_test_list.md): List the protection tests and what each one does
- [kestiro coverage test plan](kestiro_coverage_test_plan.md): Make a plan: what each test would do here. Nothing is sent
- [kestiro coverage test results](kestiro_coverage_test_results.md): List earlier runs
- [kestiro coverage test run](kestiro_coverage_test_run.md): Run a plan
- [kestiro coverage test schedule](kestiro_coverage_test_schedule.md): Run protection tests again and again
- [kestiro coverage test show](kestiro_coverage_test_show.md): Show one run
- [kestiro coverage test tools](kestiro_coverage_test_tools.md): Your other security tools that should notice a test
