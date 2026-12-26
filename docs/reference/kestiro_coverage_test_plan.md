# kestiro coverage test plan

Make a plan: what each test would do here. Nothing is sent

```text
Make a plan: what each test would do here. Nothing is sent

Usage:
  kestiro coverage test plan [flags]

Examples:
  kestiro coverage test plan
  kestiro coverage test plan --web https://staging.example.com --tests web-sql,web-script
  kestiro coverage test plan --destination http://127.0.0.1:9000 --tool "Falco"

Flags:
      --destination string   your own address that the server should not be able to reach
      --production           allow a website that is marked as production
      --tests strings        only these tests (see kestiro coverage test list)
      --tool strings         your other security tools that should notice a test (see kestiro coverage test tools)
      --web string           address of your website or app, registered and verified
      --web-layer string     layer that should act on web requests: edge (default) or app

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

Part of [kestiro coverage test](kestiro_coverage_test.md).
