# kestiro badge

Print a README badge

```text
Print a "secured by Kestiro" badge to paste into your README.

The badge is static: it shows no counts or results from your project. Use --svg to write the badge as a
local image file and link to that instead of an image host.

Usage:
  kestiro badge [flags]

Examples:
  kestiro badge
  kestiro badge --format html
  kestiro badge --svg docs/kestiro-badge.svg

Flags:
      --format string   markdown, html, rst or url (default "markdown")
      --link string     where the badge links to (default https://kestiro.io)
      --svg string      also write the badge as a local SVG file and point the snippet at it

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
