# kestiro coverage intel import

Import a signed offline bundle, or a feed file from one source

```text
A folder is treated as a signed offline bundle made by kestiro coverage intel
export: it is imported only if its signature checks out against your trusted
keys (your own key, ~/.kestiro/keys/trusted/*.pub, or --key).

A file is a feed downloaded from one source: an OSV record or list, GitHub
advisories JSON, an NVD CVE API 2.0 response, the CISA known exploited list, or
an EPSS CSV or API response (gzip is fine). The source is detected; name it
with --source if detection fails.

Usage:
  kestiro coverage intel import <bundle folder | feed file> [flags]

Flags:
      --key strings     extra trusted public key for bundles (base64 or file)
      --source string   source of a feed file: osv, github, nvd, cisa-kev or epss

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

Part of [kestiro coverage intel](kestiro_coverage_intel.md).
