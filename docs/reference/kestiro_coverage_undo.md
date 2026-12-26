# kestiro coverage undo

Undo a live response action and confirm it is gone

```text
Undo needs the same connector credentials as the action.

Credentials are read only from these environment variables, never from
arguments or project files:
  Cloudflare:  KESTIRO_CLOUDFLARE_API_TOKEN, KESTIRO_CLOUDFLARE_ZONE_ID (or --zone)
  Okta:        KESTIRO_OKTA_ORG_URL, KESTIRO_OKTA_API_TOKEN
  CrowdStrike: KESTIRO_CROWDSTRIKE_CLIENT_ID, KESTIRO_CROWDSTRIKE_CLIENT_SECRET,
               KESTIRO_CROWDSTRIKE_API_URL (optional, default US-1)
  Entra ID:    KESTIRO_ENTRA_TENANT, KESTIRO_ENTRA_CLIENT_ID, KESTIRO_ENTRA_CLIENT_SECRET
  SentinelOne: KESTIRO_SENTINELONE_URL, KESTIRO_SENTINELONE_API_TOKEN
  Defender:    KESTIRO_DEFENDER_TENANT, KESTIRO_DEFENDER_CLIENT_ID, KESTIRO_DEFENDER_CLIENT_SECRET
  Kubernetes:  KESTIRO_KUBE_API, KESTIRO_KUBE_TOKEN
  AWS WAF:     KESTIRO_AWS_ACCESS_KEY_ID, KESTIRO_AWS_SECRET_ACCESS_KEY,
               KESTIRO_AWS_WAF_IPSET_NAME, KESTIRO_AWS_WAF_IPSET_ID,
               KESTIRO_AWS_REGION, KESTIRO_AWS_WAF_SCOPE
  AWS IAM:     KESTIRO_AWS_ACCESS_KEY_ID, KESTIRO_AWS_SECRET_ACCESS_KEY

Usage:
  kestiro coverage undo <action id> [flags]

Flags:
      --zone string   Cloudflare zone ID (default KESTIRO_CLOUDFLARE_ZONE_ID)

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

Part of [kestiro coverage](kestiro_coverage.md).
