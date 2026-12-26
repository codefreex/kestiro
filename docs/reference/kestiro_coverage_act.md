# kestiro coverage act

Carry out a response action (a dry run unless --live)

```text
Actions: block_ip (cloudflare, aws-waf), revoke_sessions and disable_account
(okta, entra), isolate_host (crowdstrike, sentinelone, defender),
quarantine_workload (kubernetes), disable_account (aws-iam).

Without --live, Kestiro only shows the exact request it would send and the
limits that apply; nothing leaves your machine. With --live it needs the
connector's credentials, --approved-by and --reason, sends the request, then
reads the result back from the vendor. An action that cannot be confirmed is
reported as not confirmed, never as done. Blocks expire after their time limit
(default 24 hours); run kestiro coverage expire on a schedule.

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
  kestiro coverage act <action> <target> [flags]

Flags:
      --approved-by string   name of the person approving a live action
      --confidence float     detection confidence from 0 to 1 (below 0.8 limits the action to Suggest; without it a person approves)
      --connector string     cloudflare, okta or crowdstrike (default: the one that supports the action)
      --critical-system      the target is a declared critical system
      --env string           environment of the target: lab, staging or production (default "production")
      --level string         automation level asked for (default: the action's default)
      --live                 send the action to the vendor (needs credentials and --approved-by)
      --preapproved          the owner pre-approved this action for the critical system
      --reason string        why (recorded and sent to the vendor as a note)
      --ttl string           time limit for blocks, e.g. 12h (default 24h, at most 7 days)
      --unverified-target    the target is not a verified asset
      --zone string          Cloudflare zone ID (default KESTIRO_CLOUDFLARE_ZONE_ID)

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
