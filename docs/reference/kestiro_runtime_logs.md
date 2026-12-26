# kestiro runtime logs

Find brute force, credential stuffing, scraping and other abuse in logs

```text
Read web server, application, OpenTelemetry, AWS, Azure or Google Cloud logs and look for brute
force, credential stuffing, scraping, enumeration, impossible travel, attack payloads in requests
and risky changes in a cloud account. The format is detected (combined log format, JSON lines, OTLP
JSON, CloudTrail, AWS load balancer, Azure records, Google Cloud entries) or set with --format.
Detections are stored as events; --findings also records them as findings.

With --follow, Kestiro goes on reading as the file grows, also after it is rotated. To send logs and
traces over the network, use kestiro runtime logs connect and kestiro runtime receiver.

Usage:
  kestiro runtime logs <file | -> [flags]
  kestiro runtime logs [command]

Examples:
  kestiro runtime logs /var/log/nginx/access.log
  kestiro runtime logs app-logs.jsonl --format json
  kestiro runtime logs otel-export.json --findings
  kestiro runtime logs /var/log/nginx/access.log --follow
  cat access.log | kestiro runtime logs -

Available Commands:
  connect     Create a key for a sender of live logs and traces

Flags:
      --fail-on string   exit with code 1 when a detection is at or above this severity (or none) (default "high")
      --findings         also record detections as findings for the project
      --follow           go on reading as the file grows
      --format string    auto, combined, json, otlp, cloudtrail, aws-lb, azure, google (default "auto")
      --no-store         do not store detections as events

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

Use "kestiro runtime logs [command] --help" for more information about a command.
```

Part of [kestiro runtime](kestiro_runtime.md).

## Commands

- [kestiro runtime logs connect](kestiro_runtime_logs_connect.md): Create a key for a sender of live logs and traces
