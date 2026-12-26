# kestiro perf traces

Find operations that became slower in traces of a running service

```text
Compare how long the operations of a service take before and after a release.
Give files with traces as OpenTelemetry (OTLP), Jaeger or Zipkin JSON, or the
address of a Jaeger or Zipkin server.

Say when the change went live with --changed-at, or compare two versions with
--before-version and --after-version (the service.version of the traces).

Requests that failed are left out. An operation counts once for each request.
An operation whose times also moved before the change is reported only when it
moved more than that. For a server that needs a login, put the header in an
environment variable, for example "Authorization: Bearer ...", and name the
variable with --header-env.

Usage:
  kestiro perf traces <file or address>... [flags]

Examples:
  kestiro perf traces traces.json --changed-at "2026-12-01 14:30"
  kestiro perf traces https://jaeger.example.com --service shop --changed-at 2026-12-01T14:30:00Z --window 6h
  kestiro perf traces traces.json --before-version 1.4.0 --after-version 1.5.0

Flags:
      --after-version string    service.version after the change
      --before-version string   service.version before the change
      --changed-at string       when the change went live
      --header-env string       environment variable with a header for the server
      --limit float             smallest slowdown to report, in percent (default 10)
      --max-traces int          most traces to ask a server for in one request (there are 10) (default 200)
      --service string          only this service (needed for a server)
      --skip duration           time after the change that does not count, while the service warms up (default 2m0s)
      --strict                  also fail when the measurements do not settle it
      --window duration         how much time to read on each side of the change, from a server (default 24h0m0s)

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

Part of [kestiro perf](kestiro_perf.md).
