# kestiro runtime receiver

Serve connected apps, and take in live traces and logs

```text
Run the address that connected apps and log senders use. It gives each app its signed settings and
records what the app saw. It also takes in OpenTelemetry traces and logs (HTTP and gRPC on the same
address), AWS, Azure and Google Cloud logs, and plain web server lines, and looks in them for brute
force, credential stuffing, scraping, enumeration, impossible travel and attacks.

Send logs and traces with the key from kestiro runtime logs connect:
  OpenTelemetry   OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:7415
  AWS             a Firehose stream or an EventBridge destination to /v1/aws
  Azure           an Event Grid or Function delivery of exported logs to /v1/azure
  Google Cloud    a Pub/Sub push subscription to /v1/google
  Web servers     POST new lines to /v1/lines, or kestiro runtime logs <file> --follow

Usage:
  kestiro runtime receiver [flags]

Examples:
  kestiro runtime receiver
  kestiro runtime receiver --listen 0.0.0.0:7415 --tls-cert cert.pem --tls-key key.pem

Flags:
      --alert-webhook string              also send alerts to this webhook (signed)
      --alert-webhook-secret-env string   environment variable holding the webhook signing secret
      --google-account string             the service account the Pub/Sub push subscription signs as
      --google-audience string            accept Pub/Sub messages signed by Google for this audience
      --listen string                     address to listen on (default "127.0.0.1:7415")
      --plain-http                        allow other computers to connect without TLS (only behind something that adds it)
      --tls-cert string                   certificate file for HTTPS
      --tls-key string                    private key file for HTTPS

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

Part of [kestiro runtime](kestiro_runtime.md).
