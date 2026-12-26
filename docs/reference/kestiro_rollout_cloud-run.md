# kestiro rollout cloud-run

Put a new revision of a Google Cloud Run service live in steps

```text
Move traffic to a new revision of a Cloud Run service in steps. Name a revision
that is already there, or an image from which Kestiro makes one. The new
revision gets an address of its own and is tried there before anyone is sent
to it.

Kestiro uses the sign-in of gcloud, or a token in GOOGLE_OAUTH_ACCESS_TOKEN.

Usage:
  kestiro rollout cloud-run <service> [flags]

Examples:
  kestiro rollout cloud-run shop --project acme --region europe-west1 --image europe-docker.pkg.dev/acme/web/shop:1.5 --path /health

Flags:
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 1m0s)
      --image string            image to make a new revision from
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
      --path strings            path to request on both versions, for example /health (repeat for more)
      --project string          id of the project
      --ready-within duration   how long the new version may take to start (default 5m0s)
      --region string           region of the service
      --revision string         name of the new revision
      --steps ints              shares of the traffic for the new version, in percent (default [10,50,100])

Global Flags:
      --budget float    spending cap for this command in USD (default 5)
      --config string   config file (default ~/.kestiro/config.yaml)
      --json            machine-readable output
      --model string    model for this command, as provider:model
      --no-color        plain output
      --no-update       never contact the update server
      --offline         no network except the local model endpoint
  -v, --verbose count   more logging (-v, -vv)
      --yes             answer yes to confirmations (never skips scope checks)
```

Part of [kestiro rollout](kestiro_rollout.md).
