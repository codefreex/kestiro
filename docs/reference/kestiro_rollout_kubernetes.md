# kestiro rollout kubernetes

Put a new image of a Kubernetes deployment live

```text
Put a new image of a Kubernetes deployment live, using kubectl and its access.

Kestiro starts a few pods with the new image next to the ones that run, under
the name of the deployment with "-kestiro-new" at the end. The services send
them traffic by the number of pods, so with 3 pods the smallest step is 25%.
Only at the last step does the deployment itself get the new image. Until then
it is not touched, and going back only removes the extra pods.

Requests go to one pod of each version over a kubectl connection. The path and
the port come from the readiness check of the container unless you name them.

Usage:
  kestiro rollout kubernetes <deployment> [flags]

Examples:
  kestiro rollout kubernetes shop --namespace prod --image registry.example.com/shop:1.5

Flags:
      --container string        container to change, when there is more than one
      --context string          kubectl context (default: the one in use)
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 1m0s)
      --image string            the new image
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
  -n, --namespace string        namespace of the deployment (default "default")
      --path strings            path to request on both versions, for example /health (repeat for more)
      --port string             port of the container for the requests
      --ready-within duration   how long the new version may take to start (default 3m0s)
      --steps ints              shares of the traffic for the new version, in percent (default [10,50,100])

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

Part of [kestiro rollout](kestiro_rollout.md).
