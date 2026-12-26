# kestiro admission serve

Run the controller; its Helm chart does this for you

```text
Run the controller that the Kubernetes API server asks about every new workload.
The Helm chart starts it in the cluster with everything it needs. It has no
rights in the cluster: it only answers.

It reads the policy and the certificate again when the files change. Each
decision about a workload that breaks a rule is one line of JSON on the
standard output.

Usage:
  kestiro admission serve [flags]

Flags:
      --cert string              certificate file for HTTPS
      --data string              folder that keeps results and downloaded lists
      --image-checks int         images that are checked for known flaws at the same time; 0 turns this check off (default 2)
      --key string               key file for HTTPS
      --listen string            address for the API server (default ":8443")
      --metrics string           address for Prometheus, such as :9090
      --plain-registry strings   registry, with its port, that is asked without encryption (only for tests and closed networks)
      --policy string            policy file (default: the one that kestiro admission policy prints)
      --registry-logins string   Docker config.json with the sign-ins for private registries
      --trust string             Sigstore trust file for signatures without a key (default: the public Sigstore service)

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

Part of [kestiro admission](kestiro_admission.md).
