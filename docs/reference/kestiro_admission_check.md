# kestiro admission check

Say what the controller would block, for files or for a running cluster

```text
Say what the controller would block. Give Kubernetes files (- for the standard
input), or --running to look at everything that runs in the cluster of your
kubectl now. Nothing is changed.

Images are looked up in their registries, and what is installed in them is
compared with the public list of flaws that attackers use. That can take a
minute for each image. --no-images leaves it out, and so does --offline.

Exit code 1 means that something would be blocked.

Usage:
  kestiro admission check [file...] [flags]

Examples:
  kestiro admission check k8s/*.yaml
  helm template shop ./chart | kestiro admission check - --policy policy.yaml
  kestiro admission check --running --no-images

Flags:
      --context string           cluster of kubectl to use with --running
      --namespace string         namespace for files that name none (default "default")
      --no-images                do not look up images
      --plain-registry strings   registry, with its port, that is asked without encryption (only for tests and closed networks)
      --policy string            policy file (default: the one that kestiro admission policy prints)
      --registry-logins string   Docker config.json with the sign-ins for private registries
      --running                  check everything that runs in the cluster now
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
