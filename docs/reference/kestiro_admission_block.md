# kestiro admission block

Block an image that was built from this project when it has confirmed critical findings

```text
Block an image that was built from this project when the project has open
critical findings that are confirmed with a proof. The image goes into the
list of blocked images of the policy file, by its digest, so the entry stays
true when the tag moves on. Without such findings nothing is changed.

Run it after kestiro scan and kestiro verify in the pipeline that builds the
image. Give --reason to block an image for another reason.

Exit code 1 means that the image is blocked.

Usage:
  kestiro admission block <image> [flags]

Examples:
  kestiro admission block registry.example.com/shop:1.4 --policy policy.yaml
  kestiro admission block registry.example.com/old:2 --policy policy.yaml --reason "Has the leaked key"

Flags:
      --plain-registry strings   registry, with its port, that is asked without encryption (only for tests and closed networks)
      --policy string            policy file (default: the one that kestiro admission policy prints)
      --reason string            block the image for this reason, without looking at findings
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
