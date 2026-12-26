# kestiro admission

Check what goes into a Kubernetes cluster before it runs

```text
Check what goes into a Kubernetes cluster before it runs: safe settings, signed
images, images without flaws that attackers use right now, and who may deploy
where.

Try it on files or on a running cluster first; that changes nothing. Then
install the controller in the cluster with its Helm chart. It only watches at
first. Turn on blocking for one namespace after the other when the report is
empty.

  helm install kestiro-admission deploy/helm/kestiro-admission --namespace kestiro-admission --create-namespace

Usage:
  kestiro admission [command]

Examples:
  kestiro admission policy > policy.yaml
  kestiro admission check deployment.yaml --policy policy.yaml
  kestiro admission check --running
  kestiro admission report

Available Commands:
  block       Block an image that was built from this project when it has confirmed critical findings
  check       Say what the controller would block, for files or for a running cluster
  policy      Print the policy to start with, or check your own policy file
  report      Show what the controller in the cluster blocked, or would have blocked
  serve       Run the controller; its Helm chart does this for you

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

Use "kestiro admission [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro admission block](kestiro_admission_block.md): Block an image that was built from this project when it has confirmed critical findings
- [kestiro admission check](kestiro_admission_check.md): Say what the controller would block, for files or for a running cluster
- [kestiro admission policy](kestiro_admission_policy.md): Print the policy to start with, or check your own policy file
- [kestiro admission report](kestiro_admission_report.md): Show what the controller in the cluster blocked, or would have blocked
- [kestiro admission serve](kestiro_admission_serve.md): Run the controller; its Helm chart does this for you
