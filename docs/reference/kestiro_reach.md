# kestiro reach

List what a leaked key can open

```text
Asks the service that issued a leaked key what the key can open: accounts, repositories, databases,
payment accounts and permissions. The key is sent only to its own service, and only requests that read
are made; every one of them is listed. Nothing is changed.

The answer is kept with the finding. Show it again with --last, without asking the service.

Usage:
  kestiro reach <finding> [flags]

Examples:
  kestiro reach KST-4
  kestiro reach KST-4 --last
  kestiro reach KST-9 --database-host db.example.com

Flags:
      --database-host string    allow a connection to this database server
      --key-id string           for AWS with --value-from-env: the access key ID
      --last                    show the last answer again; send nothing
      --value-from-env string   read the leaked value from this environment variable (when it is no longer in the file)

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

Part of [kestiro](kestiro.md).
