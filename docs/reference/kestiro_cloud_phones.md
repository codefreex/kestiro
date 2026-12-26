# kestiro cloud phones

Phones that may confirm money, recovery and key changes here

```text
Lists the phones that answered held actions of this machine.

Any phone paired with your organization can answer ordinary held actions. Moving money, applying a recovery
and rotating keys need more: a phone this machine trusts. When such an action is approved on a phone that is
not trusted yet, compare the code shown here with the code on the phone, and trust it once. Trusting it needs
what you confirm with on this machine (kestiro guard devices), so no program can do it for you.

Usage:
  kestiro cloud phones [flags]
  kestiro cloud phones [command]

Available Commands:
  remove      Stop trusting a phone
  trust       Trust a phone after comparing its code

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

Use "kestiro cloud phones [command] --help" for more information about a command.
```

Part of [kestiro cloud](kestiro_cloud.md).

## Commands

- [kestiro cloud phones remove](kestiro_cloud_phones_remove.md): Stop trusting a phone
- [kestiro cloud phones trust](kestiro_cloud_phones_trust.md): Trust a phone after comparing its code
