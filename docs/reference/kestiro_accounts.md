# kestiro accounts

Check cloud accounts, sign-in directories, GitHub and databases

```text
Connects the accounts your company runs on, with read-only access, and checks them for
mistakes that attackers use: public storage, open networks, old keys, administrators without a
second sign-in step, access of other companies, and personal data that too many can read.

Accounts: AWS, Google Cloud, Azure, Microsoft Entra, Google directories, Okta, GitHub organizations,
PostgreSQL and MySQL databases. Kestiro only reads. A request that could change something is
refused before it leaves this computer.

Start with kestiro accounts setup, which prints the texts to copy.

Usage:
  kestiro accounts [command]

Examples:
  kestiro accounts setup aws --account 123456789012
  kestiro accounts connect aws --role arn:aws:iam::123456789012:role/kestiro-read-only --external-id kst-1234
  kestiro accounts check
  kestiro accounts suppliers

Available Commands:
  check       Check connected accounts now
  connect     Connect an account with read-only access
  data        Show where personal data and secrets are, and who can reach them
  disconnect  Forget an account and delete its sign-in
  fix         Repair a finding in the Terraform code of the account
  list        List the connected accounts
  prove       Try from outside whether a mistake is really open
  setup       Show how to give Kestiro read-only access
  show        Show what the last check of an account found
  suppliers   Show what other companies and their apps may do in your accounts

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

Use "kestiro accounts [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro accounts check](kestiro_accounts_check.md): Check connected accounts now
- [kestiro accounts connect](kestiro_accounts_connect.md): Connect an account with read-only access
- [kestiro accounts data](kestiro_accounts_data.md): Show where personal data and secrets are, and who can reach them
- [kestiro accounts disconnect](kestiro_accounts_disconnect.md): Forget an account and delete its sign-in
- [kestiro accounts fix](kestiro_accounts_fix.md): Repair a finding in the Terraform code of the account
- [kestiro accounts list](kestiro_accounts_list.md): List the connected accounts
- [kestiro accounts prove](kestiro_accounts_prove.md): Try from outside whether a mistake is really open
- [kestiro accounts setup](kestiro_accounts_setup.md): Show how to give Kestiro read-only access
- [kestiro accounts show](kestiro_accounts_show.md): Show what the last check of an account found
- [kestiro accounts suppliers](kestiro_accounts_suppliers.md): Show what other companies and their apps may do in your accounts
