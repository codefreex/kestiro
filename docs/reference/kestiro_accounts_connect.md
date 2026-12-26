# kestiro accounts connect

Connect an account with read-only access

```text
Signs in once to see that the settings work, and stores the account. A secret, when one is
needed, is asked for with the input hidden, or read from --secret-file. It goes into your key store and
nowhere else, and it is never a command-line argument.

Run the command again for the same account to change its settings.

Usage:
  kestiro accounts connect <aws | gcp | azure | entra | google-workspace | okta | github | database> [flags]

Examples:
  kestiro accounts connect aws --profile default --role arn:aws:iam::123456789012:role/kestiro-read-only --external-id kst-1234
  kestiro accounts connect gcp --account my-project --impersonate kestiro-read@my-project.iam.gserviceaccount.com
  kestiro accounts connect github --account my-company --owner platform-team
  kestiro accounts connect database --samples

Flags:
      --account string           account number, project, subscription, directory, domain or organization
      --admin-email string       Google directory: the administrator whose view is read
      --agent-host stringArray   where an agent works from, as NAME=ADDRESS,ADDRESS
      --agents strings           names of the identities that AI agents use
      --change-window string     when new administrators are expected, for example "Mon-Fri 09:00-17:00 Europe/Berlin"
      --client-id string         Azure and Entra: application ID; Okta: client ID
      --code string              folder with the Terraform code that manages it, so that fixes go into the code
      --critical strings         names of the systems that matter most in this account
      --directory string         Azure: directory ID
      --every int                check again after this many hours; 0 for only by hand (default 24)
      --external-id string       AWS: the external ID of the role
      --impersonate string       Google Cloud: the read-only service account to act as
      --name string              name to show for it
      --owner string             person or team that gets its findings when nobody else owns them
      --profile string           AWS: profile of the AWS command line to sign in with
      --regions strings          AWS: check only these regions
      --role string              AWS: the read-only role to use
      --samples                  look at samples of stored files and tables to find personal data and secrets
      --secret-file string       read the secret from this file (the JSON key file for Google); - for standard input
      --url string               address of a GitHub Enterprise server
      --use-cli                  Azure: use the sign-in of the az command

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

Part of [kestiro accounts](kestiro_accounts.md).
