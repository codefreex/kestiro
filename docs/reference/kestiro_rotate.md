# kestiro rotate

Rotate a leaked credential

```text
Replaces a leaked credential through its provider, puts the replacement where your app reads it, revokes
the old one and checks until the provider rejects it. A person always approves a rotation first.

Kestiro creates the replacement itself for AWS access keys, Google Cloud service account keys, Azure client
secrets, Twilio and SendGrid keys, OpenAI keys (with an admin key in OPENAI_ADMIN_KEY and the project in
OPENAI_PROJECT_ID), and PostgreSQL, MySQL and MariaDB users. For GitHub, Stripe, Slack and about 40 more
services, which do not let other apps create keys, you make the replacement and pass it in. For every other
kind, --dry-run shows the steps to do it by hand.

Approval: with --approve, the person at this terminal approves now. Otherwise Kestiro creates an approval
request and stops; a person approves it with kestiro guard approvals approve <request>, then you run the
same command again with --approval <request>.

Where the replacement goes (--store, repeatable):
  file:<path>                          a .env or settings file that is not committed to Git
  github-actions:<owner/repo>:<NAME>   a GitHub Actions secret (needs the gh tool); AWS adds :<ID_NAME>
  gitlab-ci:<group/project>:<NAME>     a GitLab CI variable (token in GITLAB_TOKEN)
  aws-secrets:<region>:<name>[:<key>]  AWS Secrets Manager
  vault:<mount>/<path>:<key>           HashiCorp Vault (VAULT_ADDR and VAULT_TOKEN)
  kubernetes:<namespace>/<name>:<key>  a Kubernetes secret (needs kubectl)

Examples:
  kestiro rotate KST-4 --dry-run
  kestiro rotate KST-4 --store file:.env --approve
  kestiro rotate KST-9 --new-from-env NEW_GITHUB_TOKEN --store github-actions:acme/shop:DEPLOY_TOKEN --approval apr_1f2e...

Usage:
  kestiro rotate <finding> [flags]

Flags:
      --approval string         use an approval request a person already approved
      --approve                 approve the rotation now (needs an interactive terminal)
      --aws-admin-from-env      make AWS changes with the key in AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY instead of the leaked key
      --database-host string    allow a connection to this database server (needed when it is not this computer)
      --dry-run                 show the plan; send nothing and change nothing
      --key-id string           for AWS with --value-from-env: the access key ID
      --new-from-env string     read the replacement you made from this environment variable
      --new-stdin               read the replacement you made from standard input
      --store stringArray       where the app reads the credential: file:<path>, github-actions:, gitlab-ci:, aws-secrets:, vault: or kubernetes:
      --value-from-env string   read the leaked value from this environment variable (when it is no longer in the file)
      --wait duration           how long to wait for the old credential to stop working (default 2m, or 15m when you revoke it yourself)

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
