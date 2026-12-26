# kestiro cloud

Connect this machine to Kestiro Cloud

```text
Connect this machine to Kestiro Cloud.

Sign in with your browser, choose an organization, then link this machine so Guard
receives "Stop agents" commands, signed policies and approval answers from your team.
Scan results can be sent with: kestiro scan --upload

Your session and the machine credential are kept in the system keychain (or the
encrypted key file), never in plain text.

Environment: KESTIRO_SERVER (Cloud address), KESTIRO_TOKEN (an API token to use
instead of signing in), KESTIRO_ORG (the short name or id of your organization).

Usage:
  kestiro cloud [flags]
  kestiro cloud [command]

Available Commands:
  follow      Keep this machine in step with Kestiro Cloud until Ctrl+C
  link        Link this machine's Guard to your organization
  login       Sign in to Kestiro Cloud with your browser
  logout      Sign out of Kestiro Cloud on this machine
  org         List your organizations or choose which one to use
  phones      Phones that may confirm money, recovery and key changes here
  settings    Choose what this machine sends to Kestiro Cloud
  status      Check the connection to Kestiro Cloud and any stopped agents
  sync        Apply stops and policies from Kestiro Cloud to this machine now
  unlink      Disconnect this machine from your organization
  whoami      Show who is signed in and which organization is used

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

Use "kestiro cloud [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro cloud follow](kestiro_cloud_follow.md): Keep this machine in step with Kestiro Cloud until Ctrl+C
- [kestiro cloud link](kestiro_cloud_link.md): Link this machine's Guard to your organization
- [kestiro cloud login](kestiro_cloud_login.md): Sign in to Kestiro Cloud with your browser
- [kestiro cloud logout](kestiro_cloud_logout.md): Sign out of Kestiro Cloud on this machine
- [kestiro cloud org](kestiro_cloud_org.md): List your organizations or choose which one to use
- [kestiro cloud phones](kestiro_cloud_phones.md): Phones that may confirm money, recovery and key changes here
- [kestiro cloud settings](kestiro_cloud_settings.md): Choose what this machine sends to Kestiro Cloud
- [kestiro cloud status](kestiro_cloud_status.md): Check the connection to Kestiro Cloud and any stopped agents
- [kestiro cloud sync](kestiro_cloud_sync.md): Apply stops and policies from Kestiro Cloud to this machine now
- [kestiro cloud unlink](kestiro_cloud_unlink.md): Disconnect this machine from your organization
- [kestiro cloud whoami](kestiro_cloud_whoami.md): Show who is signed in and which organization is used
