# kestiro connect

Connect code hosts, issue trackers, chat, cloud and other services (the key stays on this computer)

```text
Store a token for an outside service so scheduled jobs and extensions can use it. The token
is checked with the service, then kept in your system keychain (or the encrypted key file) and
nowhere else: Kestiro never prints it, logs it or puts it in a prompt, and it never leaves this
computer. Threads on this computer can use the connection once you attach it; threads in Kestiro
Cloud use connections set up in Kestiro Cloud. Type or paste it when asked;
it is never taken from a command-line flag, which would leave it in your shell history.
Without a service name, lists the services and which are connected.

Usage:
  kestiro connect [service] [flags]

Examples:
  kestiro connect
  kestiro connect github
  kestiro connect jira --url https://acme.atlassian.net
  echo "$LINEAR_KEY" | kestiro connect linear --token-stdin
  kestiro connect slack --remove

Flags:
      --remove        delete the stored token
      --token-stdin   read the token from standard input (for scripts)
      --url string    address of a self-hosted instance or your Jira site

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
