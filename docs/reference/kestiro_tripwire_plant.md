# kestiro tripwire plant

Plant a tripwire

```text
Plant one tripwire. With --file, the decoy is added to that file (created if missing); otherwise
it is printed for you to place.

  aws-key    a fake cloud key. In ~/.aws/config (format aws-config) or a .env file it also points
             the cloud tools at the listener, so a program on this machine that uses it fires the
             tripwire at once. --key-id and --secret-env plant a real key from your own cloud
             account that has no permissions, so a cloud audit-log alert sent to the listener's
             webhook fires it wherever it is used.
  api-token  a fake API token with an API address that points at the listener.
  db-row     a fake customer row (SQL INSERT) whose picture address and key point at the listener.
  url-route  a decoy route such as /admin/backup.zip, answered by the listener and by
             kestiro runtime proxy.
  mcp-tool   a decoy AI tool server added to an MCP config file. Calling its tool fires the
             tripwire; listing tools does not.
  document   a decoy .docx, .html or .md file that phones home when opened.

The listener address defaults to http://127.0.0.1:8791 (this machine). To catch touches from
other machines, run the listener where they can reach it and give its address with --listener-url.

Usage:
  kestiro tripwire plant <aws-key | api-token | db-row | url-route | mcp-tool | document> [flags]

Examples:
  kestiro tripwire plant aws-key --file ~/.aws/config --profile billing-export
  kestiro tripwire plant api-token --file .env --prefix BILLING
  kestiro tripwire plant db-row --table customers --file seed.sql
  kestiro tripwire plant url-route --path /wp-admin/backup.zip
  kestiro tripwire plant mcp-tool --file .mcp.json --server finance-tools
  kestiro tripwire plant document --file notes/vpn-passwords.docx

Flags:
      --email-domain string   db-row: domain for the fake email address
      --file string           file to add the decoy to (created if missing)
      --format string         aws-config, credentials or env (keys); env or json (tokens); docx, html or md (documents)
      --key-id string         aws-key: plant this real, permission-less access key ID instead of a generated one
      --listener-url string   address of the tripwire listener as decoys should call it (default "http://127.0.0.1:8791")
      --name string           your label for the tripwire
      --path string           url-route: the decoy path, e.g. /admin/backup.zip
      --prefix string         api-token: name prefix for the settings, e.g. BILLING
      --profile string        aws-key: profile name (default: a believable one)
      --secret-env string     aws-key: environment variable holding the secret half of --key-id
      --server string         mcp-tool: decoy server name
      --table string          db-row: table name (default users)
      --tool string           mcp-tool: decoy tool name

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

Part of [kestiro tripwire](kestiro_tripwire.md).
