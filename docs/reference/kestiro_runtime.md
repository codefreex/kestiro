# kestiro runtime

Watch and block live attacks (runtime monitoring)

```text
Runtime monitoring watches live traffic and stops attacks before they reach your app.

Put the proxy in front of your app and it checks every request for SQL injection, cross-site
scripting, path traversal, command injection, server-side request forgery, request smuggling,
attack scanners and floods. It starts in monitor mode: attacks are recorded and let through, so
you can see what blocking would do. Switch to block mode for the whole app, one route or one kind
of attack at any time; running proxies pick the change up within seconds, with no restart.

A library inside your app stops attacks at the database, shell, file or web call they reach
(kestiro runtime apps), and kestiro runtime layers shows and sets every layer in one place.

When a finding is confirmed, a temporary block rule stops that exploit at the proxy until the fix
ships, and a live attack becomes a finding to verify and fix.

Usage:
  kestiro runtime [command]

Examples:
  kestiro runtime proxy --upstream http://127.0.0.1:3000 --listen :8080
  kestiro runtime events --follow
  kestiro runtime mode block --route /admin
  kestiro runtime rules add --finding KST-12
  kestiro runtime logs /var/log/nginx/access.log
  kestiro runtime apps add shop --language node
  kestiro runtime layers

Available Commands:
  apps         Connect apps that have the Kestiro library inside
  events       Show recorded attacks and alerts
  layers       Show and set how each protection layer behaves
  logs         Find brute force, credential stuffing, scraping and other abuse in logs
  mode         Switch between monitor and block, for the app, a route or a kind of attack
  proxy        Run the protecting proxy in front of your app
  receiver     Serve connected apps, and take in live traces and logs
  rules        Temporary block rules that stop a known exploit until the fix ships
  sdk          Show how to add the library that protects an app from inside
  sensor       Watch a Linux host for shells, miners, privilege changes and escapes
  settings     Show or change rate limits, body checks and trusted proxies
  wrong-alarms Mark wrong alarms, and see when a layer returns to record only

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

Use "kestiro runtime [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro runtime apps](kestiro_runtime_apps.md): Connect apps that have the Kestiro library inside
- [kestiro runtime events](kestiro_runtime_events.md): Show recorded attacks and alerts
- [kestiro runtime layers](kestiro_runtime_layers.md): Show and set how each protection layer behaves
- [kestiro runtime logs](kestiro_runtime_logs.md): Find brute force, credential stuffing, scraping and other abuse in logs
- [kestiro runtime mode](kestiro_runtime_mode.md): Switch between monitor and block, for the app, a route or a kind of attack
- [kestiro runtime proxy](kestiro_runtime_proxy.md): Run the protecting proxy in front of your app
- [kestiro runtime receiver](kestiro_runtime_receiver.md): Serve connected apps, and take in live traces and logs
- [kestiro runtime rules](kestiro_runtime_rules.md): Temporary block rules that stop a known exploit until the fix ships
- [kestiro runtime sdk](kestiro_runtime_sdk.md): Show how to add the library that protects an app from inside
- [kestiro runtime sensor](kestiro_runtime_sensor.md): Watch a Linux host for shells, miners, privilege changes and escapes
- [kestiro runtime settings](kestiro_runtime_settings.md): Show or change rate limits, body checks and trusted proxies
- [kestiro runtime wrong-alarms](kestiro_runtime_wrong-alarms.md): Mark wrong alarms, and see when a layer returns to record only
