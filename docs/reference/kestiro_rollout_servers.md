# kestiro rollout servers

Put a new release on your own servers, a part of them at a time

```text
Put a new release on your own servers. Kestiro copies it to every server, then
switches the first ones over, watches them, and goes on to the rest.

Each server needs a folder with this layout, which many deploy tools use too:

  /srv/shop/releases/<name>/     one folder for each release
  /srv/shop/current              a link to the release that is live

The switch is a change of the link in one step, followed by your restart
command. Kestiro uses the ssh program with your own keys and settings, and
needs no password. The servers run Linux or macOS. The name "local" means this machine.

The steps are rounded to whole servers. With one server there is one step.

Usage:
  kestiro rollout servers [flags]

Examples:
  kestiro rollout servers --server deploy@web1 --server deploy@web2 --server deploy@web3 --folder /srv/shop --from ./dist --restart "sudo systemctl restart shop" --url http://{host}:8080 --path /health

Flags:
      --check string            command that must succeed on each changed server
      --folder string           folder of the app on the servers
      --from string             folder or .tar.gz file with the new release
      --health-command string   your own check; anything but success twice in a row goes back
      --hold duration           how long to watch the new version at each step (default 1m0s)
      --max-errors float        go back when more than this percentage of the requests fail (default 1)
      --max-latency duration    go back when 95 of 100 answers are not faster than this, for example 500ms
      --max-slowdown float      go back when the new version is slower than the old one by this percentage (default 50)
      --metric stringArray      query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)
      --metrics-url string      address of a Prometheus server to watch real traffic
      --path strings            path to request on both versions, for example /health (repeat for more)
      --ready-within duration   how long the new version may take to start (default 2m0s)
      --release string          name of the new release (default: the time)
      --restart string          command that makes the app use the new release
      --server strings          server as ssh knows it, for example deploy@web1 or web1:2222 (repeat for more)
      --steps ints              shares of the traffic for the new version, in percent (default [10,50,100])
      --url string              address of the app on one server, with {host}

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

Part of [kestiro rollout](kestiro_rollout.md).
