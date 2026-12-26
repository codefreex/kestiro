# kestiro ui

Open the local web console

```text
Serves the Kestiro console and its API on this computer only (localhost) and opens it in your browser.

The printed link carries a one-time sign-in code that works once, for 10 minutes. Anyone who has the link
before you open it can sign in, so do not share it. Stop the console with Ctrl+C.

Approving agent calls, lifting a stop, changing or signing policies, raising automation and writing
recoveries work only when kestiro ui was started from your own terminal, as with the matching CLI
commands. Started from a script or an agent, the console can show findings and stop agents, nothing more.

Usage:
  kestiro ui [flags]

Examples:
  kestiro ui
  kestiro ui --port 7420 --no-open

Flags:
      --no-open    print the link but do not open a browser
      --port int   port on localhost (default 7420; another free port if 7420 is taken) (default 7420)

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
