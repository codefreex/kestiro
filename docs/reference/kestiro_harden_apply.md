# kestiro harden apply

Fix unsafe settings, with undo (preview unless --yes)

```text
Show the exact changes that fix failing baseline items, and make them when
--yes is given. Changes are made one at a time. For each one Kestiro keeps
what was there, tests the new settings, reloads the service, and checks that
the item is in order, that the service runs and that every open port still
answers. If anything is wrong, that change is taken back at once.

Changes that can stop something in use, such as turning on the firewall, are
made only when you name them with --only.

When you are connected over SSH, changes to SSH and the firewall are taken
back by themselves after 5 minutes unless you log in once more and run
"kestiro harden confirm" there. So a mistake cannot lock you out.

Add your own check with --health-url or --health-command, for example the
address of your website. It must work before the first change and after each
one.

Usage:
  kestiro harden apply [flags]

Examples:
  sudo kestiro harden apply
  sudo kestiro harden apply --yes --health-url https://example.com/health
  sudo kestiro harden apply --only linux.firewall --yes

Flags:
      --confirm-within duration   how long to wait for kestiro harden confirm when you are connected over SSH (default 5m0s)
      --health-command string     command that must succeed before and after each change
      --health-url string         address that must answer without an error before and after each change
      --only strings              make only these changes (ids from kestiro harden check --json)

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

Part of [kestiro harden](kestiro_harden.md).
