# kestiro harden

Check a server or computer for unsafe settings and fix them, with undo

```text
Check this machine against a security baseline and fix what is unsafe. Every
fix can be undone.

  Linux:   SSH, sudo, accounts, open ports, databases and control services
           open to the network, firewall, updates, kernel settings, file
           permissions, certificates, nginx, Apache, PHP, Redis, PostgreSQL,
           MySQL, MongoDB, Elasticsearch
  Windows: firewall, Microsoft Defender, BitLocker, Remote Desktop, file
           sharing, login methods, updates, outdated encryption, open ports
  macOS:   FileVault, firewall, Gatekeeper, updates, sharing, login and lock
           screen, open ports

Items name the matching numbers of the CIS benchmark for the system where
there are any (Ubuntu, Debian, the Red Hat family, Windows and macOS).

"check" never changes anything. "apply" shows exactly what it will change
and needs --yes. Each change is made on its own, tested, and taken back at
once if a service does not come back healthy. "undo" restores what was there
before.

Usage:
  kestiro harden [command]

Examples:
  sudo kestiro harden check
  sudo kestiro harden apply            # preview, changes nothing
  sudo kestiro harden apply --yes      # make the changes
  sudo kestiro harden confirm          # keep them, from a new SSH connection
  sudo kestiro harden undo

Available Commands:
  apply       Fix unsafe settings, with undo (preview unless --yes)
  check       Check this machine against the baseline (changes nothing)
  confirm     Keep changes to SSH or the firewall after logging in again
  undo        Put back what kestiro harden apply changed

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

Use "kestiro harden [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro harden apply](kestiro_harden_apply.md): Fix unsafe settings, with undo (preview unless --yes)
- [kestiro harden check](kestiro_harden_check.md): Check this machine against the baseline (changes nothing)
- [kestiro harden confirm](kestiro_harden_confirm.md): Keep changes to SSH or the firewall after logging in again
- [kestiro harden undo](kestiro_harden_undo.md): Put back what kestiro harden apply changed
