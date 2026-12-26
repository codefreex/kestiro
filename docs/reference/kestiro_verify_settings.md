# kestiro verify settings

Show or change how this project's packages are installed for a proof

```text
Shows or changes how Kestiro installs this project's packages before a proof. The settings are kept
in your Kestiro folder on this computer, not in the project, so a project cannot change them itself.

Examples:
  kestiro verify settings
  kestiro verify settings --system-package libpq-dev --system-package libxml2-dev
  kestiro verify settings --memory 4096 --install-minutes 60
  kestiro verify settings --install-command "npm ci --legacy-peer-deps"
  kestiro verify settings --image corp/shop-tests:3 --packages-in-image
  kestiro verify settings --clear

Usage:
  kestiro verify settings [flags]

Flags:
      --build-command string         command that runs after it with the network off
      --clear                        go back to what Kestiro picks by itself
      --image string                 container image to use for this project
      --install-command string       command that installs the packages, instead of the one Kestiro picks
      --install-minutes int          time limit for installing packages
      --memory int                   memory limit in MB
      --packages-in-image            the image already has the project's packages, so nothing is installed (works without a network)
      --system-package stringArray   system package the project needs, for example libpq-dev (repeat for more)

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

Part of [kestiro verify](kestiro_verify.md).
