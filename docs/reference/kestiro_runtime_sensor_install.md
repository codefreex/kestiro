# kestiro runtime sensor install

Install the host sensor as a system service (Linux, root)

```text
Write a systemd service that runs the host sensor. With --yes the service is also enabled and
started; without it, the commands to start it are printed.

The service runs as root and keeps its settings and alerts in root's Kestiro folder, where no other
user can change them. To see and control the sensor in your own console instead, give your folder
with --data. The kestiro program must belong to root, because root runs it.

Usage:
  kestiro runtime sensor install [flags]

Examples:
  sudo kestiro runtime sensor install --yes
  sudo kestiro runtime sensor install --yes --data ~/.kestiro

Flags:
      --data string       Kestiro folder for the settings and alerts (default: the folder of the user who runs this)
      --unit-dir string   folder for the service file (default "/etc/systemd/system")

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

Part of [kestiro runtime sensor](kestiro_runtime_sensor.md).
