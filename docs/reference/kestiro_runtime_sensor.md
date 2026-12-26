# kestiro runtime sensor

Watch a Linux host for shells, miners, privilege changes and escapes

```text
The host sensor watches a Linux server or Kubernetes node: new processes (reverse shells,
crypto-miners, shells started by a web server, container escape tools), processes that gain root
rights, new outbound connections and opens of sensitive files. It needs Linux and root.

Usage:
  kestiro runtime sensor [command]

Examples:
  kestiro runtime sensor status
  sudo kestiro runtime sensor install --yes
  sudo kestiro runtime sensor run

Available Commands:
  install     Install the host sensor as a system service (Linux, root)
  run         Run the host sensor in the foreground
  status      Check whether the host sensor can run on this machine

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

Use "kestiro runtime sensor [command] --help" for more information about a command.
```

Part of [kestiro runtime](kestiro_runtime.md).

## Commands

- [kestiro runtime sensor install](kestiro_runtime_sensor_install.md): Install the host sensor as a system service (Linux, root)
- [kestiro runtime sensor run](kestiro_runtime_sensor_run.md): Run the host sensor in the foreground
- [kestiro runtime sensor status](kestiro_runtime_sensor_status.md): Check whether the host sensor can run on this machine
