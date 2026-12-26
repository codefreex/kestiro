# kestiro init

Detect the stack and set up Kestiro for this project

```text
Looks at file names and package manifests in the project folder to find the
languages, package managers, and test and build commands, then saves your own copy
of the project settings under ~/.kestiro/projects/. Nothing is run, and nothing in
the repository is followed as an instruction.

A settings file inside the repository (.kestiro/project.yaml) is only read when you
pass --repo-config to a command. Use --repo to write one for your team.

Choose the model at the same time with --model provider:model.

Usage:
  kestiro init [flags]

Flags:
      --build-cmd string   build command, if detection is wrong
      --force              detect again and replace the saved settings
      --name string        project name (default: folder name)
      --repo               also write .kestiro/project.yaml in the project for your team
      --test-cmd string    test command, if detection is wrong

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
