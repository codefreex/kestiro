# Kestiro

**The security layer for your code and your AI agents.** Kestiro is a free,
open-source program that finds security flaws, proves which ones are real and writes
tested fixes. It also checks what AI agents are about to do, and undoes what they
break. It runs on your own computer, without an account.

```sh
npm install -g kestiro
cd your-project
kestiro scan
```

Or try it without installing: `npx kestiro scan`.

| Step | Command | Needs |
| --- | --- | --- |
| Find flaws in code, secrets, packages, configuration and AI tooling | `kestiro scan` | nothing |
| Prove a finding and sign the proof | `kestiro verify KST-1` | a model, Docker or Podman |
| Write and test a fix, open a draft pull request | `kestiro fix KST-1` | a model, Docker or Podman |
| Check each action of your coding agents | `kestiro guard hooks install` | nothing |
| Undo what the last agent session changed in files | `kestiro undo --preview` | Guard set up before |
| See it all in your browser | `kestiro ui` | nothing |

Guard starts by only watching. You turn blocking on.

## What npm installs

One ready-made program for your system, from a package such as
`@kestiro/cli-linux-x64`. No script runs during installation. Each time `kestiro`
starts, the program is checked against a list signed with the Kestiro release key.
If it does not match, it does not start.

There are builds for Linux, macOS and Windows, on x64 and arm64. macOS, and Windows on
arm64, are not yet tried by us on a real computer.

```sh
npm update -g kestiro      # update
kestiro uninstall          # take its hooks out of your coding agents
npm uninstall -g kestiro   # remove the program
```

## More

- [Documentation](https://kestiro.io/docs)
- [Source, test results and other ways to install](https://github.com/codefreex/kestiro)
- [Questions and problems](https://github.com/codefreex/kestiro/issues)

Kestiro Copyright 2026. Apache License 2.0.
