# Kestiro

Kestiro finds security flaws, proves and fixes them, guards AI agents while
they run, and undoes the damage when something gets through.

```sh
npm install -g kestiro
kestiro init
```

npm installs one ready-made program for your system from a package such as
`@kestiro/cli-linux-x64`. No script runs and nothing is downloaded during
installation. Each time `kestiro` starts, the program is checked against a
list signed with Kestiro's release key; if it does not match, it does not run.

Builds: Windows, macOS and Linux, on x64 and arm64.

Kestiro Copyright 2026. Apache License 2.0.
