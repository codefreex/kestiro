# Kestiro for JetBrains

Apache-2.0. The plugin starts the local program:

```
kestiro lsp
```

The server checks the text of the open file, saved or not, on this computer and publishes findings as diagnostics. It uses the built-in checks of `kestiro scan`, your accepted risks and your project settings. Known flaws in packages come from data that an earlier `kestiro scan` stored; the editor never goes online. Findings from the AI review, from saved searches and in old commits only come from `kestiro scan`. It needs no account and contacts no server.

Set `KESTIRO_PATH` if `kestiro` is not on `PATH`.

Install the open-source CLI from `github.com/codefreex/kestiro`.

## Build

**The plugin cannot be built yet.** It needs the language server support of the commercial JetBrains IDEs, and `build.gradle.kts` still names IntelliJ IDEA Community 2024.3, which does not have it. The source is here for people who want to help.

There is no Gradle wrapper in this folder. Use an installed Gradle, 8.5 or newer, and a Java 17 JDK:

```sh
gradle buildPlugin
```
