# Kestiro for JetBrains

Apache-2.0. The plugin starts the local program:

```
kestiro lsp
```

The server checks the text of the open file, saved or not, on this computer and publishes findings as diagnostics. It uses the built-in checks of `kestiro scan`, your accepted risks and your project settings. Known flaws in packages come from data that an earlier `kestiro scan` stored; the editor never goes online. Findings from the AI review, from saved searches and in old commits only come from `kestiro scan`. It does not contact Kestiro Cloud, does not read Cloud or Admin credentials, and does not include Cloud or Admin code.

Set `KESTIRO_PATH` if `kestiro` is not on `PATH`.

Install the open-source CLI from `github.com/codefreex/kestiro`. Build the plugin with the IntelliJ Platform Gradle plugin (`./gradlew buildPlugin` on macOS or Linux, `gradlew.bat buildPlugin` on Windows).
