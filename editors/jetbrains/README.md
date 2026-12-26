# Kestiro for JetBrains

Apache-2.0. The plugin starts the local program:

```
kestiro lsp
```

The server scans the open file on this computer and publishes findings as diagnostics. It does not contact Kestiro Cloud, does not read Cloud or Admin credentials, and does not include Cloud or Admin code.

Set `KESTIRO_PATH` if `kestiro` is not on `PATH`.

Install the open-source CLI from `github.com/codefreex/kestiro`. Build the plugin with the IntelliJ Platform Gradle plugin (`./gradlew buildPlugin` on macOS or Linux, `gradlew.bat buildPlugin` on Windows).
