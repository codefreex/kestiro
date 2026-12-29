# Kestiro for VS Code

Apache-2.0. This extension starts `kestiro lsp` on this computer and shows what the built-in checks of `kestiro scan` find in the files you have open.

It checks the text in the editor, saved or not, a moment after you stop typing. Files that were never saved are checked too. The rest of the project is read from disk, and accepted risks and your project settings count as they do in a scan.

What to know:

- It never goes online. Known flaws in packages (`requirements.txt`, `package-lock.json` and other package files) come from data that is already on this computer. A normal `kestiro scan` stores the data for the packages it sees. If there is none for a package, the editor says so.
- Findings from the AI review, from saved searches and in old commits only come from `kestiro scan`.
- Checks that follow data through the whole project come after the first results. In a large project they can take a minute or more, and run when you open or save a file, not while you type. After you save one file, the other open files with code are checked again too. Until that is done, they show what was found before.
- If a check fails, the last results stay and you see a message. While a package file cannot be read, for example because it is half typed, the earlier results for its packages stay and all other checks go on.
- The extension waits until you trust the folder. It never runs a program from the folder you opened.

It needs no account and does not send source off the machine.

## Install

The extension is not in a store yet. Make it from this folder, with Node.js 22 or newer:

```sh
npm install --omit=dev
npx @vscode/vsce package --allow-missing-repository
code --install-extension kestiro-0.1.0.vsix
```

If the terminal does not know `code`, choose **Extensions: Install from VSIX...** in the command palette of VS Code and pick the file.

Install the open-source CLI from `github.com/codefreex/kestiro`, so that `kestiro` is on `PATH`. If it is not, set `kestiro.path` to the full path of the program in your user settings. A project cannot change this setting.
