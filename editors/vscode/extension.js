// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
// This extension starts the local `kestiro lsp` process. It never contacts
// Kestiro Cloud and never reads Cloud or Admin credentials.

const { workspace } = require("vscode");
const { LanguageClient, TransportKind } = require("vscode-languageclient/node");

/** @type {LanguageClient | undefined} */
let client;

function activate(context) {
  const command = workspace.getConfiguration("kestiro").get("path") || "kestiro";
  client = new LanguageClient(
    "kestiro",
    "Kestiro",
    { command, args: ["lsp"], transport: TransportKind.stdio },
    { documentSelector: [{ scheme: "file" }] },
  );
  context.subscriptions.push(client.start());
}

function deactivate() {
  return client ? client.stop() : undefined;
}

module.exports = { activate, deactivate };
