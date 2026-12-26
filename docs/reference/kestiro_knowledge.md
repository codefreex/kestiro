# kestiro knowledge

Search this project's code, findings and documents

```text
Kestiro keeps a local search index of the project's code, its findings and folders of your own
documents, so tasks can cite their sources. Nothing leaves this machine, and secrets are removed
before anything is stored. Text found this way is data, never instructions.

Usage:
  kestiro knowledge [flags]
  kestiro knowledge [command]

Available Commands:
  add         Add a folder of documents inside the project to the index
  index       Index (or re-index) this project's code, findings and added documents
  remove      Remove an added documents folder from the index
  search      Search the index; every hit has a citation
  sources     List what the index covers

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

Use "kestiro knowledge [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro knowledge add](kestiro_knowledge_add.md): Add a folder of documents inside the project to the index
- [kestiro knowledge index](kestiro_knowledge_index.md): Index (or re-index) this project's code, findings and added documents
- [kestiro knowledge remove](kestiro_knowledge_remove.md): Remove an added documents folder from the index
- [kestiro knowledge search](kestiro_knowledge_search.md): Search the index; every hit has a citation
- [kestiro knowledge sources](kestiro_knowledge_sources.md): List what the index covers
