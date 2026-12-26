# kestiro verify

Reproduce a finding in isolation and label it

```text
Tries to reproduce each finding in isolation (a virtual machine or a container, never
directly on your computer). A finding becomes Confirmed only when the reproduction works and its proof
is saved in a signed evidence file. If the check runs and the flaw does not show, the finding is marked
Not reproduced. If the vulnerable setting or package version is no longer in the project, the finding is
marked Fixed, and a later scan lists it again if it comes back. If the check cannot run, nothing changes
and the command exits with code 4.

How findings are checked:
  code          the project's packages are installed first, from its own registries only; then a model
                writes a new test that fails while the flaw exists, and it runs with the network off
  secrets       a live check with the provider, only with --live (it sends the value to the provider)
  dependencies  the vulnerable version must still be declared and imported; then a reachability test runs
  CI scripts    a script that puts a stranger's text into its commands runs with a hostile text; no
                model is needed
  settings      Kestiro's rule is checked again on the file; the finding stays Likely

Examples:
  kestiro verify KST-12
  kestiro verify KST-3 KST-7 --isolation docker
  kestiro verify KST-9 --live
  kestiro verify KST-12 --upload
  kestiro verify --resume
  kestiro verify check        see whether this project's packages install and its tests run

A check that was stopped continues where it was: run it again, or use --resume for all of them. What
the model already wrote is used again, so you do not pay for it twice.

With --upload the checked findings are sent to your Kestiro Cloud organization with their signed
proofs. Kestiro Cloud checks each proof against this machine's key (link it first with
kestiro cloud link) and only then shows the finding as Confirmed; otherwise it shows Likely.

Usage:
  kestiro verify <finding>... [flags]
  kestiro verify [command]

Available Commands:
  check       Check that this project's packages install and its tests run
  packages    Show the installed packages Kestiro keeps for proofs
  registry    Allow a private package registry for proofs and fixes
  settings    Show or change how this project's packages are installed for a proof

Flags:
      --attempts int       tests the model may write per finding (1 to 4) (default 2)
      --image string       container image for the test (default: chosen from the project's language)
      --isolation string   isolation to use: auto, microvm, gvisor or docker (default "auto")
      --live               for secrets: ask the provider whether the value still works (sends it to the provider)
      --plan               show the cost range, then stop without spending
      --resume             continue the checks that were stopped before they finished
      --upload             also send the checked findings and their signed proofs to your Kestiro Cloud organization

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

Use "kestiro verify [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro verify check](kestiro_verify_check.md): Check that this project's packages install and its tests run
- [kestiro verify packages](kestiro_verify_packages.md): Show the installed packages Kestiro keeps for proofs
- [kestiro verify registry](kestiro_verify_registry.md): Allow a private package registry for proofs and fixes
- [kestiro verify settings](kestiro_verify_settings.md): Show or change how this project's packages are installed for a proof
