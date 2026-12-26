# kestiro

Find it first. Fix it fast. Undo the damage.

```text
Kestiro finds security flaws, proves and fixes them, guards AI agents while they run, and undoes the damage when something gets through.

Usage:
  kestiro [command]

Aliases:
  kestiro, kst

Get started:
  cloud          Connect this machine to Kestiro Cloud
  config         Read and change settings, run health checks
  connect        Connect code hosts, issue trackers, chat, cloud and other services (the key stays on this computer)
  init           Detect the stack and set up Kestiro for this project
  models         Connect and test model providers
  service        Keep watching when the console is closed
  ui             Open the local web console

Find and fix:
  accounts       Check cloud accounts, sign-in directories, GitHub and databases
  ask            Give Kestiro a security job in plain words and follow it step by step
  binary         Look inside compiled programs: protections, risky calls and call paths
  findings       List, show and manage findings
  fix            Generate, test and open a fix for a finding
  fuzz           Fuzz parsers in isolation and prove the crashes it finds
  graph          Map functions, calls and imports in this project
  health         Show this project's health score and how it is counted
  hunt           Search all your projects for one flaw
  impact         Enter what a loss would cost, to see money at risk on findings
  knowledge      Search this project's code, findings and documents
  mcp            Audit MCP servers and coding-agent settings, and pin MCP tools
  memory         See and manage what Kestiro has learned from fixes and your decisions
  owners         Show who looks after each finding
  pentest        Test a registered, verified asset
  perf           Find out whether a change made your app slower
  profile        Named sets of scan settings, shared with your team
  reach          List what a leaked key can open
  redteam        Test live models and agents
  routes         List every route of an application and who can call it
  sbom           Generate a software bill of materials and check licenses
  scan           Scan code, secrets, dependencies, config and AI tooling
  scheduled-jobs Custom agents that run on a schedule, on each pull request or on an event
  sites          Check WordPress, WooCommerce, Shopify and Stripe accounts
  threads        List, show and continue threads
  threat-model   Draft a threat model for review
  variants       Look for the same flaw elsewhere, starting from a confirmed finding
  verify         Reproduce a finding in isolation and label it
  watch          Scan continuously on commit or schedule

Protect agents and apps:
  admission      Check what goes into a Kubernetes cluster before it runs
  alerts         Choose who is told, where, about what and when
  assets         Register and verify the assets you own
  guard          Guard AI agents: policies, kill switch, recorded sessions
  harden         Check a server or computer for unsafe settings and fix them, with undo
  model-test     Test your AI agents against attacks, with CI gates
  packages       Block malicious and brand-new packages before they install
  rollout        Put a new version live in steps, and take it back by itself when it does worse
  runtime        Watch and block live attacks (runtime monitoring)
  tripwire       Plant and watch tripwires: decoy keys, rows, routes, tools and documents

Respond and recover:
  backups        Check that backups exist, are safe, and really restore
  coverage       Coverage map, response playbooks and control checks
  data-health    Find data that contradicts itself
  early-warning  Notice files being encrypted or deleted in bulk, and keep the good copies
  incident       Run an incident with timeline and deadlines
  jobs           Find work that stopped halfway, and finish it or take it back
  reconcile      Compare payments, shop orders and your database, and explain what differs
  recover        Recovery: undo what an agent changed, keep what people changed
  repairs        Plan, approve and undo repairs of payments, orders and unfinished jobs
  rotate         Rotate a leaked credential
  undo           Undo what a coding agent did to your files

More:
  badge          Print a README badge
  bench          Run public test suites with same-model baselines
  ci             Add Kestiro to your CI pipeline
  disclose       Research open-source projects and report flaws responsibly
  evidence       Bundle and verify signed proof
  extensions     Manage extensions: extra tools and MCP servers for Kestiro's agent
  lsp            Language server for editors (stdio, this computer only)
  report         Write a report in md, html, json, sarif, csv, pdf or docx
  schema         Print the JSON Schema of a command's --json output
  skills         Manage the skills Kestiro's agent may load
  tools          See and set up the external programs deeper analysis can use
  uninstall      Remove Kestiro from this computer
  update         Update Kestiro after checking its signature
  usage-data     Choose whether to share anonymous usage data (off by default)
  version        Show version, commit and build date

Additional Commands:
  completion     Generate the autocompletion script for the specified shell
  help           Help about any command

Flags:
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

Use "kestiro [command] --help" for more information about a command.
```

## Commands

- [kestiro accounts](kestiro_accounts.md): Check cloud accounts, sign-in directories, GitHub and databases
- [kestiro admission](kestiro_admission.md): Check what goes into a Kubernetes cluster before it runs
- [kestiro alerts](kestiro_alerts.md): Choose who is told, where, about what and when
- [kestiro ask](kestiro_ask.md): Give Kestiro a security job in plain words and follow it step by step
- [kestiro assets](kestiro_assets.md): Register and verify the assets you own
- [kestiro backups](kestiro_backups.md): Check that backups exist, are safe, and really restore
- [kestiro badge](kestiro_badge.md): Print a README badge
- [kestiro bench](kestiro_bench.md): Run public test suites with same-model baselines
- [kestiro binary](kestiro_binary.md): Look inside compiled programs: protections, risky calls and call paths
- [kestiro ci](kestiro_ci.md): Add Kestiro to your CI pipeline
- [kestiro cloud](kestiro_cloud.md): Connect this machine to Kestiro Cloud
- [kestiro completion](kestiro_completion.md): Generate the autocompletion script for the specified shell
- [kestiro config](kestiro_config.md): Read and change settings, run health checks
- [kestiro connect](kestiro_connect.md): Connect code hosts, issue trackers, chat, cloud and other services (the key stays on this computer)
- [kestiro coverage](kestiro_coverage.md): Coverage map, response playbooks and control checks
- [kestiro data-health](kestiro_data-health.md): Find data that contradicts itself
- [kestiro disclose](kestiro_disclose.md): Research open-source projects and report flaws responsibly
- [kestiro early-warning](kestiro_early-warning.md): Notice files being encrypted or deleted in bulk, and keep the good copies
- [kestiro evidence](kestiro_evidence.md): Bundle and verify signed proof
- [kestiro extensions](kestiro_extensions.md): Manage extensions: extra tools and MCP servers for Kestiro's agent
- [kestiro findings](kestiro_findings.md): List, show and manage findings
- [kestiro fix](kestiro_fix.md): Generate, test and open a fix for a finding
- [kestiro fuzz](kestiro_fuzz.md): Fuzz parsers in isolation and prove the crashes it finds
- [kestiro graph](kestiro_graph.md): Map functions, calls and imports in this project
- [kestiro guard](kestiro_guard.md): Guard AI agents: policies, kill switch, recorded sessions
- [kestiro harden](kestiro_harden.md): Check a server or computer for unsafe settings and fix them, with undo
- [kestiro health](kestiro_health.md): Show this project's health score and how it is counted
- [kestiro hunt](kestiro_hunt.md): Search all your projects for one flaw
- [kestiro impact](kestiro_impact.md): Enter what a loss would cost, to see money at risk on findings
- [kestiro incident](kestiro_incident.md): Run an incident with timeline and deadlines
- [kestiro init](kestiro_init.md): Detect the stack and set up Kestiro for this project
- [kestiro jobs](kestiro_jobs.md): Find work that stopped halfway, and finish it or take it back
- [kestiro knowledge](kestiro_knowledge.md): Search this project's code, findings and documents
- [kestiro lsp](kestiro_lsp.md): Language server for editors (stdio, this computer only)
- [kestiro mcp](kestiro_mcp.md): Audit MCP servers and coding-agent settings, and pin MCP tools
- [kestiro memory](kestiro_memory.md): See and manage what Kestiro has learned from fixes and your decisions
- [kestiro model-test](kestiro_model-test.md): Test your AI agents against attacks, with CI gates
- [kestiro models](kestiro_models.md): Connect and test model providers
- [kestiro owners](kestiro_owners.md): Show who looks after each finding
- [kestiro packages](kestiro_packages.md): Block malicious and brand-new packages before they install
- [kestiro pentest](kestiro_pentest.md): Test a registered, verified asset
- [kestiro perf](kestiro_perf.md): Find out whether a change made your app slower
- [kestiro profile](kestiro_profile.md): Named sets of scan settings, shared with your team
- [kestiro reach](kestiro_reach.md): List what a leaked key can open
- [kestiro reconcile](kestiro_reconcile.md): Compare payments, shop orders and your database, and explain what differs
- [kestiro recover](kestiro_recover.md): Recovery: undo what an agent changed, keep what people changed
- [kestiro redteam](kestiro_redteam.md): Test live models and agents
- [kestiro repairs](kestiro_repairs.md): Plan, approve and undo repairs of payments, orders and unfinished jobs
- [kestiro report](kestiro_report.md): Write a report in md, html, json, sarif, csv, pdf or docx
- [kestiro rollout](kestiro_rollout.md): Put a new version live in steps, and take it back by itself when it does worse
- [kestiro rotate](kestiro_rotate.md): Rotate a leaked credential
- [kestiro routes](kestiro_routes.md): List every route of an application and who can call it
- [kestiro runtime](kestiro_runtime.md): Watch and block live attacks (runtime monitoring)
- [kestiro sbom](kestiro_sbom.md): Generate a software bill of materials and check licenses
- [kestiro scan](kestiro_scan.md): Scan code, secrets, dependencies, config and AI tooling
- [kestiro scheduled-jobs](kestiro_scheduled-jobs.md): Custom agents that run on a schedule, on each pull request or on an event
- [kestiro schema](kestiro_schema.md): Print the JSON Schema of a command's --json output
- [kestiro service](kestiro_service.md): Keep watching when the console is closed
- [kestiro sites](kestiro_sites.md): Check WordPress, WooCommerce, Shopify and Stripe accounts
- [kestiro skills](kestiro_skills.md): Manage the skills Kestiro's agent may load
- [kestiro threads](kestiro_threads.md): List, show and continue threads
- [kestiro threat-model](kestiro_threat-model.md): Draft a threat model for review
- [kestiro tools](kestiro_tools.md): See and set up the external programs deeper analysis can use
- [kestiro tripwire](kestiro_tripwire.md): Plant and watch tripwires: decoy keys, rows, routes, tools and documents
- [kestiro ui](kestiro_ui.md): Open the local web console
- [kestiro undo](kestiro_undo.md): Undo what a coding agent did to your files
- [kestiro uninstall](kestiro_uninstall.md): Remove Kestiro from this computer
- [kestiro update](kestiro_update.md): Update Kestiro after checking its signature
- [kestiro usage-data](kestiro_usage-data.md): Choose whether to share anonymous usage data (off by default)
- [kestiro variants](kestiro_variants.md): Look for the same flaw elsewhere, starting from a confirmed finding
- [kestiro verify](kestiro_verify.md): Reproduce a finding in isolation and label it
- [kestiro version](kestiro_version.md): Show version, commit and build date
- [kestiro watch](kestiro_watch.md): Scan continuously on commit or schedule
