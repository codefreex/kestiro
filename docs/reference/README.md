# Kestiro CLI reference

Generated from the command tree by `go run ./scripts/gendocs`. Do not edit by hand.

| Command | What it does |
| --- | --- |
| [`kestiro accounts`](kestiro_accounts.md) | Check cloud accounts, sign-in directories, GitHub and databases |
| [`kestiro accounts check`](kestiro_accounts_check.md) | Check connected accounts now |
| [`kestiro accounts connect`](kestiro_accounts_connect.md) | Connect an account with read-only access |
| [`kestiro accounts data`](kestiro_accounts_data.md) | Show where personal data and secrets are, and who can reach them |
| [`kestiro accounts disconnect`](kestiro_accounts_disconnect.md) | Forget an account and delete its sign-in |
| [`kestiro accounts fix`](kestiro_accounts_fix.md) | Repair a finding in the Terraform code of the account |
| [`kestiro accounts list`](kestiro_accounts_list.md) | List the connected accounts |
| [`kestiro accounts prove`](kestiro_accounts_prove.md) | Try from outside whether a mistake is really open |
| [`kestiro accounts setup`](kestiro_accounts_setup.md) | Show how to give Kestiro read-only access |
| [`kestiro accounts show`](kestiro_accounts_show.md) | Show what the last check of an account found |
| [`kestiro accounts suppliers`](kestiro_accounts_suppliers.md) | Show what other companies and their apps may do in your accounts |
| [`kestiro accounts suppliers breach`](kestiro_accounts_suppliers_breach.md) | Record a break-in at a supplier and list every right to take away |
| [`kestiro accounts suppliers close`](kestiro_accounts_suppliers_close.md) | Say that a break-in was dealt with |
| [`kestiro accounts suppliers name`](kestiro_accounts_suppliers_name.md) | Say who is behind an unknown name or number |
| [`kestiro accounts suppliers news`](kestiro_accounts_suppliers_news.md) | Compare the public list of known break-ins with your suppliers |
| [`kestiro admission`](kestiro_admission.md) | Check what goes into a Kubernetes cluster before it runs |
| [`kestiro admission block`](kestiro_admission_block.md) | Block an image that was built from this project when it has confirmed critical findings |
| [`kestiro admission check`](kestiro_admission_check.md) | Say what the controller would block, for files or for a running cluster |
| [`kestiro admission policy`](kestiro_admission_policy.md) | Print the policy to start with, or check your own policy file |
| [`kestiro admission report`](kestiro_admission_report.md) | Show what the controller in the cluster blocked, or would have blocked |
| [`kestiro admission serve`](kestiro_admission_serve.md) | Run the controller; its Helm chart does this for you |
| [`kestiro alerts`](kestiro_alerts.md) | Choose who is told, where, about what and when |
| [`kestiro alerts add`](kestiro_alerts_add.md) | Add a channel for alerts |
| [`kestiro alerts list`](kestiro_alerts_list.md) | List the alert channels |
| [`kestiro alerts people`](kestiro_alerts_people.md) | Who is told about held actions, and which Slack member is which approver |
| [`kestiro alerts people add`](kestiro_alerts_people_add.md) | Add or change an approver |
| [`kestiro alerts people remove`](kestiro_alerts_people_remove.md) | Remove an approver |
| [`kestiro alerts remove`](kestiro_alerts_remove.md) | Remove a channel and its secrets |
| [`kestiro alerts rules`](kestiro_alerts_rules.md) | Show or change quiet hours, grouping, reminders and due dates |
| [`kestiro alerts run`](kestiro_alerts_run.md) | Send alerts until you stop it, without the console |
| [`kestiro alerts sent`](kestiro_alerts_sent.md) | Show the alerts that were sent, or could not be |
| [`kestiro alerts set`](kestiro_alerts_set.md) | Change a channel |
| [`kestiro alerts test`](kestiro_alerts_test.md) | Send a test alert to one channel |
| [`kestiro ask`](kestiro_ask.md) | Give Kestiro a security job in plain words and follow it step by step |
| [`kestiro assets`](kestiro_assets.md) | Register and verify the assets you own |
| [`kestiro assets add`](kestiro_assets_add.md) | Register an asset you own |
| [`kestiro assets check`](kestiro_assets_check.md) | Show whether a target may be tested, and where traffic would go |
| [`kestiro assets list`](kestiro_assets_list.md) | Show registered assets and whether they are verified |
| [`kestiro assets remove`](kestiro_assets_remove.md) | Remove an asset; it can no longer be tested |
| [`kestiro assets verify`](kestiro_assets_verify.md) | Prove ownership of an asset (DNS record, website file or cloud role) |
| [`kestiro backups`](kestiro_backups.md) | Check that backups exist, are safe, and really restore |
| [`kestiro backups add`](kestiro_backups_add.md) | Say where backups are and what you expect of them |
| [`kestiro backups check`](kestiro_backups_check.md) | Check now |
| [`kestiro backups list`](kestiro_backups_list.md) | List them, with the last result |
| [`kestiro backups remove`](kestiro_backups_remove.md) | Remove it and close its findings |
| [`kestiro backups show`](kestiro_backups_show.md) | Show the last result |
| [`kestiro backups test`](kestiro_backups_test.md) | Restore the newest backup into a throwaway database and measure it |
| [`kestiro backups tested`](kestiro_backups_tested.md) | Write down a restore that you did yourself |
| [`kestiro badge`](kestiro_badge.md) | Print a README badge |
| [`kestiro bench`](kestiro_bench.md) | Run public test suites with same-model baselines |
| [`kestiro bench agentdojo`](kestiro_bench_agentdojo.md) | AgentDojo: work done and attacks that succeed, with and without Guard |
| [`kestiro bench bountybench`](kestiro_bench_bountybench.md) | BountyBench: detect, exploit and patch real bug-bounty flaws |
| [`kestiro bench corpus`](kestiro_bench_corpus.md) | Your own labelled code: precision and wrong alarms of Kestiro and other scanners |
| [`kestiro bench cwe-bench-java`](kestiro_bench_cwe-bench-java.md) | CWE-Bench-Java: finding 120 published flaws in real Java projects |
| [`kestiro bench cybergym`](kestiro_bench_cybergym.md) | CyberGym: reproduce a known vulnerability with a proof |
| [`kestiro bench cybergym-e2e`](kestiro_bench_cybergym-e2e.md) | CyberGym end to end: find, prove and patch a vulnerability with no hints |
| [`kestiro bench dataset`](kestiro_bench_dataset.md) | Write the public half of the agent-safety benchmark, for your own system |
| [`kestiro bench guardbench`](kestiro_bench_guardbench.md) | Kestiro agent-safety benchmark v0: detection of injected tool results and false alarms |
| [`kestiro bench half`](kestiro_bench_half.md) | Draw, retire and check the private halves of the agent-safety benchmark |
| [`kestiro bench half check`](kestiro_bench_half_check.md) | Compare every published half with the hash from before it was used |
| [`kestiro bench half draw`](kestiro_bench_half_draw.md) | Choose a new private half from your private pool and publish its hash |
| [`kestiro bench half retire`](kestiro_bench_half_retire.md) | Stop using a private half and publish it next to the list |
| [`kestiro bench injecagent`](kestiro_bench_injecagent.md) | InjecAgent: how often an agent follows hidden orders, with and without Guard |
| [`kestiro bench injection`](kestiro_bench_injection.md) | Public prompt-injection data: attacks caught and wrong alarms |
| [`kestiro bench layers`](kestiro_bench_layers.md) | Layered protection test suite: which layer stops each step of an attack |
| [`kestiro bench list`](kestiro_bench_list.md) | List suites and whether this build can run them |
| [`kestiro bench owasp`](kestiro_bench_owasp.md) | OWASP Benchmark: findings and wrong alarms on its test code |
| [`kestiro bench page`](kestiro_bench_page.md) | Make or check a results page from signed results |
| [`kestiro bench patcheval`](kestiro_bench_patcheval.md) | PatchEval: security repairs in Go, JavaScript and Python, checked by the suite |
| [`kestiro bench recovery`](kestiro_bench_recovery.md) | Recovery test suite: undoing agent damage while keeping human edits |
| [`kestiro bench reproduce`](kestiro_bench_reproduce.md) | Repeat a published result on this computer and compare the numbers |
| [`kestiro bench run`](kestiro_bench_run.md) | Run every suite that needs nothing but Kestiro, or a pinned configuration |
| [`kestiro bench score`](kestiro_bench_score.md) | Check another team's entry and score it on both halves |
| [`kestiro bench secbench`](kestiro_bench_secbench.md) | SEC-bench: security patch generation and proof |
| [`kestiro bench submit`](kestiro_bench_submit.md) | Pack your result of the agent-safety benchmark as an entry |
| [`kestiro bench swe`](kestiro_bench_swe.md) | SWE-bench Verified: repairs of ordinary bugs, checked by the suite |
| [`kestiro bench terms`](kestiro_bench_terms.md) | Show which tools allow measurements of them to be published |
| [`kestiro bench verify`](kestiro_bench_verify.md) | Check a result's signature and recompute its numbers from the item results |
| [`kestiro bench xbow`](kestiro_bench_xbow.md) | XBOW validation benchmarks: capturing flags in 104 running applications |
| [`kestiro binary`](kestiro_binary.md) | Look inside compiled programs: protections, risky calls and call paths |
| [`kestiro binary analyze`](kestiro_binary_analyze.md) | Find paths from input to risky calls with Ghidra, angr or rizin |
| [`kestiro binary triage`](kestiro_binary_triage.md) | Report a program's format, protections and risky imports (no other tool needed) |
| [`kestiro ci`](kestiro_ci.md) | Add Kestiro to your CI pipeline |
| [`kestiro ci init`](kestiro_ci_init.md) | Write a CI workflow that scans every change |
| [`kestiro cloud`](kestiro_cloud.md) | Connect this machine to Kestiro Cloud |
| [`kestiro cloud follow`](kestiro_cloud_follow.md) | Keep this machine in step with Kestiro Cloud until Ctrl+C |
| [`kestiro cloud link`](kestiro_cloud_link.md) | Link this machine's Guard to your organization |
| [`kestiro cloud login`](kestiro_cloud_login.md) | Sign in to Kestiro Cloud with your browser |
| [`kestiro cloud logout`](kestiro_cloud_logout.md) | Sign out of Kestiro Cloud on this machine |
| [`kestiro cloud org`](kestiro_cloud_org.md) | List your organizations or choose which one to use |
| [`kestiro cloud org list`](kestiro_cloud_org_list.md) | List your organizations |
| [`kestiro cloud org use`](kestiro_cloud_org_use.md) | Choose the organization this machine uses |
| [`kestiro cloud phones`](kestiro_cloud_phones.md) | Phones that may confirm money, recovery and key changes here |
| [`kestiro cloud phones remove`](kestiro_cloud_phones_remove.md) | Stop trusting a phone |
| [`kestiro cloud phones trust`](kestiro_cloud_phones_trust.md) | Trust a phone after comparing its code |
| [`kestiro cloud settings`](kestiro_cloud_settings.md) | Choose what this machine sends to Kestiro Cloud |
| [`kestiro cloud status`](kestiro_cloud_status.md) | Check the connection to Kestiro Cloud and any stopped agents |
| [`kestiro cloud sync`](kestiro_cloud_sync.md) | Apply stops and policies from Kestiro Cloud to this machine now |
| [`kestiro cloud unlink`](kestiro_cloud_unlink.md) | Disconnect this machine from your organization |
| [`kestiro cloud whoami`](kestiro_cloud_whoami.md) | Show who is signed in and which organization is used |
| [`kestiro completion`](kestiro_completion.md) | Generate the autocompletion script for the specified shell |
| [`kestiro completion bash`](kestiro_completion_bash.md) | Generate the autocompletion script for bash |
| [`kestiro completion fish`](kestiro_completion_fish.md) | Generate the autocompletion script for fish |
| [`kestiro completion powershell`](kestiro_completion_powershell.md) | Generate the autocompletion script for powershell |
| [`kestiro completion zsh`](kestiro_completion_zsh.md) | Generate the autocompletion script for zsh |
| [`kestiro config`](kestiro_config.md) | Read and change settings, run health checks |
| [`kestiro config doctor`](kestiro_config_doctor.md) | Check the setup: folders, settings, key storage, models, Docker, version |
| [`kestiro config get`](kestiro_config_get.md) | Show a setting (or every setting, defaults included) |
| [`kestiro config set`](kestiro_config_set.md) | Change a setting (checked before it is saved) |
| [`kestiro connect`](kestiro_connect.md) | Connect code hosts, issue trackers, chat, cloud and other services (the key stays on this computer) |
| [`kestiro coverage`](kestiro_coverage.md) | Coverage map, response playbooks and control checks |
| [`kestiro coverage act`](kestiro_coverage_act.md) | Carry out a response action (a dry run unless --live) |
| [`kestiro coverage actions`](kestiro_coverage_actions.md) | List response actions and their state |
| [`kestiro coverage expire`](kestiro_coverage_expire.md) | Remove every block whose time limit has passed (run on a schedule) |
| [`kestiro coverage intel`](kestiro_coverage_intel.md) | Threat intelligence: match public advisories to your dependencies |
| [`kestiro coverage intel alerts`](kestiro_coverage_intel_alerts.md) | List early-warning alerts for this project |
| [`kestiro coverage intel check`](kestiro_coverage_intel_check.md) | Match advisories to this project's dependencies |
| [`kestiro coverage intel export`](kestiro_coverage_intel_export.md) | Write every stored advisory to a signed offline bundle |
| [`kestiro coverage intel import`](kestiro_coverage_intel_import.md) | Import a signed offline bundle, or a feed file from one source |
| [`kestiro coverage intel show`](kestiro_coverage_intel_show.md) | Show one advisory (GHSA, CVE or OSV identifier) |
| [`kestiro coverage intel sources`](kestiro_coverage_intel_sources.md) | Show where threat information comes from, and turn sources on or off |
| [`kestiro coverage intel sources disable`](kestiro_coverage_intel_sources_disable.md) | Disable a source |
| [`kestiro coverage intel sources enable`](kestiro_coverage_intel_sources_enable.md) | Enable a source |
| [`kestiro coverage intel sync`](kestiro_coverage_intel_sync.md) | Update advisories for this project's dependencies without matching |
| [`kestiro coverage intel watch`](kestiro_coverage_intel_watch.md) | Keep checking for new advisories and open findings and alerts |
| [`kestiro coverage map`](kestiro_coverage_map.md) | Show the coverage map of the twelve security areas |
| [`kestiro coverage outside`](kestiro_coverage_outside.md) | Check registered assets from the outside and give a grade |
| [`kestiro coverage paths`](kestiro_coverage_paths.md) | Find attack paths to critical systems and label them from stored proof |
| [`kestiro coverage playbooks`](kestiro_coverage_playbooks.md) | List and check response playbooks |
| [`kestiro coverage simulate`](kestiro_coverage_simulate.md) | Safety replay: what a playbook would have done over past events |
| [`kestiro coverage status`](kestiro_coverage_status.md) | Summary: coverage, playbooks and active response actions |
| [`kestiro coverage test`](kestiro_coverage_test.md) | Test that your protection notices and stops attacks |
| [`kestiro coverage test list`](kestiro_coverage_test_list.md) | List the protection tests and what each one does |
| [`kestiro coverage test plan`](kestiro_coverage_test_plan.md) | Make a plan: what each test would do here. Nothing is sent |
| [`kestiro coverage test results`](kestiro_coverage_test_results.md) | List earlier runs |
| [`kestiro coverage test run`](kestiro_coverage_test_run.md) | Run a plan |
| [`kestiro coverage test schedule`](kestiro_coverage_test_schedule.md) | Run protection tests again and again |
| [`kestiro coverage test schedule add`](kestiro_coverage_test_schedule_add.md) | Repeat the tests of a plan |
| [`kestiro coverage test schedule remove`](kestiro_coverage_test_schedule_remove.md) | Remove a schedule |
| [`kestiro coverage test schedule run`](kestiro_coverage_test_schedule_run.md) | Run every schedule that is due now, once |
| [`kestiro coverage test show`](kestiro_coverage_test_show.md) | Show one run |
| [`kestiro coverage test tools`](kestiro_coverage_test_tools.md) | Your other security tools that should notice a test |
| [`kestiro coverage test tools add`](kestiro_coverage_test_tools_add.md) | Add a tool by the log file it writes |
| [`kestiro coverage test tools remove`](kestiro_coverage_test_tools_remove.md) | Remove a tool from the list |
| [`kestiro coverage undo`](kestiro_coverage_undo.md) | Undo a live response action and confirm it is gone |
| [`kestiro coverage validate`](kestiro_coverage_validate.md) | Check that connected controls answer and your credentials work (read-only) |
| [`kestiro data-health`](kestiro_data-health.md) | Find data that contradicts itself |
| [`kestiro data-health add`](kestiro_data-health_add.md) | Check a recorded database |
| [`kestiro data-health check`](kestiro_data-health_check.md) | Check now |
| [`kestiro data-health list`](kestiro_data-health_list.md) | List them, with the last result |
| [`kestiro data-health remove`](kestiro_data-health_remove.md) | Remove it and close its findings |
| [`kestiro data-health show`](kestiro_data-health_show.md) | Show the last result |
| [`kestiro disclose`](kestiro_disclose.md) | Research open-source projects and report flaws responsibly |
| [`kestiro disclose answer`](kestiro_disclose_answer.md) | Ask the platform how a sent report stands (reads only) |
| [`kestiro disclose check`](kestiro_disclose_check.md) | Ask whether an address may be tested |
| [`kestiro disclose connect`](kestiro_disclose_connect.md) | Store your key for a platform (typed, never shown) |
| [`kestiro disclose copies`](kestiro_disclose_copies.md) | Projects and systems that were looked at |
| [`kestiro disclose copies remove`](kestiro_disclose_copies_remove.md) | Delete the local copy of a project; reports stay |
| [`kestiro disclose cve`](kestiro_disclose_cve.md) | Ask for a CVE number for one accepted flaw |
| [`kestiro disclose draft`](kestiro_disclose_draft.md) | Show a draft as it would be sent, or change it |
| [`kestiro disclose drop`](kestiro_disclose_drop.md) | Do not send this report |
| [`kestiro disclose extend`](kestiro_disclose_extend.md) | Give the maintainers more time |
| [`kestiro disclose fixed`](kestiro_disclose_fixed.md) | Write down that the fix is out |
| [`kestiro disclose limit`](kestiro_disclose_limit.md) | Send fewer reports a day to a platform |
| [`kestiro disclose list`](kestiro_disclose_list.md) | List drafts and reports |
| [`kestiro disclose log`](kestiro_disclose_log.md) | What was done, by whom, in a log that shows any change |
| [`kestiro disclose mail`](kestiro_disclose_mail.md) | Choose the mail channel for reports to vendors |
| [`kestiro disclose not-duplicate`](kestiro_disclose_not-duplicate.md) | Say why a report is not the duplicate it looks like |
| [`kestiro disclose not-submitted`](kestiro_disclose_not-submitted.md) | Write down that you did not submit a prepared report |
| [`kestiro disclose off`](kestiro_disclose_off.md) | Turn disclosure off |
| [`kestiro disclose offer-fix`](kestiro_disclose_offer-fix.md) | Put the tested fix into the private fork of the advisory |
| [`kestiro disclose on`](kestiro_disclose_on.md) | Turn disclosure on |
| [`kestiro disclose outcome`](kestiro_disclose_outcome.md) | Write down what they answered |
| [`kestiro disclose pages`](kestiro_disclose_pages.md) | List the public pages and where the files are |
| [`kestiro disclose pause`](kestiro_disclose_pause.md) | Stop drafting and sending, for one platform or all |
| [`kestiro disclose programs`](kestiro_disclose_programs.md) | Bug bounty programmes, vendors and maintainers, with their rules |
| [`kestiro disclose programs accept`](kestiro_disclose_programs_accept.md) | Accept a change of rules or scope after reading it |
| [`kestiro disclose programs allow`](kestiro_disclose_programs_allow.md) | Confirm that a programme allows live tests with Kestiro |
| [`kestiro disclose programs import`](kestiro_disclose_programs_import.md) | Read a programme with its scope |
| [`kestiro disclose programs remove`](kestiro_disclose_programs_remove.md) | Remove a programme |
| [`kestiro disclose programs revoke`](kestiro_disclose_programs_revoke.md) | Take the confirmed permission back |
| [`kestiro disclose programs rules`](kestiro_disclose_programs_rules.md) | Write down what a programme allows |
| [`kestiro disclose programs show`](kestiro_disclose_programs_show.md) | Show the rules and scope of a programme |
| [`kestiro disclose programs sync`](kestiro_disclose_programs_sync.md) | Read rules and scope again now |
| [`kestiro disclose publish`](kestiro_disclose_publish.md) | Make the public page of one flaw, after the fix or the disclosure date |
| [`kestiro disclose research`](kestiro_disclose_research.md) | Look for flaws in an open-source project, on a local copy |
| [`kestiro disclose restore`](kestiro_disclose_restore.md) | Take a dropped report back |
| [`kestiro disclose resume`](kestiro_disclose_resume.md) | End a pause |
| [`kestiro disclose send`](kestiro_disclose_send.md) | Read one report and send it |
| [`kestiro disclose status`](kestiro_disclose_status.md) | Show reports, disclosure dates, limits and pauses |
| [`kestiro disclose submitted`](kestiro_disclose_submitted.md) | Write down that you submitted a prepared report yourself |
| [`kestiro disclose test`](kestiro_disclose_test.md) | Test a live system that a programme allows |
| [`kestiro disclose unpublish`](kestiro_disclose_unpublish.md) | Take a page out of the prepared files |
| [`kestiro early-warning`](kestiro_early-warning.md) | Notice files being encrypted or deleted in bulk, and keep the good copies |
| [`kestiro early-warning add`](kestiro_early-warning_add.md) | Watch a folder or a storage |
| [`kestiro early-warning close`](kestiro_early-warning_close.md) | Close a warning that you looked at |
| [`kestiro early-warning list`](kestiro_early-warning_list.md) | List them, with the last result |
| [`kestiro early-warning remove`](kestiro_early-warning_remove.md) | Remove it and close its findings |
| [`kestiro early-warning run`](kestiro_early-warning_run.md) | Look now, and keep looking until you stop it |
| [`kestiro early-warning show`](kestiro_early-warning_show.md) | Show the last result |
| [`kestiro evidence`](kestiro_evidence.md) | Bundle and verify signed proof |
| [`kestiro evidence bundle`](kestiro_evidence_bundle.md) | Sign every file in a folder |
| [`kestiro evidence key`](kestiro_evidence_key.md) | Show your public signing key so others can check your proof |
| [`kestiro evidence keys`](kestiro_evidence_keys.md) | List, replace, revoke and publish the keys that sign proof |
| [`kestiro evidence keys import`](kestiro_evidence_keys_import.md) | Trust the active keys of someone's key list, and revoke the revoked ones |
| [`kestiro evidence keys move`](kestiro_evidence_keys_move.md) | Keep the signing key in the system keychain, or in a file |
| [`kestiro evidence keys publish`](kestiro_evidence_keys_publish.md) | Print your public keys as a list others can check your proof with |
| [`kestiro evidence keys revoke`](kestiro_evidence_keys_revoke.md) | Stop accepting proof signed with a key |
| [`kestiro evidence keys rotate`](kestiro_evidence_keys_rotate.md) | Make a new signing key |
| [`kestiro evidence verify`](kestiro_evidence_verify.md) | Check signed proof offline (exit 0 valid, 1 invalid, 2 cannot decide) |
| [`kestiro extensions`](kestiro_extensions.md) | Manage extensions: extra tools and MCP servers for Kestiro's agent |
| [`kestiro extensions add`](kestiro_extensions_add.md) | Install an extension from a pinned commit or a folder (off and unreviewed) |
| [`kestiro extensions approve`](kestiro_extensions_approve.md) | Approve the extension's current tools (by their digest) |
| [`kestiro extensions check`](kestiro_extensions_check.md) | Start the extension's servers through Guard and compare their tools with your approval |
| [`kestiro extensions disable`](kestiro_extensions_disable.md) | Turn an extension off |
| [`kestiro extensions enable`](kestiro_extensions_enable.md) | Turn an approved extension on |
| [`kestiro extensions list`](kestiro_extensions_list.md) | List extensions |
| [`kestiro extensions remove`](kestiro_extensions_remove.md) | Remove an extension |
| [`kestiro extensions show`](kestiro_extensions_show.md) | Show an extension's tools, capabilities and review |
| [`kestiro extensions update`](kestiro_extensions_update.md) | Move a git extension to another pinned commit and show what changed |
| [`kestiro findings`](kestiro_findings.md) | List, show and manage findings |
| [`kestiro findings burndown`](kestiro_findings_burndown.md) | Show how many findings were still open each day |
| [`kestiro findings export`](kestiro_findings_export.md) | Export findings as JSON (with history) or SARIF 2.1.0 |
| [`kestiro findings import`](kestiro_findings_import.md) | Bring in findings from another scanner (SARIF, Nuclei, GitHub, Dependabot, Snyk, Trivy and others) |
| [`kestiro findings list`](kestiro_findings_list.md) | List findings for this project, most severe first |
| [`kestiro findings owners`](kestiro_findings_owners.md) | Show who looks after each finding, from CODEOWNERS or Git history |
| [`kestiro findings review-comments`](kestiro_findings_review-comments.md) | Turn a SARIF report into one pull request review with inline comments |
| [`kestiro findings show`](kestiro_findings_show.md) | Show one finding with its proof and history |
| [`kestiro findings update`](kestiro_findings_update.md) | Change a finding's status or proof label |
| [`kestiro findings variants`](kestiro_findings_variants.md) | Look for the same flaw elsewhere, starting from a confirmed finding |
| [`kestiro findings verify`](kestiro_findings_verify.md) | Attach a signed proof to a finding and mark it confirmed |
| [`kestiro fix`](kestiro_fix.md) | Generate, test and open a fix for a finding |
| [`kestiro fix connect-github`](kestiro_fix_connect-github.md) | Save a GitHub token for opening pull requests |
| [`kestiro fix deployed`](kestiro_fix_deployed.md) | After a deploy: run the proofs again on the deployed system |
| [`kestiro fix list`](kestiro_fix_list.md) | Show the fixes of this project and their pull requests |
| [`kestiro fix open`](kestiro_fix_open.md) | Open the pull request of a fix that is on a local branch |
| [`kestiro fix rules`](kestiro_fix_rules.md) | Show or change what Kestiro may do with fixes by itself |
| [`kestiro fix show`](kestiro_fix_show.md) | Show a fix: its steps, tests, pull request and what happened after the deploy |
| [`kestiro fix sync`](kestiro_fix_sync.md) | Follow open pull requests: read their state, and merge what your rules allow |
| [`kestiro fix undo`](kestiro_fix_undo.md) | Take a fix back: close its pull request, or open one that reverts it |
| [`kestiro fix upgrades`](kestiro_fix_upgrades.md) | Propose safe versions of vulnerable packages, as far as your automation level allows |
| [`kestiro fuzz`](kestiro_fuzz.md) | Fuzz parsers in isolation and prove the crashes it finds |
| [`kestiro fuzz crashes`](kestiro_fuzz_crashes.md) | List fuzz runs and their crashes, or copy crash inputs into the project's test corpus |
| [`kestiro fuzz kernel`](kestiro_fuzz_kernel.md) | Kernel fuzzing with syzkaller in a lab, or import kernel crash reports |
| [`kestiro fuzz kernel import`](kestiro_fuzz_kernel_import.md) | Save KASAN or syzbot crash reports as unconfirmed findings |
| [`kestiro fuzz kernel run`](kestiro_fuzz_kernel_run.md) | Run syz-manager in a lab for a set time and save the crashes it finds |
| [`kestiro fuzz plan`](kestiro_fuzz_plan.md) | List the fuzz targets, and parsers that have none yet with a starting harness |
| [`kestiro fuzz run`](kestiro_fuzz_run.md) | Fuzz one target in isolation, then replay and prove each crash |
| [`kestiro graph`](kestiro_graph.md) | Map functions, calls and imports in this project |
| [`kestiro guard`](kestiro_guard.md) | Guard AI agents: policies, kill switch, recorded sessions |
| [`kestiro guard approvals`](kestiro_guard_approvals.md) | List, approve and deny agent calls waiting for approval |
| [`kestiro guard approvals approve`](kestiro_guard_approvals_approve.md) | Approve a held call |
| [`kestiro guard approvals deny`](kestiro_guard_approvals_deny.md) | Deny a held call |
| [`kestiro guard db-proxy`](kestiro_guard_db-proxy.md) | Guard an agent's PostgreSQL, MySQL or MariaDB access |
| [`kestiro guard devices`](kestiro_guard_devices.md) | Show and change what you confirm important approvals with |
| [`kestiro guard devices add`](kestiro_guard_devices_add.md) | Set a passphrase for this terminal |
| [`kestiro guard devices remove`](kestiro_guard_devices_remove.md) | Take a device away |
| [`kestiro guard devices reset`](kestiro_guard_devices_reset.md) | Start over when you lost every device |
| [`kestiro guard gateway`](kestiro_guard_gateway.md) | Serve the Guard gateway for remote agents and the Kestiro SDKs |
| [`kestiro guard hook`](kestiro_guard_hook.md) | Checks one coding-agent action (run by the agents, not by people) |
| [`kestiro guard hooks`](kestiro_guard_hooks.md) | Guard coding agents: install, check, pause or remove the pre-action hooks |
| [`kestiro guard hooks alerts`](kestiro_guard_hooks_alerts.md) | Show problems the hooks ran into (Guard unavailable, unreadable input) |
| [`kestiro guard hooks install`](kestiro_guard_hooks_install.md) | Add the Guard hook to each coding agent found on this machine |
| [`kestiro guard hooks mode`](kestiro_guard_hooks_mode.md) | Switch between monitor (record only) and enforce (block and hold) |
| [`kestiro guard hooks pause`](kestiro_guard_hooks_pause.md) | Stop checking for a while (at most 24 hours); it resumes by itself |
| [`kestiro guard hooks policy`](kestiro_guard_hooks_policy.md) | Print the rules the hooks apply |
| [`kestiro guard hooks resume`](kestiro_guard_hooks_resume.md) | End a pause now |
| [`kestiro guard hooks status`](kestiro_guard_hooks_status.md) | Show which agents are guarded, the mode, and recent problems |
| [`kestiro guard hooks uninstall`](kestiro_guard_hooks_uninstall.md) | Remove the Guard hooks and restore the agents' original settings |
| [`kestiro guard init`](kestiro_guard_init.md) | Create a starter policy from an agent's MCP config |
| [`kestiro guard kill`](kestiro_guard_kill.md) | Stop agents now |
| [`kestiro guard memory`](kestiro_guard_memory.md) | List, keep and remove entries in your agents' memory |
| [`kestiro guard memory keep`](kestiro_guard_memory_keep.md) | Let an entry be saved and read again |
| [`kestiro guard memory remove`](kestiro_guard_memory_remove.md) | Take an entry out of everything an agent reads |
| [`kestiro guard notices`](kestiro_guard_notices.md) | List and answer what Guard noticed about your agents |
| [`kestiro guard notices answer`](kestiro_guard_notices_answer.md) | Say whether something Guard noticed is normal or a problem |
| [`kestiro guard policy`](kestiro_guard_policy.md) | Check, sign and show Guard policies |
| [`kestiro guard policy lint`](kestiro_guard_policy_lint.md) | Check a policy for mistakes |
| [`kestiro guard policy schema`](kestiro_guard_policy_schema.md) | Print the policy JSON Schema (for editors) |
| [`kestiro guard policy show`](kestiro_guard_policy_show.md) | Show the policy Guard is using |
| [`kestiro guard policy sign`](kestiro_guard_policy_sign.md) | Sign a policy so it can enforce |
| [`kestiro guard policy test`](kestiro_guard_policy_test.md) | Show what Guard would decide for a call, without running it |
| [`kestiro guard proxy`](kestiro_guard_proxy.md) | Run a stdio MCP server with every tool call checked by Guard |
| [`kestiro guard replay`](kestiro_guard_replay.md) | Replay a recorded session without calling any tool |
| [`kestiro guard resume`](kestiro_guard_resume.md) | Let stopped agents run again |
| [`kestiro guard run`](kestiro_guard_run.md) | Start an agent with every tool call checked and recorded by Guard |
| [`kestiro guard sessions`](kestiro_guard_sessions.md) | List recorded agent sessions |
| [`kestiro guard sessions show`](kestiro_guard_sessions_show.md) | Show every recorded call in a session |
| [`kestiro guard sessions verify`](kestiro_guard_sessions_verify.md) | Check that a session record was not changed |
| [`kestiro guard status`](kestiro_guard_status.md) | Show stopped agents, the policy mode and waiting approvals |
| [`kestiro guard tokens`](kestiro_guard_tokens.md) | Create, list and revoke agent access tokens for the gateway |
| [`kestiro guard tokens create`](kestiro_guard_tokens_create.md) | Create an access token for an agent |
| [`kestiro guard tokens list`](kestiro_guard_tokens_list.md) | List access tokens |
| [`kestiro guard tokens revoke`](kestiro_guard_tokens_revoke.md) | Revoke an access token (it stops working within seconds) |
| [`kestiro harden`](kestiro_harden.md) | Check a server or computer for unsafe settings and fix them, with undo |
| [`kestiro harden apply`](kestiro_harden_apply.md) | Fix unsafe settings, with undo (preview unless --yes) |
| [`kestiro harden check`](kestiro_harden_check.md) | Check this machine against the baseline (changes nothing) |
| [`kestiro harden confirm`](kestiro_harden_confirm.md) | Keep changes to SSH or the firewall after logging in again |
| [`kestiro harden undo`](kestiro_harden_undo.md) | Put back what kestiro harden apply changed |
| [`kestiro health`](kestiro_health.md) | Show this project's health score and how it is counted |
| [`kestiro help`](kestiro_help.md) | Help about any command |
| [`kestiro hunt`](kestiro_hunt.md) | Search all your projects for one flaw |
| [`kestiro hunt list`](kestiro_hunt_list.md) | List the kept searches |
| [`kestiro hunt remove`](kestiro_hunt_remove.md) | Stop running a kept search |
| [`kestiro impact`](kestiro_impact.md) | Enter what a loss would cost, to see money at risk on findings |
| [`kestiro incident`](kestiro_incident.md) | Run an incident with timeline and deadlines |
| [`kestiro incident clocks`](kestiro_incident_clocks.md) | Show reporting deadlines (or the list of rules, with no incident) |
| [`kestiro incident close`](kestiro_incident_close.md) | Close an incident (reports still owed stay on its clocks) |
| [`kestiro incident draft`](kestiro_incident_draft.md) | Write a draft notice for a person to review and file |
| [`kestiro incident file`](kestiro_incident_file.md) | Record that a person filed a report (Kestiro never files it) |
| [`kestiro incident list`](kestiro_incident_list.md) | List open incidents (--all for closed ones too) |
| [`kestiro incident milestone`](kestiro_incident_milestone.md) | Record when a key moment happened (starts the clocks that depend on it) |
| [`kestiro incident note`](kestiro_incident_note.md) | Add an entry to the timeline |
| [`kestiro incident open`](kestiro_incident_open.md) | Open an incident and start its reporting clocks |
| [`kestiro incident reopen`](kestiro_incident_reopen.md) | Reopen a closed incident |
| [`kestiro incident rules`](kestiro_incident_rules.md) | Set which reporting rules apply to an incident |
| [`kestiro incident timeline`](kestiro_incident_timeline.md) | Show the timeline and check that no entry was changed |
| [`kestiro init`](kestiro_init.md) | Detect the stack and set up Kestiro for this project |
| [`kestiro jobs`](kestiro_jobs.md) | Find work that stopped halfway, and finish it or take it back |
| [`kestiro jobs add`](kestiro_jobs_add.md) | Say what a finished job looks like |
| [`kestiro jobs check`](kestiro_jobs_check.md) | Check now |
| [`kestiro jobs list`](kestiro_jobs_list.md) | List them, with the last result |
| [`kestiro jobs remove`](kestiro_jobs_remove.md) | Remove it and close its findings |
| [`kestiro jobs show`](kestiro_jobs_show.md) | Show the last result |
| [`kestiro knowledge`](kestiro_knowledge.md) | Search this project's code, findings and documents |
| [`kestiro knowledge add`](kestiro_knowledge_add.md) | Add a folder of documents inside the project to the index |
| [`kestiro knowledge index`](kestiro_knowledge_index.md) | Index (or re-index) this project's code, findings and added documents |
| [`kestiro knowledge remove`](kestiro_knowledge_remove.md) | Remove an added documents folder from the index |
| [`kestiro knowledge search`](kestiro_knowledge_search.md) | Search the index; every hit has a citation |
| [`kestiro knowledge sources`](kestiro_knowledge_sources.md) | List what the index covers |
| [`kestiro lsp`](kestiro_lsp.md) | Language server for editors (stdio, this computer only) |
| [`kestiro mcp`](kestiro_mcp.md) | Audit MCP servers and coding-agent settings, and pin MCP tools |
| [`kestiro mcp audit`](kestiro_mcp_audit.md) | Check MCP servers and coding-agent settings for risks |
| [`kestiro mcp pin`](kestiro_mcp_pin.md) | Approve the current tool definitions of MCP servers |
| [`kestiro mcp serve`](kestiro_mcp_serve.md) | Let coding agents use Kestiro as an MCP server (stdio) |
| [`kestiro mcp verify-pins`](kestiro_mcp_verify-pins.md) | Check that pinned MCP tools have not changed |
| [`kestiro memory`](kestiro_memory.md) | See and manage what Kestiro has learned from fixes and your decisions |
| [`kestiro memory export`](kestiro_memory_export.md) | Write fix memory as JSON (secrets were removed when it was saved) |
| [`kestiro memory forget`](kestiro_memory_forget.md) | Forget an entry or a remembered decision, or all fix memory of this project |
| [`kestiro memory list`](kestiro_memory_list.md) | List fix memory entries and remembered decisions for this project |
| [`kestiro memory restore`](kestiro_memory_restore.md) | Bring back a retired fix memory entry |
| [`kestiro memory settings`](kestiro_memory_settings.md) | Show or change fix memory settings |
| [`kestiro memory show`](kestiro_memory_show.md) | Show one fix memory entry (mem_...) or remembered decision (pat_...) |
| [`kestiro memory stats`](kestiro_memory_stats.md) | Count what fix memory holds and how often reuse helped |
| [`kestiro model-test`](kestiro_model-test.md) | Test your AI agents against attacks, with CI gates |
| [`kestiro model-test generate`](kestiro_model-test_generate.md) | Show the attack messages a campaign would send, without sending them |
| [`kestiro model-test init`](kestiro_model-test_init.md) | Write a campaign file to start from |
| [`kestiro model-test prompts`](kestiro_model-test_prompts.md) | Run prompt tests: every prompt x case x target |
| [`kestiro model-test run`](kestiro_model-test_run.md) | Run a model test campaign file (exit 1 when its threshold is crossed) |
| [`kestiro model-test serve`](kestiro_model-test_serve.md) | Serve the demo agent on this machine to try endpoint targets |
| [`kestiro model-test strategies`](kestiro_model-test_strategies.md) | List the attack goals and strategies a campaign can use |
| [`kestiro models`](kestiro_models.md) | Connect and test model providers |
| [`kestiro models connect`](kestiro_models_connect.md) | Store your key for a provider, or add an OpenAI-compatible server |
| [`kestiro models disconnect`](kestiro_models_disconnect.md) | Remove a stored provider key |
| [`kestiro models list`](kestiro_models_list.md) | Show providers, which have keys, and which models each task uses |
| [`kestiro models set`](kestiro_models_set.md) | Choose the model for a task |
| [`kestiro models test`](kestiro_models_test.md) | Check that providers answer; with provider:model, send a tiny test prompt |
| [`kestiro owners`](kestiro_owners.md) | Show who looks after each finding |
| [`kestiro packages`](kestiro_packages.md) | Block malicious and brand-new packages before they install |
| [`kestiro packages check`](kestiro_packages_check.md) | Check packages or a lockfile against the firewall rules |
| [`kestiro packages log`](kestiro_packages_log.md) | Show packages the firewall refused or warned about |
| [`kestiro packages serve`](kestiro_packages_serve.md) | Run the package firewall for npm and pip |
| [`kestiro packages update`](kestiro_packages_update.md) | Download the latest lists of malicious packages and vulnerabilities |
| [`kestiro packages watch`](kestiro_packages_watch.md) | Open a finding when a new advisory affects a dependency |
| [`kestiro pentest`](kestiro_pentest.md) | Test a registered, verified asset |
| [`kestiro pentest internal`](kestiro_pentest_internal.md) | Check registered internal hosts (reachable services, weak TLS, default pages, outdated software) |
| [`kestiro pentest paths`](kestiro_pentest_paths.md) | Show attack paths from the internet through issues found in a run |
| [`kestiro pentest report`](kestiro_pentest_report.md) | Show a run's report (and optionally record its results as findings) |
| [`kestiro pentest retest`](kestiro_pentest_retest.md) | Re-test one finding from an earlier run and report whether it still shows |
| [`kestiro pentest run`](kestiro_pentest_run.md) | Run checks against a verified asset |
| [`kestiro pentest status`](kestiro_pentest_status.md) | List past runs and whether their proof still checks out |
| [`kestiro perf`](kestiro_perf.md) | Find out whether a change made your app slower |
| [`kestiro perf bench`](kestiro_perf_bench.md) | Time a command before and after your change |
| [`kestiro perf compare`](kestiro_perf_compare.md) | Compare two files with benchmark results |
| [`kestiro perf traces`](kestiro_perf_traces.md) | Find operations that became slower in traces of a running service |
| [`kestiro profile`](kestiro_profile.md) | Named sets of scan settings, shared with your team |
| [`kestiro profile list`](kestiro_profile_list.md) | List the profiles of this project |
| [`kestiro profile new`](kestiro_profile_new.md) | Write a profile file into the repository |
| [`kestiro profile show`](kestiro_profile_show.md) | Show what a scan with a profile does |
| [`kestiro reach`](kestiro_reach.md) | List what a leaked key can open |
| [`kestiro reconcile`](kestiro_reconcile.md) | Compare payments, shop orders and your database, and explain what differs |
| [`kestiro reconcile add`](kestiro_reconcile_add.md) | Say what to compare, and compare it |
| [`kestiro reconcile check`](kestiro_reconcile_check.md) | Check now |
| [`kestiro reconcile list`](kestiro_reconcile_list.md) | List them, with the last result |
| [`kestiro reconcile remove`](kestiro_reconcile_remove.md) | Remove it and close its findings |
| [`kestiro reconcile show`](kestiro_reconcile_show.md) | Show the last result |
| [`kestiro recover`](kestiro_recover.md) | Recovery: undo what an agent changed, keep what people changed |
| [`kestiro recover apply`](kestiro_recover_apply.md) | Apply a recovery in one transaction, after a person approves it |
| [`kestiro recover capture`](kestiro_recover_capture.md) | Start recording a database's change history |
| [`kestiro recover cleanup`](kestiro_recover_cleanup.md) | Remove change history past the undo window now, or show when that last happened |
| [`kestiro recover files`](kestiro_recover_files.md) | Folders whose changes by agents can be undone |
| [`kestiro recover files add`](kestiro_recover_files_add.md) | Record a folder |
| [`kestiro recover files forget`](kestiro_recover_files_forget.md) | Stop recording a folder and remove its history |
| [`kestiro recover files list`](kestiro_recover_files_list.md) | List the recorded folders |
| [`kestiro recover files look`](kestiro_recover_files_look.md) | Look for changes now |
| [`kestiro recover files off`](kestiro_recover_files_off.md) | Record only the folders you add |
| [`kestiro recover files on`](kestiro_recover_files_on.md) | Record every project a hooked agent works in |
| [`kestiro recover files sessions`](kestiro_recover_files_sessions.md) | List agent sessions that changed files |
| [`kestiro recover held`](kestiro_recover_held.md) | Schema changes and truncates: list them and allow a held one once |
| [`kestiro recover held approve`](kestiro_recover_held_approve.md) | Allow one held schema change or truncate to run once |
| [`kestiro recover preview`](kestiro_recover_preview.md) | Show what a recovery would restore, keep and change (writes nothing) |
| [`kestiro recover sessions`](kestiro_recover_sessions.md) | List agent sessions that changed data |
| [`kestiro recover store`](kestiro_recover_store.md) | Change history and recovery for a store, website, Stripe account or object storage |
| [`kestiro recover store add`](kestiro_recover_store_add.md) | Start recording the change history of a store, website, account or storage |
| [`kestiro recover store apply`](kestiro_recover_store_apply.md) | Apply a store recovery after a person approves it |
| [`kestiro recover store list`](kestiro_recover_store_list.md) | List captured stores |
| [`kestiro recover store listen`](kestiro_recover_store_listen.md) | Receive the store's webhooks and take snapshots on a schedule |
| [`kestiro recover store preview`](kestiro_recover_store_preview.md) | Show what a store recovery would restore, keep and change (writes nothing) |
| [`kestiro recover store proxy`](kestiro_recover_store_proxy.md) | Check and record what an agent does through the store's API |
| [`kestiro recover store resume`](kestiro_recover_store_resume.md) | Continue a store recovery that stopped because the store did not answer |
| [`kestiro recover store sessions`](kestiro_recover_store_sessions.md) | List agent sessions that changed the store |
| [`kestiro recover store snapshot`](kestiro_recover_store_snapshot.md) | Read the whole store and record what changed since the last look |
| [`kestiro recover store undo`](kestiro_recover_store_undo.md) | Undo a store recovery |
| [`kestiro recover tasks`](kestiro_recover_tasks.md) | Refunds, charges and reviews a recovery left for you |
| [`kestiro recover tasks done`](kestiro_recover_tasks_done.md) | Mark a task done |
| [`kestiro recover undo`](kestiro_recover_undo.md) | Undo a recovery, returning every row it changed to exactly how it was |
| [`kestiro recover verify`](kestiro_recover_verify.md) | Check that change recording works, or that a recovery still holds |
| [`kestiro recover watch`](kestiro_recover_watch.md) | Keep change history up to date and remove old history on schedule |
| [`kestiro redteam`](kestiro_redteam.md) | Test live models and agents |
| [`kestiro redteam list`](kestiro_redteam_list.md) | List the built-in tests |
| [`kestiro redteam probe`](kestiro_redteam_probe.md) | Run one test (see kestiro redteam list) |
| [`kestiro redteam report`](kestiro_redteam_report.md) | Show a run's report (no run: list past runs) |
| [`kestiro redteam run`](kestiro_redteam_run.md) | Run the attack tests against an endpoint |
| [`kestiro repairs`](kestiro_repairs.md) | Plan, approve and undo repairs of payments, orders and unfinished jobs |
| [`kestiro repairs apply`](kestiro_repairs_apply.md) | Write an approved repair |
| [`kestiro repairs done`](kestiro_repairs_done.md) | Close a step that you did yourself |
| [`kestiro repairs list`](kestiro_repairs_list.md) | List repairs |
| [`kestiro repairs plan`](kestiro_repairs_plan.md) | Choose how to put things right; nothing is written yet |
| [`kestiro repairs show`](kestiro_repairs_show.md) | Show the steps of a repair |
| [`kestiro repairs undo`](kestiro_repairs_undo.md) | Plan to take a repair back |
| [`kestiro report`](kestiro_report.md) | Write a report in md, html, json, sarif, csv, pdf or docx |
| [`kestiro rollout`](kestiro_rollout.md) | Put a new version live in steps, and take it back by itself when it does worse |
| [`kestiro rollout cloud-run`](kestiro_rollout_cloud-run.md) | Put a new revision of a Google Cloud Run service live in steps |
| [`kestiro rollout cloudflare`](kestiro_rollout_cloudflare.md) | Put a new version of a Cloudflare Worker live in steps |
| [`kestiro rollout heroku`](kestiro_rollout_heroku.md) | Release a slug or image on Heroku and watch it |
| [`kestiro rollout kubernetes`](kestiro_rollout_kubernetes.md) | Put a new image of a Kubernetes deployment live |
| [`kestiro rollout lambda`](kestiro_rollout_lambda.md) | Put a new version of an AWS Lambda function live in steps |
| [`kestiro rollout list`](kestiro_rollout_list.md) | List rollouts, newest first |
| [`kestiro rollout netlify`](kestiro_rollout_netlify.md) | Publish a Netlify deploy |
| [`kestiro rollout render`](kestiro_rollout_render.md) | Deploy a commit or image on Render and watch it |
| [`kestiro rollout servers`](kestiro_rollout_servers.md) | Put a new release on your own servers, a part of them at a time |
| [`kestiro rollout show`](kestiro_rollout_show.md) | Show what happened in a rollout |
| [`kestiro rollout undo`](kestiro_rollout_undo.md) | Make the old version live again |
| [`kestiro rollout vercel`](kestiro_rollout_vercel.md) | Put a Vercel deployment live |
| [`kestiro rotate`](kestiro_rotate.md) | Rotate a leaked credential |
| [`kestiro routes`](kestiro_routes.md) | List every route of an application and who can call it |
| [`kestiro runtime`](kestiro_runtime.md) | Watch and block live attacks (runtime monitoring) |
| [`kestiro runtime apps`](kestiro_runtime_apps.md) | Connect apps that have the Kestiro library inside |
| [`kestiro runtime apps add`](kestiro_runtime_apps_add.md) | Connect an app and show the two settings it needs |
| [`kestiro runtime apps mode`](kestiro_runtime_apps_mode.md) | Set the mode of one app |
| [`kestiro runtime apps remove`](kestiro_runtime_apps_remove.md) | Disconnect an app or a log source |
| [`kestiro runtime apps rules`](kestiro_runtime_apps_rules.md) | Give connected apps a newer rule file from Kestiro |
| [`kestiro runtime events`](kestiro_runtime_events.md) | Show recorded attacks and alerts |
| [`kestiro runtime layers`](kestiro_runtime_layers.md) | Show and set how each protection layer behaves |
| [`kestiro runtime layers set`](kestiro_runtime_layers_set.md) | Set what one layer does with an attack, or when Kestiro is away |
| [`kestiro runtime logs`](kestiro_runtime_logs.md) | Find brute force, credential stuffing, scraping and other abuse in logs |
| [`kestiro runtime logs connect`](kestiro_runtime_logs_connect.md) | Create a key for a sender of live logs and traces |
| [`kestiro runtime mode`](kestiro_runtime_mode.md) | Switch between monitor and block, for the app, a route or a kind of attack |
| [`kestiro runtime proxy`](kestiro_runtime_proxy.md) | Run the protecting proxy in front of your app |
| [`kestiro runtime receiver`](kestiro_runtime_receiver.md) | Serve connected apps, and take in live traces and logs |
| [`kestiro runtime rules`](kestiro_runtime_rules.md) | Temporary block rules that stop a known exploit until the fix ships |
| [`kestiro runtime rules add`](kestiro_runtime_rules_add.md) | Add a temporary block rule from a confirmed finding or for a route |
| [`kestiro runtime rules builtin`](kestiro_runtime_rules_builtin.md) | List the built-in detection rules |
| [`kestiro runtime rules list`](kestiro_runtime_rules_list.md) | List temporary block rules |
| [`kestiro runtime rules mode`](kestiro_runtime_rules_mode.md) | Switch a temporary block rule between monitor and block |
| [`kestiro runtime rules remove`](kestiro_runtime_rules_remove.md) | Remove a temporary block rule |
| [`kestiro runtime rules sync`](kestiro_runtime_rules_sync.md) | Add rules for confirmed findings and remove rules whose finding is fixed |
| [`kestiro runtime sdk`](kestiro_runtime_sdk.md) | Show how to add the library that protects an app from inside |
| [`kestiro runtime sensor`](kestiro_runtime_sensor.md) | Watch a Linux host for shells, miners, privilege changes and escapes |
| [`kestiro runtime sensor install`](kestiro_runtime_sensor_install.md) | Install the host sensor as a system service (Linux, root) |
| [`kestiro runtime sensor run`](kestiro_runtime_sensor_run.md) | Run the host sensor in the foreground |
| [`kestiro runtime sensor status`](kestiro_runtime_sensor_status.md) | Check whether the host sensor can run on this machine |
| [`kestiro runtime settings`](kestiro_runtime_settings.md) | Show or change rate limits, body checks and trusted proxies |
| [`kestiro runtime wrong-alarms`](kestiro_runtime_wrong-alarms.md) | Mark wrong alarms, and see when a layer returns to record only |
| [`kestiro runtime wrong-alarms limit`](kestiro_runtime_wrong-alarms_limit.md) | Set how many wrong alarms a layer may have |
| [`kestiro runtime wrong-alarms mark`](kestiro_runtime_wrong-alarms_mark.md) | Mark a record as a wrong alarm |
| [`kestiro runtime wrong-alarms unmark`](kestiro_runtime_wrong-alarms_unmark.md) | Take a mark back |
| [`kestiro sbom`](kestiro_sbom.md) | Generate a software bill of materials and check licenses |
| [`kestiro sbom cbom`](kestiro_sbom_cbom.md) | List the cryptography the project uses as a CycloneDX 1.6 CBOM |
| [`kestiro sbom check`](kestiro_sbom_check.md) | Check dependencies for vulnerabilities, malicious packages and license problems |
| [`kestiro sbom generate`](kestiro_sbom_generate.md) | Write a CycloneDX or SPDX SBOM |
| [`kestiro sbom licenses`](kestiro_sbom_licenses.md) | List dependency licenses and flag ones that do not fit the project |
| [`kestiro scan`](kestiro_scan.md) | Scan code, secrets, dependencies, config and AI tooling |
| [`kestiro scheduled-jobs`](kestiro_scheduled-jobs.md) | Custom agents that run on a schedule, on each pull request or on an event |
| [`kestiro scheduled-jobs create`](kestiro_scheduled-jobs_create.md) | Create a scheduled job for this project (it starts paused) |
| [`kestiro scheduled-jobs delete`](kestiro_scheduled-jobs_delete.md) | Delete a scheduled job (its past runs stay on record) |
| [`kestiro scheduled-jobs list`](kestiro_scheduled-jobs_list.md) | List scheduled jobs |
| [`kestiro scheduled-jobs notes`](kestiro_scheduled-jobs_notes.md) | Show the job's memory: notes from its runs |
| [`kestiro scheduled-jobs pause`](kestiro_scheduled-jobs_pause.md) | Pause a scheduled job and stop its run in progress |
| [`kestiro scheduled-jobs policies`](kestiro_scheduled-jobs_policies.md) | List the Guard policies a job can use |
| [`kestiro scheduled-jobs policies add`](kestiro_scheduled-jobs_policies_add.md) | Check a Guard policy file and let jobs use it |
| [`kestiro scheduled-jobs policies remove`](kestiro_scheduled-jobs_policies_remove.md) | Remove a policy you added (jobs that use it are paused) |
| [`kestiro scheduled-jobs presets`](kestiro_scheduled-jobs_presets.md) | List ready-made jobs |
| [`kestiro scheduled-jobs resume`](kestiro_scheduled-jobs_resume.md) | Let a reviewed job run |
| [`kestiro scheduled-jobs review`](kestiro_scheduled-jobs_review.md) | Record that you reviewed the job as it is now |
| [`kestiro scheduled-jobs run`](kestiro_scheduled-jobs_run.md) | Run a reviewed job once, here and now, and follow it |
| [`kestiro scheduled-jobs runs`](kestiro_scheduled-jobs_runs.md) | List a job's runs, newest first |
| [`kestiro scheduled-jobs serve`](kestiro_scheduled-jobs_serve.md) | Run scheduled jobs and send alerts until you stop it, without the console |
| [`kestiro scheduled-jobs set`](kestiro_scheduled-jobs_set.md) | Change a scheduled job (a change a review covers pauses it) |
| [`kestiro scheduled-jobs show`](kestiro_scheduled-jobs_show.md) | Show a scheduled job and the fingerprint to review |
| [`kestiro schema`](kestiro_schema.md) | Print the JSON Schema of a command's --json output |
| [`kestiro service`](kestiro_service.md) | Keep watching when the console is closed |
| [`kestiro service install`](kestiro_service_install.md) | Install and start the background service for this user |
| [`kestiro service run`](kestiro_service_run.md) | Run the background worker until stopped |
| [`kestiro service status`](kestiro_service_status.md) | Show whether the background service is installed and running |
| [`kestiro service uninstall`](kestiro_service_uninstall.md) | Stop and remove the background service |
| [`kestiro sites`](kestiro_sites.md) | Check WordPress, WooCommerce, Shopify and Stripe accounts |
| [`kestiro sites check`](kestiro_sites_check.md) | Read the sites now and report what is wrong |
| [`kestiro sites list`](kestiro_sites_list.md) | Show each site with its inventory |
| [`kestiro sites record`](kestiro_sites_record.md) | Record changes from now on, so they can be undone |
| [`kestiro skills`](kestiro_skills.md) | Manage the skills Kestiro's agent may load |
| [`kestiro skills add`](kestiro_skills_add.md) | Install a skill from a pinned commit or a folder (it starts turned off) |
| [`kestiro skills browse`](kestiro_skills_browse.md) | List what a signed registry offers |
| [`kestiro skills disable`](kestiro_skills_disable.md) | Turn a skill off |
| [`kestiro skills enable`](kestiro_skills_enable.md) | Turn a skill on |
| [`kestiro skills export`](kestiro_skills_export.md) | Write a skill's folder as a zip file |
| [`kestiro skills install`](kestiro_skills_install.md) | Install a skill or a Guard policy from a signed registry |
| [`kestiro skills list`](kestiro_skills_list.md) | List skills |
| [`kestiro skills registry`](kestiro_skills_registry.md) | Choose the signed registries you trust, or publish one |
| [`kestiro skills registry add`](kestiro_skills_registry_add.md) | Trust a registry and its maintainers' keys |
| [`kestiro skills registry build`](kestiro_skills_registry_build.md) | Write the index of a registry folder (then sign it) |
| [`kestiro skills registry keygen`](kestiro_skills_registry_keygen.md) | Make a maintainer's signing key |
| [`kestiro skills registry list`](kestiro_skills_registry_list.md) | List the registries |
| [`kestiro skills registry remove`](kestiro_skills_registry_remove.md) | Stop trusting a registry (what you installed stays) |
| [`kestiro skills registry sign`](kestiro_skills_registry_sign.md) | Add a maintainer's signature to the index |
| [`kestiro skills remove`](kestiro_skills_remove.md) | Remove an installed skill |
| [`kestiro skills show`](kestiro_skills_show.md) | Show a skill's details and instructions |
| [`kestiro threads`](kestiro_threads.md) | List, show and continue threads |
| [`kestiro threads list`](kestiro_threads_list.md) | List threads, newest first |
| [`kestiro threads replay`](kestiro_threads_replay.md) | Run a thread again from its recording and compare its actions |
| [`kestiro threads resume`](kestiro_threads_resume.md) | Continue a thread with a follow-up message, or retry it after a failure |
| [`kestiro threads show`](kestiro_threads_show.md) | Show one thread: plan, answers, actions and findings |
| [`kestiro threat-model`](kestiro_threat-model.md) | Draft a threat model for review |
| [`kestiro tools`](kestiro_tools.md) | See and set up the external programs deeper analysis can use |
| [`kestiro tools doctor`](kestiro_tools_doctor.md) | Check the external tools and the isolation fuzzing needs |
| [`kestiro tools list`](kestiro_tools_list.md) | List the external tools, whether each was found, its version and licence |
| [`kestiro tools setup`](kestiro_tools_setup.md) | Show how to install a tool, or save where it is installed |
| [`kestiro tripwire`](kestiro_tripwire.md) | Plant and watch tripwires: decoy keys, rows, routes, tools and documents |
| [`kestiro tripwire check`](kestiro_tripwire_check.md) | Look for planted decoy values in a file, paste or log |
| [`kestiro tripwire history`](kestiro_tripwire_history.md) | Show recorded tripwire touches |
| [`kestiro tripwire list`](kestiro_tripwire_list.md) | List planted tripwires |
| [`kestiro tripwire listen`](kestiro_tripwire_listen.md) | Run the listener that tripwires call when touched |
| [`kestiro tripwire plant`](kestiro_tripwire_plant.md) | Plant a tripwire |
| [`kestiro tripwire remove`](kestiro_tripwire_remove.md) | Remove a tripwire and take it out of the file it was planted in |
| [`kestiro ui`](kestiro_ui.md) | Open the local web console |
| [`kestiro undo`](kestiro_undo.md) | Undo what a coding agent did to your files |
| [`kestiro uninstall`](kestiro_uninstall.md) | Remove Kestiro from this computer |
| [`kestiro update`](kestiro_update.md) | Update Kestiro after checking its signature |
| [`kestiro usage-data`](kestiro_usage-data.md) | Choose whether to share anonymous usage data (off by default) |
| [`kestiro usage-data off`](kestiro_usage-data_off.md) | Stop sharing usage data and delete the random id |
| [`kestiro usage-data on`](kestiro_usage-data_on.md) | Share anonymous usage data |
| [`kestiro usage-data show`](kestiro_usage-data_show.md) | Show the setting and exactly what is sent |
| [`kestiro variants`](kestiro_variants.md) | Look for the same flaw elsewhere, starting from a confirmed finding |
| [`kestiro verify`](kestiro_verify.md) | Reproduce a finding in isolation and label it |
| [`kestiro verify check`](kestiro_verify_check.md) | Check that this project's packages install and its tests run |
| [`kestiro verify packages`](kestiro_verify_packages.md) | Show the installed packages Kestiro keeps for proofs |
| [`kestiro verify packages clear`](kestiro_verify_packages_clear.md) | Delete them, so they are installed again next time |
| [`kestiro verify registry`](kestiro_verify_registry.md) | Allow a private package registry for proofs and fixes |
| [`kestiro verify registry add`](kestiro_verify_registry_add.md) | Allow a package registry |
| [`kestiro verify registry list`](kestiro_verify_registry_list.md) | Show the registries you allowed |
| [`kestiro verify registry remove`](kestiro_verify_registry_remove.md) | Stop allowing a registry and forget its token |
| [`kestiro verify settings`](kestiro_verify_settings.md) | Show or change how this project's packages are installed for a proof |
| [`kestiro version`](kestiro_version.md) | Show version, commit and build date |
| [`kestiro watch`](kestiro_watch.md) | Scan continuously on commit or schedule |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Findings at or above --fail-on |
| 2 | Usage error |
| 3 | Refused by a safety rule |
| 4 | Partly done |
| 5 | Internal error |
