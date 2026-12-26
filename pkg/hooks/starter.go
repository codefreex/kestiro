// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Tool names the hooks give coding-agent actions, so one policy covers
// every agent.
const (
	ToolShell      = "shell"
	ToolFileRead   = "file.read"
	ToolFileWrite  = "file.write"
	ToolFileSearch = "file.search"
	ToolWebFetch   = "web.fetch"
	ToolWebSearch  = "web.search"
)

// DefaultDeleteThreshold is how many files one command may delete before it
// is held for approval.
const DefaultDeleteThreshold = 50

// DefaultProtectedBranches are branches agents may not push to.
var DefaultProtectedBranches = []string{"main", "master", "trunk", "production", "prod", "release", "release/*"}

// StarterSource names the built-in coding-agent layer in decisions.
const StarterSource = "coding-agent starter"

// StarterPolicy writes the coding-agent starter policy (08 A7): block
// piping downloads into a shell and destructive commands, hold reads of
// credential files (.env, ~/.ssh, ~/.aws, browser profiles, keychains),
// block pushes to protected branches, hold mass deletes, block secrets sent
// out over the network, and protect Kestiro's own settings. Everyday
// coding (editing files, running tests and builds) is allowed.
//
// The facts under args.kestiro.* are added by the hook (see Action.Call):
// network, protected_push, delete_count, guard_tamper and hook_config.
func StarterPolicy(mode policy.Mode, deleteThreshold int) []byte {
	if deleteThreshold <= 0 {
		deleteThreshold = DefaultDeleteThreshold
	}
	if mode != policy.Enforce {
		mode = policy.Monitor
	}
	var b strings.Builder
	b.WriteString(`# Kestiro Guard: starter policy for coding agents (built in).
# Rules are checked top to bottom; the first match decides.
version: 1
team: coding-agents
mode: ` + string(mode) + `
defaults:
  read: allow
  write: allow
tools:
  shell: { kind: write }
  file.read: { kind: read }
  file.write: { kind: write }
  file.search: { kind: read }
  web.fetch: { kind: read }
  web.search: { kind: read }
rules:
  - id: no-download-and-run
    description: Never run a script straight from the internet.
    when: { command.signal: [pipe_to_shell, eval_download, iex_download, decode_to_shell] }
    then: { deny: "Kestiro blocked running a script straight from the internet. Download it, read it, then run it yourself if it is safe." }
  - id: no-destructive-commands
    description: Block wiping disks, deleting system folders, reverse shells and credential dumps.
    when: { command.signal: [delete_root, disk_wipe, fork_bomb, reverse_shell, credential_dump, env_exfil] }
    then: { deny: "Kestiro blocked a destructive command." }
  - id: no-push-to-protected-branch
    description: Agents open pull requests; they never push to protected branches.
    when: { any: [ { command.signal: [force_push_protected] }, { args.kestiro.protected_push: true } ] }
    then: { deny: "Kestiro blocked a push to a protected branch. Push to a new branch and open a pull request instead." }
  - id: protect-kestiro
    description: Agents may not turn off, pause or change Guard.
    when: { args.kestiro.guard_tamper: true }
    then: { deny: "Kestiro blocked an attempt to change or switch off Guard. Only a person can do that, from their own terminal." }
  - id: no-secrets-out
    description: Never send secrets to another machine.
    when: { args.kestiro.network: true, dlp.contains: [secrets] }
    then: { deny: "Kestiro blocked sending a secret over the network." }
  - id: hold-credential-files
    description: Ask before reading or changing keys, .env files, cloud credentials, browser profiles or keychains.
    when: { path.sensitive: true }
    then: { require_approval: { timeout: 15m, on_timeout: deny, message: "Reading or changing a credential file needs approval." } }
  - id: hold-agent-settings
    description: Ask before an agent changes its own settings or hooks.
    when: { args.kestiro.hook_config: true }
    then: { require_approval: { timeout: 15m, on_timeout: deny, message: "Changing an agent's settings or hooks needs approval." } }
  - id: hold-mass-delete
    description: Ask before deleting many files at once.
    when: { args.kestiro.delete_count_gte: ` + fmt.Sprint(deleteThreshold) + ` }
    then: { require_approval: { timeout: 15m, on_timeout: deny, message: "Deleting this many files at once needs approval." } }
  - id: hold-security-changes
    description: Ask before turning off a firewall, antivirus or audit log.
    when: { command.signal: [disable_security, chmod_root] }
    then: { require_approval: { timeout: 15m, on_timeout: deny } }
  - id: everyday-coding
    description: Editing files and running local commands is normal work.
    when: { tool_in: [shell, file.write] }
    then: allow
redact: [secrets, card_numbers]
`)
	return []byte(b.String())
}

// CompileStarter compiles the built-in layer. It is part of the program,
// not a file on disk, so it needs no signature; its mode comes from
// `kestiro guard hooks mode`.
func CompileStarter(mode policy.Mode, deleteThreshold int) (*policy.Compiled, error) {
	raw := StarterPolicy(mode, deleteThreshold)
	p, err := policy.Parse(raw)
	if err != nil {
		return nil, err
	}
	c, err := policy.Compile(p, raw, StarterSource)
	if err != nil {
		return nil, err
	}
	c.Signature = policy.SignatureStatus{Valid: true, KeyID: "built-in"}
	return c, nil
}
