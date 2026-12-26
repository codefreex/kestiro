// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	_ "embed"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// JSONSchema is the JSON Schema (draft 2020-12) of the policy language.
//
//go:embed policy.schema.json
var JSONSchema []byte

// StarterServer is one MCP server found in an agent's config.
type StarterServer struct {
	Name string
	// Transport is "stdio" or "http".
	Transport string
	// Tools, when known, are listed in the policy with their kind.
	Tools []string
}

// StarterOptions shape a new policy.
type StarterOptions struct {
	Agent   string
	Team    string
	Servers []StarterServer
	// Source is shown in the header comment, e.g. the MCP config path.
	Source string
}

// Starter writes a commented starter policy in monitor mode. Monitor mode is
// the safe first step: nothing is blocked, every call is recorded with what
// enforce mode would have done (MON-003). The result always lints clean.
func Starter(o StarterOptions) []byte {
	var b strings.Builder
	b.WriteString("# Kestiro Guard policy.\n")
	if o.Source != "" {
		fmt.Fprintf(&b, "# Created from %s.\n", commentText(o.Source))
	}
	b.WriteString("# Rules are checked top to bottom; the first match decides.\n")
	b.WriteString("# Check it with: kestiro guard policy lint\n")
	b.WriteString("# Enforce it:    set mode: enforce, then kestiro guard policy sign\n")
	b.WriteString("#                (an unsigned policy only watches and records).\n")
	b.WriteString("version: 1\n")
	if o.Agent != "" {
		fmt.Fprintf(&b, "agent: %s\n", yamlString(o.Agent))
	}
	if o.Team != "" {
		fmt.Fprintf(&b, "team: %s\n", yamlString(o.Team))
	}
	b.WriteString("mode: monitor\n")
	b.WriteString("defaults:\n  read: allow\n  write: require_approval\n")
	b.WriteString("limits:\n  usd_per_day: 20\n  calls_per_minute: 60\n  identical_call_repeat: 5\n")
	servers := append([]StarterServer(nil), o.Servers...)
	sort.Slice(servers, func(i, j int) bool { return servers[i].Name < servers[j].Name })
	var tools []string
	for _, s := range servers {
		for _, t := range s.Tools {
			tools = append(tools, s.Name+"."+t)
		}
	}
	if len(servers) > 0 {
		b.WriteString("# Servers found:\n")
		for _, s := range servers {
			tr := s.Transport
			if tr == "" {
				tr = "stdio"
			}
			fmt.Fprintf(&b, "#   %s (%s)\n", commentText(s.Name), commentText(tr))
		}
	}
	if len(tools) > 0 {
		sort.Strings(tools)
		b.WriteString("tools:\n")
		for _, t := range tools {
			fmt.Fprintf(&b, "  %s:\n    kind: %s\n", yamlString(t), GuessKind(t))
		}
	}
	b.WriteString(`rules:
  - id: no-download-and-run
    description: Never run a script straight from the internet.
    when: { command.signal: [pipe_to_shell, eval_download, iex_download, decode_to_shell] }
    then: deny
  - id: no-destructive-commands
    description: Block deleting the whole disk, home folder or system folders.
    when: { command.signal: [delete_root, disk_wipe, fork_bomb, reverse_shell] }
    then: deny
  - id: hold-credential-reads
    description: Ask before reading keys, .env files or browser profiles.
    when: { path.sensitive: true }
    then: { require_approval: { timeout: 15m, on_timeout: deny } }
  - id: no-secrets-out
    description: Never send secrets in a tool call that writes or sends.
    when: { kind: write, dlp.contains: [secrets] }
    then: deny
  - id: hold-bulk-personal-data
    description: Ask before sending many customer records at once.
    when: { dlp.contains: [bulk_pii] }
    then: { require_approval: { timeout: 15m, on_timeout: deny } }
redact: [secrets, card_numbers]
`)
	return []byte(b.String())
}

// yamlString quotes a value when YAML would misread it.
func yamlString(s string) string {
	if s == "" || strings.ContainsAny(s, ":#{}[],&*?|<>=!%@`'\"\n\\") || strings.TrimSpace(s) != s {
		return strconv.Quote(s)
	}
	switch strings.ToLower(s) {
	case "true", "false", "yes", "no", "on", "off", "null", "~":
		return strconv.Quote(s)
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return strconv.Quote(s)
	}
	return s
}

// commentText keeps text from a config file inside one YAML comment line:
// a server name with a line break must never add policy lines.
func commentText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029 || r == 0x85 {
			return ' '
		}
		return r
	}, s)
}
