// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package mcpaudit

import (
	"path"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/guard/detect"
)

// downloadSignals are the checks of Guard for a command that fetches code and
// runs it, or decodes hidden text and runs that.
var downloadSignals = []string{"pipe_to_shell", "eval_download", "iex_download", "decode_to_shell"}

// dataPipeRe is a download that goes to a script as data: "| python3 -m
// json.tool", "| python3 -c ..." or "| node report.js". Guard stops those as
// well; here they are only left out when nothing in the command can run what
// was read.
var (
	dataPipeRe = regexp.MustCompile(`(?i)\|\s*(?:python[0-9.]*|node|perl|ruby|php)\s+(?:-(?:m|c|e|r|ne|pe|p)\s|[\w./\\-]*\w\.\w+\b)`)
	runsTextRe = regexp.MustCompile(`(?i)\b(?:exec|eval|system|spawn|popen)\w*[\s(<$]|subprocess|child_process|/dev/stdin|-m\s+(?:code|pdb)\b`)
)

// downloadRun returns the check that a command line fails, or nil. The
// command is only read, never run.
func downloadRun(cmd string) *detect.Signal {
	if !runsTextRe.MatchString(cmd) {
		cmd = dataPipeRe.ReplaceAllString(cmd, "| cat ")
	}
	r := detect.Command(cmd)
	for _, id := range downloadSignals {
		for i := range r.Signals {
			if r.Signals[i].ID == id {
				return &r.Signals[i]
			}
		}
	}
	return nil
}

var (
	shellRe       = regexp.MustCompile(`(?i)^(?:sh|bash|zsh|dash|ksh|fish|csh|tcsh|pwsh|powershell|cmd)(?:\.exe)?$`)
	interpreterRe = regexp.MustCompile(`(?i)^(?:python[0-9.]*|node|perl|ruby|php|deno|bun)(?:\.exe)?$`)
)

// startCommand is the part of a server's start command that a shell reads:
// everything from the shell on, the code given to an interpreter, or a command
// that is one line of text. The arguments of any other program are its own
// business, so "curl x | sh" among them says nothing.
func startCommand(s agents.Server) string {
	if strings.ContainsAny(s.Command, "|;&`") {
		return strings.Join(append([]string{s.Command}, s.Args...), " ")
	}
	words := append(strings.Fields(s.Command), s.Args...)
	if len(words) > 0 {
		// A path can have spaces: C:\Program Files\PowerShell\7\pwsh.exe.
		if n := baseName(s.Command); shellRe.MatchString(n) || interpreterRe.MatchString(n) {
			words = append([]string{s.Command}, s.Args...)
		}
	}
	for i, w := range words {
		name := baseName(w)
		rest := words[i+1:]
		if shellRe.MatchString(name) {
			return strings.Join(append([]string{name}, rest...), " ")
		}
		if interpreterRe.MatchString(name) {
			for j, a := range rest {
				if a == "-c" || a == "-e" || a == "-r" || a == "--eval" || a == "eval" {
					return strings.Join(rest[j+1:], " ")
				}
				if !strings.HasPrefix(a, "-") {
					break // a script file, and what follows is for it
				}
			}
			if i == 0 {
				return ""
			}
			// Further on it can be the name of an image or a package.
		}
	}
	return ""
}

func baseName(p string) string { return path.Base(strings.ReplaceAll(p, `\`, "/")) }
