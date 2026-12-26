// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"bufio"
	"context"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/safegit"
)

// defaultHistoryDepth is how many commits are searched when nothing else is
// asked for.
const defaultHistoryDepth = 500

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// gitHistorySecrets reads added lines from past commits and reports
// credentials that are no longer in the working tree. Each secret value is
// reported once, at the newest commit that added it.
func gitHistorySecrets(rc *runCtx) []Hit {
	depth := rc.opts.HistoryDepth
	if depth <= 0 {
		depth = defaultHistoryDepth
	}
	ctx, cancel := context.WithTimeout(rc.ctx, 5*time.Minute)
	defer cancel()
	// --relative keeps paths relative to the scanned folder (and limits the
	// diff to it) when that folder is inside a larger repository.
	cmd, err := safegit.Command(ctx, rc.root, "log", "-p", "--all", "--no-color",
		"--unified=0", "--relative", "--diff-filter=AM", "-n", strconv.Itoa(depth), "--format=%x00commit %H")
	if err != nil {
		rc.note("Git history was not searched: %v", err)
		return nil
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		rc.note("Git history was not searched: %v", err)
		return nil
	}
	if err := cmd.Start(); err != nil {
		rc.note("Git history was not searched: git is not available or this is not a git repository.")
		return nil
	}
	hits := parseHistory(rc, out)
	if err := cmd.Wait(); err != nil && ctx.Err() == nil && len(hits) == 0 {
		rc.note("Git history was not searched: this folder is not a git repository.")
	}
	if ctx.Err() != nil {
		rc.note("The git history search stopped after 5 minutes; older commits were not checked.")
	}
	return hits
}

func parseHistory(rc *runCtx, r io.Reader) []Hit {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var hits []Hit
	commit, file := "", ""
	line := 0
	// inHeader is true between "diff --git" and the first hunk, the only
	// place a "+++ " line names a file. Elsewhere it is an added line whose
	// text starts with "++ ".
	inHeader := false
	reported := map[string]bool{}
	commits := 0
	// block holds the lines one change added, so that a key written over
	// several lines is found too.
	var block strings.Builder
	first := 0
	flush := func() {
		text := block.String()
		block.Reset()
		if text == "" || file == "" {
			return
		}
		ms := findSecrets(text, !isTestFile(file))
		ms = slices.DeleteFunc(ms, func(m secretMatch) bool { return onlyWords(m.rule, file) })
		if len(ms) == 0 {
			return
		}
		li := newLineIndex(text)
		for _, m := range ms {
			v := text[m.start:m.end]
			h := secretHash(v)
			if reported[h] || rc.seenSecret(h) {
				continue
			}
			reported[h] = true
			hit := historyHit(m, text, li, ms, file, first, commit)
			if isTestFile(file) {
				hits = append(hits, testFileSecrets([]Hit{hit})...)
				continue
			}
			hits = append(hits, hit)
		}
	}
	for sc.Scan() {
		l := sc.Text()
		if !strings.HasPrefix(l, "+") || inHeader {
			flush()
		}
		switch {
		case strings.HasPrefix(l, "\x00commit "):
			commit = strings.TrimPrefix(l, "\x00commit ")
			file, inHeader = "", false
			commits++
		case strings.HasPrefix(l, "diff --git "):
			file, inHeader = "", true
		case inHeader && strings.HasPrefix(l, "+++ "):
			file = strings.TrimPrefix(strings.TrimPrefix(l, "+++ "), "b/")
			if file == "/dev/null" || skipSecretFile(file) {
				file = ""
			}
		case inHeader && !strings.HasPrefix(l, "@@"):
			// other header lines (index, mode, ---)
		case strings.HasPrefix(l, "@@"):
			inHeader = false
			if m := hunkRe.FindStringSubmatch(l); m != nil {
				line, _ = strconv.Atoi(m[1])
			}
		case strings.HasPrefix(l, "+") && file != "":
			if block.Len() == 0 {
				first = line
			}
			block.WriteString(l[1:])
			block.WriteByte('\n')
			line++
			if block.Len() > 4<<20 {
				flush()
			}
		}
	}
	flush()
	limit := defaultHistoryDepth
	if rc.opts != nil && rc.opts.HistoryDepth > 0 {
		limit = rc.opts.HistoryDepth
	}
	if commits >= limit {
		rc.note("Only the newest %d commits were searched for secrets; use --history-depth to go further back.", commits)
	}
	return hits
}

// historyHit describes a secret that a past commit added.
func historyHit(m secretMatch, text string, li lineIndex, all []secretMatch, file string, first int, commit string) Hit {
	ln := li.line(m.start)
	snip := lineText(text, li, ln)
	for _, o := range all {
		if ov := text[o.start:o.end]; !strings.Contains(ov, "\n") {
			snip = maskValue(snip, ov)
		}
	}
	if v := text[m.start:m.end]; strings.Contains(v, "\n") { // a key over several lines: only its header
		snip = strings.SplitN(v, "\n", 2)[0]
	}
	if len(commit) > 12 {
		commit = commit[:12]
	}
	return Hit{Rule: m.rule, File: file, Line: first + ln - 1, Snippet: snip, Severity: m.severity, Label: m.label,
		Title:       "Secret in git history: " + strings.TrimSuffix(m.rule.Title, " in the code"),
		Description: strings.TrimSpace(m.rule.Description + " " + m.note + " It is no longer in the current files but is still in git history (commit " + commit + "), so anyone with a clone can recover it."),
		Remediation: "Revoke the credential at the provider; deleting it from the files is not enough. Rewrite history (for example with git filter-repo) only after revoking it."}
}
