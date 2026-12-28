// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// The way from where untrusted input enters to the line of the flaw. The
// scanners report it as ordered lines of text; here it is read into steps,
// stored with the finding, and given an identity that does not change when
// code only moves.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register(component, 4, schemaV4DataFlow)
	store.Register(component, 6, schemaV6Traced)
}

const schemaV4DataFlow = `
ALTER TABLE findings ADD COLUMN data_flow TEXT NOT NULL DEFAULT '';
`

const schemaV6Traced = `
ALTER TABLE findings ADD COLUMN traced INTEGER NOT NULL DEFAULT 0;
`

// Limits on what is stored of one data flow.
const (
	maxFlowSteps    = 64
	maxFlowStepText = 400
)

// FlowStep is one step between the place untrusted input enters and the
// line of the flaw. File and Line are empty when the step has no place in
// the code, such as "The caller sends a request".
type FlowStep struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	// Text says what happens, or names the value or function.
	Text string `json:"text,omitempty"`
}

var (
	stepHead = regexp.MustCompile(`^(\S.*?):([1-9][0-9]{0,8})(?:\s+(.*))?$`)
	stepTail = regexp.MustCompile(`^(.*\S)\s+\(([^()]*(?:\([^()]*\)[^()]*)*):([1-9][0-9]{0,8})\)$`)
)

// ParseFlowStep reads one step of a scanner: "file:line", "file:line name"
// or "what happens (file:line)". Anything else is a step without a place.
func ParseFlowStep(s string) FlowStep {
	s = strings.TrimSpace(CleanText(s, false))
	if m := stepTail.FindStringSubmatch(s); m != nil && looksLikeFile(m[2]) {
		n, _ := strconv.Atoi(m[3])
		return FlowStep{File: m[2], Line: n, Text: m[1]}
	}
	if m := stepHead.FindStringSubmatch(s); m != nil && looksLikeFile(m[1]) {
		n, _ := strconv.Atoi(m[2])
		return FlowStep{File: m[1], Line: n, Text: strings.TrimSpace(m[3])}
	}
	return FlowStep{Text: s}
}

// looksLikeFile tells a file from other text in front of a number, such as
// an address ("http://host:80") or a sentence.
func looksLikeFile(s string) bool {
	if s == "" || strings.Contains(s, "://") || strings.ContainsAny(s, "\"<>|*?") {
		return false
	}
	base := s
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		return i+1 < len(s)
	}
	return !strings.Contains(base, ": ") && (strings.Contains(base, ".") || !strings.Contains(base, " "))
}

// String writes the step the way ParseFlowStep reads it.
func (f FlowStep) String() string {
	switch {
	case f.File == "" || f.Line <= 0:
		return f.Text
	case f.Text == "":
		return f.File + ":" + strconv.Itoa(f.Line)
	case strings.Contains(f.Text, " "):
		return fmt.Sprintf("%s (%s:%d)", f.Text, f.File, f.Line)
	}
	return fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Text)
}

// Where is "file:line", or empty when the step has no place in the code.
func (f FlowStep) Where() string {
	if f.File == "" || f.Line <= 0 {
		return ""
	}
	return f.File + ":" + strconv.Itoa(f.Line)
}

// cleanFlow reads the reported steps, with paths relative to the project,
// secrets masked and a limit on their number and length. When there are too
// many, the first ones and the last one stay: where the input enters and
// where it ends matter most.
func cleanFlow(root string, steps []string) []FlowStep {
	var out []FlowStep
	for _, s := range steps {
		f := ParseFlowStep(s)
		if f.Text == "" && f.File == "" {
			continue
		}
		f.File = NormalizePath(root, f.File)
		f.Text = redact.String(f.Text)
		if utf8.RuneCountInString(f.Text) > maxFlowStepText {
			f.Text = string([]rune(f.Text)[:maxFlowStepText]) + "…"
		}
		out = append(out, f)
	}
	if len(out) > maxFlowSteps {
		out = append(out[:maxFlowSteps-1:maxFlowSteps-1], out[len(out)-1])
	}
	return out
}

// flowIdentity hashes the steps by what stands on their lines instead of
// by line number, so a finding keeps its identity when code above it is
// added or removed (DET-021). A line that cannot be read counts by number.
func flowIdentity(src *sourceLines, steps []FlowStep) string {
	if len(steps) == 0 {
		return ""
	}
	parts := []string{"flow-v2"}
	for _, f := range steps {
		at := ""
		if f.File != "" {
			if at = normalizeLine(src.line(f.File, f.Line)); at == "" {
				at = "l:" + strconv.Itoa(f.Line)
			} else {
				at = "t:" + at
			}
		}
		parts = append(parts, f.File, at, f.Text)
	}
	return hashParts(parts...)[:32]
}

// Trace is the way the input travels, for people to read. It is empty when
// the scanner only knows the line of the flaw itself.
func (f *Finding) Trace() []FlowStep {
	if len(f.DataFlow) == 1 && f.DataFlow[0].Text == "" {
		return nil
	}
	return f.DataFlow
}

func encodeFlow(steps []FlowStep) string {
	if len(steps) == 0 {
		return ""
	}
	b, err := json.Marshal(steps)
	if err != nil {
		return ""
	}
	return string(b)
}

func decodeFlow(s string) []FlowStep {
	if s == "" {
		return nil
	}
	var out []FlowStep
	if json.Unmarshal([]byte(s), &out) != nil {
		return nil
	}
	return out
}

// FlowLines writes the steps as text, one per step, the way scanners report
// them.
func FlowLines(steps []FlowStep) []string {
	out := make([]string, 0, len(steps))
	for _, f := range steps {
		out = append(out, f.String())
	}
	return out
}
