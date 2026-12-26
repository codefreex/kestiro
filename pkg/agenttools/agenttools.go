// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package agenttools is the registry of tools Kestiro's own agent (a task,
// package missions) may call.
//
// Each tool declares the automation action it performs (package autonomy).
// The tool itself never decides whether it may run: the mission engine asks
// the automation level, the human gates and the Guard policy first, and only
// then calls Run. Free shell access is not a tool.
//
// Tool output is data. Run returns it as plain text; the engine fences it as
// untrusted before a model sees it, and redacts it before it is stored or
// shown. A tool can never mark a finding verified by itself: only a signed,
// reproduced proof does that (package findings refuses anything else), and
// the tools report the label the findings store holds.
package agenttools

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
)

// Param documents one argument for the model.
type Param struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // string, integer, array
	Description string `json:"description"`
	Required    bool   `json:"required,omitempty"`
}

// Spec describes a tool.
type Spec struct {
	// Name is what the model calls (scan, code_search, ...).
	Name string `json:"name"`
	// Description says what it does, for the model and for people.
	Description string  `json:"description"`
	Params      []Param `json:"params,omitempty"`
	// Action is the automation action the tool performs.
	Action autonomy.Action `json:"action"`
	// Verb is the customer-facing verb phrase for approval cards
	// ("Make a fix for KST-12 on a new local branch").
	Verb string `json:"verb"`
	// Undo says how a person reverses it; empty means nothing to undo.
	Undo string `json:"undo,omitempty"`
	// Extension, when set, is the extension or connector the tool belongs
	// to ("connector:github"). Such a tool is offered only to a thread that
	// has that extension attached; the built-in tools leave it empty.
	Extension string `json:"extension,omitempty"`
	// Makes is what the tool adds that the caps of a run count
	// (MakesPullRequests, MakesRules, MakesRows). Empty adds nothing counted.
	Makes string `json:"makes,omitempty"`
	// KeepsLimits is set by a tool that may do several things in one call. It
	// stays within Call.Left and Call.Level by itself, and at "Ask first" it
	// asks a person before each change, so the engine does not ask once for
	// the whole call. A Guard policy that wants an approval still gets it.
	KeepsLimits bool `json:"keeps_limits,omitempty"`
}

// What a tool can add (Spec.Makes).
const (
	MakesPullRequests = "pull_requests"
	MakesRules        = "rules"
	MakesRows         = "rows"
)

// Made counts what a run added or may still add.
type Made struct {
	// PullRequests counts pull requests and fix branches.
	PullRequests int `json:"pull_requests,omitempty"`
	// Rules counts new protection rules.
	Rules int `json:"rules,omitempty"`
	// Rows counts changed database rows.
	Rows int `json:"rows,omitempty"`
}

// Of returns the count for one kind of Spec.Makes.
func (m Made) Of(kind string) int {
	switch kind {
	case MakesPullRequests:
		return m.PullRequests
	case MakesRules:
		return m.Rules
	case MakesRows:
		return m.Rows
	}
	return 0
}

// Plus adds two counts.
func (m Made) Plus(o Made) Made {
	return Made{PullRequests: m.PullRequests + o.PullRequests, Rules: m.Rules + o.Rules, Rows: m.Rows + o.Rows}
}

// Call is one tool call the engine has allowed.
type Call struct {
	ID        string
	Tool      string
	Args      map[string]any
	MissionID string
	ProjectID string
	// Root is the project folder; Paths limit what may be read inside it.
	Root  string
	Paths []string
	// Level is the most the tool may do on its own in this call.
	Level autonomy.Level
	// Left is what the run may still add. Nil means that no cap was set.
	Left *Made
}

// Citation is a source a result can be cited by.
type Citation struct {
	ID          string `json:"citation_id"`
	Kind        string `json:"kind"` // code, finding, document, tool_output
	Label       string `json:"label"`
	Path        string `json:"path,omitempty"`
	LineStart   int    `json:"line_start,omitempty"`
	LineEnd     int    `json:"line_end,omitempty"`
	SubjectKind string `json:"subject_kind,omitempty"`
	SubjectID   string `json:"subject_id,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	Suspicious  bool   `json:"suspicious,omitempty"`
}

// FindingRef is a finding a tool recorded or changed, with the label the
// findings store holds.
type FindingRef struct {
	ID       string          `json:"id"`
	Title    string          `json:"title"`
	Severity core.Severity   `json:"severity"`
	Label    core.ProofLabel `json:"label"`
	Status   string          `json:"status,omitempty"`
	// Relation says whether this call saved the finding (RelationSaved: it
	// was new in the findings store because of this call) or only looked
	// at or worked on one that was already there (RelationReferenced, also
	// the meaning of an empty value).
	Relation string `json:"relation,omitempty"`
}

// Finding relations (FindingRef.Relation).
const (
	RelationSaved      = "saved"
	RelationReferenced = "referenced"
)

// Result is what a tool returns.
type Result struct {
	// Summary is one line for people ("Found 2 findings").
	Summary string
	// Output is the text the model reads (fenced as untrusted).
	Output    string
	Citations []Citation
	Findings  []FindingRef
	// Made is what the call added. It counts even when the call failed.
	Made Made
}

// Tool is one callable tool.
type Tool interface {
	Spec() Spec
	Run(ctx context.Context, c Call) (Result, error)
}

// ErrBadArgs wraps argument problems; the model is told and may retry.
var ErrBadArgs = errors.New("bad tool arguments")

func badArgs(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadArgs, fmt.Sprintf(format, a...))
}

// Registry holds tools by name.
type Registry struct {
	tools map[string]Tool
}

// NewRegistry builds a registry. A later tool with the same name wins.
func NewRegistry(tools ...Tool) *Registry {
	r := &Registry{tools: map[string]Tool{}}
	for _, t := range tools {
		r.Add(t)
	}
	return r
}

// Add registers a tool.
func (r *Registry) Add(t Tool) {
	if t == nil {
		return
	}
	r.tools[t.Spec().Name] = t
}

// Get returns a tool by name.
func (r *Registry) Get(name string) (Tool, bool) {
	t, ok := r.tools[name]
	return t, ok
}

// Specs lists every tool, by name.
func (r *Registry) Specs() []Spec {
	out := make([]Spec, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t.Spec())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ---------------------------------------------------------------- argument helpers

// Str reads a string argument.
func Str(args map[string]any, name string) string {
	switch v := args[name].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}

// Int reads an integer argument (0 when missing).
func Int(args map[string]any, name string) int {
	switch v := args[name].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		var n int
		_, _ = fmt.Sscanf(v, "%d", &n)
		return n
	}
	return 0
}

// Strs reads a list of strings (a comma list is accepted too).
func Strs(args map[string]any, name string) []string {
	var out []string
	switch v := args[name].(type) {
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case []string:
		out = append(out, v...)
	case string:
		for _, s := range strings.Split(v, ",") {
			if strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}
