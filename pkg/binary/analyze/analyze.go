// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package analyze builds the call graph of a compiled program with an
// external tool (Ghidra headless first, then angr, then rizin), finds the
// risky library functions it calls, and turns each path from an entry point
// or an input-reading function to such a call into a lead.
//
// Leads are never confirmed here. A model may help rank them later, but a
// finding becomes confirmed only when a crash reproduces in the sandbox and
// a signed proof is written (package fuzz).
package analyze

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/binary/triage"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// Function is one function of the exported program.
type Function struct {
	Name     string   `json:"name"`
	Entry    string   `json:"entry,omitempty"`
	External bool     `json:"external"`
	Calls    []string `json:"calls"`
}

// Export is what an analysis tool writes: every function and whom it calls.
type Export struct {
	Tool        string     `json:"tool"`
	ToolVersion string     `json:"tool_version,omitempty"`
	Functions   []Function `json:"functions"`
}

// Backend exports a program's functions with one external tool.
type Backend interface {
	// ID is the toolchain id (ghidra, angr, rizin).
	ID() string
	// Export analyses file and returns its functions and call graph.
	Export(ctx context.Context, tool toolchain.Status, file string) (*Export, error)
}

// Order is the preference when no tool is named.
var Order = []string{"ghidra", "angr", "rizin"}

// SinkUse is one call of a risky function.
type SinkUse struct {
	Sink   string `json:"sink"`
	Caller string `json:"caller"`
	Class  string `json:"class"`
	CWE    string `json:"cwe"`
}

// Lead is a path from where input arrives to a risky call. It is always
// unconfirmed.
type Lead struct {
	Sink       string        `json:"sink"`
	Caller     string        `json:"caller"`
	Class      string        `json:"class"`
	CWE        string        `json:"cwe"`
	Severity   core.Severity `json:"severity"`
	Chain      []string      `json:"call_chain"`
	ReadsInput bool          `json:"reads_input"`
	Title      string        `json:"title"`
	Why        string        `json:"why"`
}

// Result is the analysis of one program.
type Result struct {
	Tool        string    `json:"tool"`
	ToolVersion string    `json:"tool_version,omitempty"`
	Functions   int       `json:"functions"`
	Edges       int       `json:"call_edges"`
	Sinks       []SinkUse `json:"risky_calls"`
	Leads       []Lead    `json:"leads"`
}

// MaxLeads caps the leads one program produces.
const MaxLeads = 200

// maxDepth bounds how far back a call chain is followed.
const maxDepth = 12

// entryNames are functions where outside control starts.
var entryNames = map[string]bool{"main": true, "_main": true, "wmain": true, "WinMain": true, "wWinMain": true, "DllMain": true,
	"LLVMFuzzerTestOneInput": true, "entry": true, "_start": true}

// normalise strips import decorations so names compare across tools.
func normalise(n string) string {
	for _, p := range []string{"sym.imp.", "imp.", "sym.", "__imp_", "j_", "reloc."} {
		n = strings.TrimPrefix(n, p)
	}
	if i := strings.Index(n, "@"); i > 0 {
		n = n[:i]
	}
	return n
}

// Analyze turns an export into risky calls and leads.
func Analyze(ex *Export) *Result {
	res := &Result{Tool: ex.Tool, ToolVersion: ex.ToolVersion, Sinks: []SinkUse{}, Leads: []Lead{}}
	callers := map[string][]string{} // callee -> callers
	calls := map[string][]string{}
	external := map[string]bool{}
	internal := map[string]bool{}
	for _, f := range ex.Functions {
		name := normalise(f.Name)
		if name == "" {
			continue
		}
		if f.External {
			external[name] = true
		} else {
			internal[name] = true
			res.Functions++
		}
		seen := map[string]bool{}
		for _, c := range f.Calls {
			c = normalise(c)
			if c == "" || c == name || seen[c] {
				continue
			}
			seen[c] = true
			calls[name] = append(calls[name], c)
			callers[c] = append(callers[c], name)
			res.Edges++
		}
	}
	// A function reads input when it calls an input source.
	readsInput := map[string]bool{}
	for fn, cs := range calls {
		for _, c := range cs {
			if triage.IsSource(c) && !internal[c] {
				readsInput[fn] = true
			}
		}
	}
	// Risky calls: calls to a sink that is not the program's own function.
	type key struct{ sink, caller string }
	var uses []SinkUse
	for fn, cs := range calls {
		if !internal[fn] {
			continue
		}
		for _, c := range cs {
			if internal[c] && !external[c] {
				continue
			}
			d, ok := triage.IsSink(c)
			if !ok {
				continue
			}
			uses = append(uses, SinkUse{Sink: d.Name, Caller: fn, Class: d.Class, CWE: d.CWE})
		}
	}
	sort.Slice(uses, func(i, j int) bool {
		if uses[i].Sink != uses[j].Sink {
			return uses[i].Sink < uses[j].Sink
		}
		return uses[i].Caller < uses[j].Caller
	})
	res.Sinks = uses
	seenLead := map[key]bool{}
	for _, u := range uses {
		if len(res.Leads) >= MaxLeads {
			break
		}
		k := key{u.Sink, u.Caller}
		if seenLead[k] {
			continue
		}
		seenLead[k] = true
		chain, input := backChain(u.Caller, callers, readsInput, internal)
		if chain == nil {
			continue // not reachable from an entry point or an input
		}
		d, _ := triage.IsSink(u.Sink)
		sev := d.Severity
		if input && sev.Rank() < core.SevHigh.Rank() {
			sev = raise(sev)
		}
		full := append(append([]string{}, chain...), u.Sink)
		l := Lead{Sink: u.Sink, Caller: u.Caller, Class: d.Class, CWE: d.CWE, Severity: sev, Chain: full, ReadsInput: input}
		if input {
			l.Title = fmt.Sprintf("Input can reach %s in %s", u.Sink, u.Caller)
			l.Why = fmt.Sprintf("%s reads outside input and the call path %s ends in %s, which %s.", chain[0], strings.Join(full, " → "), u.Sink, d.Why)
		} else {
			l.Title = fmt.Sprintf("%s is called from %s", u.Sink, u.Caller)
			l.Why = fmt.Sprintf("The path %s ends in %s, which %s.", strings.Join(full, " → "), u.Sink, d.Why)
		}
		res.Leads = append(res.Leads, l)
	}
	sort.SliceStable(res.Leads, func(i, j int) bool {
		a, b := res.Leads[i], res.Leads[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.ReadsInput != b.ReadsInput {
			return a.ReadsInput
		}
		return len(a.Chain) < len(b.Chain)
	})
	return res
}

func raise(s core.Severity) core.Severity {
	switch s {
	case core.SevLow, core.SevInfo:
		return core.SevMedium
	case core.SevMedium:
		return core.SevHigh
	}
	return s
}

// backChain walks callers back from fn, breadth first, and returns the
// shortest chain that starts at a function reading input (preferred) or at
// an entry point, ending at fn. nil when neither is reachable.
func backChain(fn string, callers map[string][]string, readsInput, internal map[string]bool) ([]string, bool) {
	type node struct {
		name string
		path []string // fn first, root last
	}
	queue := []node{{fn, []string{fn}}}
	seen := map[string]bool{fn: true}
	var entryPath []string
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if readsInput[n.name] {
			return reverse(n.path), true
		}
		if entryPath == nil && (entryNames[n.name] || len(callers[n.name]) == 0 && internal[n.name]) {
			entryPath = n.path
		}
		if len(n.path) > maxDepth {
			continue
		}
		cs := append([]string(nil), callers[n.name]...)
		sort.Strings(cs)
		for _, c := range cs {
			if seen[c] || !internal[c] {
				continue
			}
			seen[c] = true
			queue = append(queue, node{c, append(append([]string{}, n.path...), c)})
		}
	}
	if entryPath != nil {
		return reverse(entryPath), false
	}
	return nil, false
}

func reverse(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}

// ParseExport reads an export JSON document.
func ParseExport(b []byte) (*Export, error) {
	var ex Export
	if err := json.Unmarshal(b, &ex); err != nil {
		return nil, fmt.Errorf("read the analysis export: %w", err)
	}
	if len(ex.Functions) == 0 {
		return nil, errors.New("the analysis tool found no functions in this program")
	}
	return &ex, nil
}

// NoToolError says that no analysis tool is installed.
type NoToolError struct {
	Tried []toolchain.Status
}

func (e *NoToolError) Error() string {
	var b strings.Builder
	b.WriteString("deeper analysis needs Ghidra, angr or rizin, and none is installed.")
	for _, s := range e.Tried {
		fmt.Fprintf(&b, " %s: %s", s.Name, s.InstallHint)
	}
	return b.String()
}

// Pick chooses the tool: the named one (which must be usable) or the first
// usable one in Order.
func Pick(ctx context.Context, env toolchain.Env, want string) (toolchain.Status, error) {
	want = strings.ToLower(strings.TrimSpace(want))
	if want != "" && want != "auto" {
		ok := false
		for _, id := range Order {
			if id == want {
				ok = true
			}
		}
		if !ok {
			return toolchain.Status{}, core.Usage("unknown analysis tool %q (use auto, ghidra, angr or rizin)", want)
		}
		return toolchain.Require(ctx, env, want)
	}
	var tried []toolchain.Status
	for _, id := range Order {
		st, err := toolchain.Find(ctx, env, id)
		if err != nil {
			return st, err
		}
		if st.Usable() {
			return st, nil
		}
		tried = append(tried, st)
	}
	return toolchain.Status{}, &NoToolError{Tried: tried}
}
