// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package binary looks at compiled programs: triage (format, architecture,
// mitigations, risky imports; pure Go) and deeper analysis (call graph and
// paths from input to risky calls, with Ghidra, angr or rizin as separate
// processes). Analysis results are leads, never confirmed findings.
package binary

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/binary/analyze"
	"github.com/codefreex/kestiro/pkg/binary/triage"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// Depth of an analysis.
const (
	DepthTriage  = "triage"
	DepthAnalyze = "analyze"
)

// Options tune Run.
type Options struct {
	Env toolchain.Env
	// Tool is auto, ghidra, angr or rizin.
	Tool string
	// Backends replaces the tool backends (tests).
	Backends map[string]analyze.Backend
}

// Outcome is what Run found.
type Outcome struct {
	Triage *triage.Report   `json:"triage"`
	Result *analyze.Result  `json:"analysis,omitempty"`
	Tool   toolchain.Status `json:"tool,omitempty"`
	// Missing is set when deeper analysis was asked for but no tool is
	// installed; triage still ran.
	Missing error `json:"-"`
}

// Run triages file and, at depth analyze, analyses it with an external tool.
func Run(ctx context.Context, file, depth string, o Options) (*Outcome, error) {
	if depth != DepthTriage && depth != DepthAnalyze {
		return nil, core.Usage("depth must be triage or analyze")
	}
	rep, err := triage.File(file)
	if err != nil {
		if errors.Is(err, triage.ErrNotBinary) {
			return nil, core.Usage("%s is %v", file, err)
		}
		return nil, err
	}
	out := &Outcome{Triage: rep}
	if depth == DepthTriage {
		return out, nil
	}
	st, err := analyze.Pick(ctx, o.Env, o.Tool)
	if err != nil {
		var nt *analyze.NoToolError
		var me *toolchain.MissingError
		if errors.As(err, &nt) || errors.As(err, &me) {
			out.Missing = err
			return out, nil
		}
		return nil, err
	}
	backends := o.Backends
	if backends == nil {
		backends = analyze.Backends(nil)
	}
	be, ok := backends[st.ID]
	if !ok {
		return nil, fmt.Errorf("no backend for %s", st.ID)
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		return nil, err
	}
	ex, err := be.Export(ctx, st, abs)
	if err != nil {
		return nil, err
	}
	out.Tool = st
	out.Result = analyze.Analyze(ex)
	return out, nil
}

// LeadInputs turns analysis leads into findings for the program at rel
// (relative to the project root). They are leads: the line is 0 because a
// compiled program has no source lines.
func LeadInputs(rel string, o *Outcome) []findings.Input {
	if o == nil || o.Result == nil {
		return nil
	}
	name := filepath.Base(rel)
	var out []findings.Input
	for _, l := range o.Result.Leads {
		conf := 0.25
		if l.ReadsInput {
			conf = 0.4
		}
		out = append(out, findings.Input{
			Finding: core.Finding{
				Kind: "code", RuleID: "binary-path/" + strings.ToLower(l.Sink), CWE: l.CWE,
				Title:       l.Title + " (" + name + ")",
				Description: l.Why + "\n\nFound by static analysis of the compiled program with " + o.Result.Tool + ". It is unconfirmed until a crash reproduces in an isolated run (kestiro fuzz run).",
				Severity:    l.Severity, Label: core.LabelLead, Status: core.StatusOpen, Confidence: conf,
				Location:    core.Location{File: rel, Snippet: strings.Join(l.Chain, " → ")},
				Remediation: "Check the length of the data before it reaches " + l.Sink + ", or replace it with a bounded function.",
			},
			DataFlow: l.Chain,
			Source:   "kestiro binary analyze (" + o.Result.Tool + ")",
		})
	}
	return out
}

// ---------------------------------------------------------------- store

func init() {
	store.Register("binary", 1, `
CREATE TABLE binary_analyses(
	id         TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	created_at TEXT NOT NULL,
	doc        TEXT NOT NULL
);
CREATE INDEX binary_analyses_project ON binary_analyses(project_id, created_at);
`)
}

// FindingRef names a finding an analysis produced.
type FindingRef struct {
	UID   string `json:"uid"`
	ID    string `json:"id"`
	Title string `json:"title"`
}

// Analysis is a stored analysis.
type Analysis struct {
	ID         string          `json:"id"`
	ProjectID  string          `json:"project_id"`
	Path       string          `json:"path"`
	Depth      string          `json:"depth"`
	Status     string          `json:"status"` // queued, running, done, failed
	Tool       string          `json:"tool,omitempty"`
	Triage     *triage.Report  `json:"triage,omitempty"`
	Result     *analyze.Result `json:"analysis,omitempty"`
	Findings   []FindingRef    `json:"findings"`
	Notes      []string        `json:"notes,omitempty"`
	Error      string          `json:"error,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
}

// Store keeps analyses in the local database.
type Store struct{ db *store.DB }

// NewStore opens the analysis store.
func NewStore(db *store.DB) *Store { return &Store{db: db} }

// ErrNotFound is returned for an unknown analysis.
var ErrNotFound = errors.New("no such binary analysis")

// Put saves an analysis.
func (s *Store) Put(ctx context.Context, a *Analysis) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO binary_analyses(id,project_id,created_at,doc) VALUES(?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET doc=excluded.doc`, a.ID, a.ProjectID, a.CreatedAt.UTC().Format(time.RFC3339Nano), string(b))
	if err != nil {
		return fmt.Errorf("save binary analysis: %w", err)
	}
	return nil
}

// Get reads one analysis.
func (s *Store) Get(ctx context.Context, id string) (*Analysis, error) {
	var doc string
	err := s.db.QueryRowContext(ctx, `SELECT doc FROM binary_analyses WHERE id=?`, id).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var a Analysis
	if err := json.Unmarshal([]byte(doc), &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// List returns analyses newest first; projectID "" lists all.
func (s *Store) List(ctx context.Context, projectID string) ([]Analysis, error) {
	q, args := `SELECT doc FROM binary_analyses ORDER BY created_at DESC, id DESC`, []any{}
	if projectID != "" {
		q, args = `SELECT doc FROM binary_analyses WHERE project_id=? ORDER BY created_at DESC, id DESC`, []any{projectID}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Analysis{}
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		var a Analysis
		if json.Unmarshal([]byte(doc), &a) == nil {
			out = append(out, a)
		}
	}
	return out, rows.Err()
}

// FailUnfinished marks analyses a stopped process left running.
func (s *Store) FailUnfinished(ctx context.Context) error {
	all, err := s.List(ctx, "")
	if err != nil {
		return err
	}
	for i := range all {
		if all[i].Status == "queued" || all[i].Status == "running" {
			all[i].Status, all[i].Error = "failed", "Kestiro stopped before this analysis finished."
			if err := s.Put(ctx, &all[i]); err != nil {
				return err
			}
		}
	}
	return nil
}
