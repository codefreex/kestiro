// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package memory is Kestiro's fix memory (FIX-013, GAP-107 to GAP-109): a
// per-installation store of fix outcomes, so a flaw class fixed once is
// fixed faster the next time.
//
// Each entry holds the retrieval key (Key), the root cause, the patch
// pattern (a redacted summary of the change, never the raw diff of secret
// values), whether the failing-then-passing regression test passed, and the
// outcome. Only a fix that passed every check (tests, regression test,
// re-check of the flaw, independent review) is stored as a success; other
// runs are stored as failures with the check that stopped them, and are
// never offered as examples.
//
// Retrieval is local and needs no outside service: BM25 over normalized
// terms plus exact-match boosts on CWE, language, sink and rule finds the
// top candidates (10 by default), which are re-ranked by how often reusing
// them led to a fix that passed every check; the best 3 go into the fix
// prompt inside a block marked as reference data, not instructions. An
// entry is retired after 5 reuses that did not lead to a passing fix. An
// optional embedding model can be added through Options.Embedder.
//
// Scope: entries are seen only by the project they were learned in, unless
// the person opts in to sharing across their projects; sharing never
// crosses organizations (an entry is tagged with the organization the CLI
// was signed in to, or none). Repositories can be excluded (benchmark
// repositories always are, BEN-003): nothing is stored for them and a
// lookup for them returns nothing. Freeze gives a read-only view and a
// stable hash for benchmark results.
//
// Tables owned by this package: memory_entries, memory_uses,
// memory_settings, memory_excluded_repos.
package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

const component = "memory"

func init() {
	store.Register(component, 1, schemaV1)
	// The same project can be used for two organizations: each keeps its own
	// entry (GAP-108), and an entry says which prompt it came from.
	store.Register(component, 2, `ALTER TABLE memory_entries ADD COLUMN prompt_sha256 TEXT NOT NULL DEFAULT '';
DROP INDEX memory_entries_finding;
CREATE UNIQUE INDEX memory_entries_finding ON memory_entries(org_id, project_id, finding_fp, outcome) WHERE finding_fp <> '';`)
}

const schemaV1 = `
CREATE TABLE memory_entries(
	id             TEXT PRIMARY KEY,
	org_id         TEXT NOT NULL DEFAULT '',
	project_id     TEXT NOT NULL,
	repo_key       TEXT NOT NULL,
	finding_ref    TEXT NOT NULL DEFAULT '',
	finding_fp     TEXT NOT NULL DEFAULT '',
	cwe            TEXT NOT NULL DEFAULT '',
	language       TEXT NOT NULL DEFAULT '',
	framework      TEXT NOT NULL DEFAULT '',
	source_kind    TEXT NOT NULL DEFAULT '',
	sink_kind      TEXT NOT NULL DEFAULT '',
	rule_id        TEXT NOT NULL DEFAULT '',
	kind           TEXT NOT NULL DEFAULT '',
	summary        TEXT NOT NULL DEFAULT '',
	root_cause     TEXT NOT NULL DEFAULT '',
	approach       TEXT NOT NULL DEFAULT '',
	patch_summary  TEXT NOT NULL DEFAULT '',
	patch_pattern  TEXT NOT NULL DEFAULT '',
	files_changed  INTEGER NOT NULL DEFAULT 0,
	lines_added    INTEGER NOT NULL DEFAULT 0,
	lines_deleted  INTEGER NOT NULL DEFAULT 0,
	test_passed    INTEGER NOT NULL DEFAULT 0,
	outcome        TEXT NOT NULL CHECK (outcome IN ('success','failure')),
	failed_gate    TEXT NOT NULL DEFAULT '',
	fix_model      TEXT NOT NULL DEFAULT '',
	run_id         TEXT NOT NULL DEFAULT '',
	reuse_success  INTEGER NOT NULL DEFAULT 0 CHECK (reuse_success >= 0),
	reuse_failure  INTEGER NOT NULL DEFAULT 0 CHECK (reuse_failure >= 0),
	retired_at     TEXT,
	retired_reason TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL,
	updated_at     TEXT NOT NULL,
	last_used_at   TEXT,
	CHECK (outcome <> 'success' OR failed_gate = '')
);
CREATE INDEX memory_entries_project ON memory_entries(project_id, outcome);
CREATE INDEX memory_entries_org ON memory_entries(org_id, outcome);
CREATE UNIQUE INDEX memory_entries_finding ON memory_entries(project_id, finding_fp, outcome) WHERE finding_fp <> '';
CREATE TABLE memory_uses(
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	entry_id    TEXT NOT NULL REFERENCES memory_entries(id) ON DELETE CASCADE,
	run_id      TEXT NOT NULL,
	project_id  TEXT NOT NULL,
	finding_ref TEXT NOT NULL DEFAULT '',
	outcome     TEXT NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending','success','failure')),
	at          TEXT NOT NULL,
	UNIQUE(entry_id, run_id)
);
CREATE INDEX memory_uses_run ON memory_uses(run_id);
CREATE TABLE memory_settings(
	name       TEXT PRIMARY KEY,
	value      TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE memory_excluded_repos(
	repo_key   TEXT PRIMARY KEY,
	reason     TEXT NOT NULL,
	created_at TEXT NOT NULL
);
`

const timeLayout = "2006-01-02T15:04:05.000000000Z"

func ts(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTS(s string) time.Time {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		t, _ = time.Parse(time.RFC3339Nano, s)
	}
	return t.UTC()
}

func parseNullTS(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTS(ns.String)
	return &t
}

// Errors callers can test with errors.Is.
var (
	// ErrFrozen: the memory is frozen (a benchmark is running); nothing is
	// written.
	ErrFrozen = errors.New("fix memory is frozen while a benchmark runs; nothing was saved")
	// ErrExcluded: the repository is excluded from memory.
	ErrExcluded = errors.New("this repository is excluded from fix memory")
	// ErrOff: fix memory is turned off in the settings.
	ErrOff = errors.New("fix memory is turned off")
	// ErrNotFound: no such entry.
	ErrNotFound = errors.New("no such memory entry")
)

// Embedder turns texts into vectors. It is optional: without one the
// similarity is computed locally. A router-backed embedder can be plugged
// in when an embedding model is configured.
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float64, error)
}

// Options configure a Store.
type Options struct {
	Now      func() time.Time
	Embedder Embedder
}

// Store is the fix memory over the shared SQLite database.
type Store struct {
	db       *store.DB
	now      func() time.Time
	embedder Embedder
	frozen   bool
}

// New wraps an opened database (the schema is applied by store.Open).
func New(db *store.DB, o Options) *Store {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Store{db: db, now: func() time.Time { return now().UTC() }, embedder: o.Embedder}
}

// Frozen reports whether this view refuses writes.
func (s *Store) Frozen() bool { return s.frozen }

// Scope says whose memory a call is about.
type Scope struct {
	OrgID     string `json:"org_id,omitempty"` // "" when the CLI is not signed in to an organization
	ProjectID string `json:"project_id"`
	RepoKey   string `json:"repo_key"`
}

// Outcome of a fix run as stored in memory.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
)

// Entry is one stored fix experience.
type Entry struct {
	ID        string `json:"id"`
	OrgID     string `json:"org_id,omitempty"`
	ProjectID string `json:"project_id"`
	RepoKey   string `json:"repository"`
	// FindingRef is the finding's display ID in its project (KST-12).
	FindingRef         string `json:"finding"`
	FindingFingerprint string `json:"-"`
	Key
	RootCause    string  `json:"root_cause,omitempty"`
	Approach     string  `json:"approach,omitempty"`
	PatchSummary string  `json:"patch_summary,omitempty"`
	PatchPattern string  `json:"patch_pattern,omitempty"`
	FilesChanged int     `json:"files_changed"`
	LinesAdded   int     `json:"lines_added"`
	LinesDeleted int     `json:"lines_deleted"`
	TestPassed   bool    `json:"failing_test_now_passes"`
	Outcome      Outcome `json:"outcome"`
	FailedGate   string  `json:"failed_check,omitempty"`
	FixModel     string  `json:"fix_model,omitempty"`
	// RunID is the fix run it was learned in, and PromptSHA256 the SHA-256 of
	// the prompt the fix was written from.
	RunID         string     `json:"run_id,omitempty"`
	PromptSHA256  string     `json:"prompt_sha256,omitempty"`
	ReuseSuccess  int        `json:"reuse_success"`
	ReuseFailure  int        `json:"reuse_failure"`
	RetiredAt     *time.Time `json:"retired_at,omitempty"`
	RetiredReason string     `json:"retired_reason,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
}

// Retired reports whether the entry is no longer offered.
func (e *Entry) Retired() bool { return e.RetiredAt != nil }

// ReuseRate is the smoothed share of reuses that led to a passing fix:
// (successes + 1) / (reuses + 2), so a new entry starts at one half.
func (e *Entry) ReuseRate() float64 {
	return float64(e.ReuseSuccess+1) / float64(e.ReuseSuccess+e.ReuseFailure+2)
}

// ---------------------------------------------------------------------------
// Settings

// Settings are changed at run time with kestiro memory settings; nothing
// here is fixed in code except the defaults.
type Settings struct {
	Enabled             bool `json:"enabled"`
	ShareAcrossProjects bool `json:"share_across_projects"`
	RetireAfterFailures int  `json:"retire_after_failures"`
	Candidates          int  `json:"candidates"`
	Inject              int  `json:"inject"`
}

// DefaultSettings: on, per project, retire after 5 failed reuses, top 10
// candidates, 3 injected.
var DefaultSettings = Settings{Enabled: true, RetireAfterFailures: 5, Candidates: 10, Inject: 3}

// Validate checks the ranges.
func (st Settings) Validate() error {
	switch {
	case st.RetireAfterFailures < 1 || st.RetireAfterFailures > 1000:
		return core.Usage("retire-after must be between 1 and 1000 failed reuses")
	case st.Candidates < 1 || st.Candidates > 1000:
		return core.Usage("candidates must be between 1 and 1000")
	case st.Inject < 0 || st.Inject > 20:
		return core.Usage("inject must be between 0 and 20")
	case st.Inject > st.Candidates:
		return core.Usage("inject (%d) cannot be more than candidates (%d)", st.Inject, st.Candidates)
	}
	return nil
}

// Settings reads the settings (defaults for anything not set).
func (s *Store) Settings(ctx context.Context) (Settings, error) {
	st := DefaultSettings
	rows, err := s.db.QueryContext(ctx, `SELECT name, value FROM memory_settings`)
	if err != nil {
		return st, fmt.Errorf("read memory settings: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name, v string
		if err := rows.Scan(&name, &v); err != nil {
			return st, fmt.Errorf("read memory settings: %w", err)
		}
		n, _ := strconv.Atoi(v)
		switch name {
		case "enabled":
			st.Enabled = v == "true"
		case "share_across_projects":
			st.ShareAcrossProjects = v == "true"
		case "retire_after_failures":
			st.RetireAfterFailures = n
		case "candidates":
			st.Candidates = n
		case "inject":
			st.Inject = n
		}
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	if st.Validate() != nil {
		// A damaged value falls back to the default for safety.
		d := DefaultSettings
		d.Enabled, d.ShareAcrossProjects = st.Enabled, st.ShareAcrossProjects
		return d, nil
	}
	return st, nil
}

// SetSettings saves the settings.
func (s *Store) SetSettings(ctx context.Context, st Settings) error {
	if s.frozen {
		return ErrFrozen
	}
	if err := st.Validate(); err != nil {
		return err
	}
	now := ts(s.now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for name, v := range map[string]string{"enabled": strconv.FormatBool(st.Enabled), "share_across_projects": strconv.FormatBool(st.ShareAcrossProjects),
		"retire_after_failures": strconv.Itoa(st.RetireAfterFailures), "candidates": strconv.Itoa(st.Candidates), "inject": strconv.Itoa(st.Inject)} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO memory_settings(name, value, updated_at) VALUES(?,?,?)
			ON CONFLICT(name) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, name, v, now); err != nil {
			return fmt.Errorf("save memory settings: %w", err)
		}
	}
	return tx.Commit()
}

// ---------------------------------------------------------------------------
// Excluded repositories (BEN-003)

// ExcludeRepo excludes a repository from memory: nothing is stored for it
// and lookups for it return nothing.
func (s *Store) ExcludeRepo(ctx context.Context, repoKey, reason string) error {
	if s.frozen {
		return ErrFrozen
	}
	repoKey = strings.TrimSpace(repoKey)
	if repoKey == "" {
		return core.Usage("the repository to exclude is empty")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "excluded"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO memory_excluded_repos(repo_key, reason, created_at) VALUES(?,?,?)
		ON CONFLICT(repo_key) DO NOTHING`, repoKey, redact.String(reason), ts(s.now()))
	if err != nil {
		return fmt.Errorf("exclude repository: %w", err)
	}
	return nil
}

// ExcludedRepos lists excluded repositories with their reasons.
func (s *Store) ExcludedRepos(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT repo_key, reason FROM memory_excluded_repos`)
	if err != nil {
		return nil, fmt.Errorf("read excluded repositories: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, r string
		if err := rows.Scan(&k, &r); err != nil {
			return nil, err
		}
		out[k] = r
	}
	return out, rows.Err()
}

func (s *Store) excluded(ctx context.Context, repoKey string) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_excluded_repos WHERE repo_key=?`, repoKey).Scan(&n); err != nil {
		return false, fmt.Errorf("read excluded repositories: %w", err)
	}
	return n > 0, nil
}

// ---------------------------------------------------------------------------
// Recording

// Experience is a fix run to remember.
type Experience struct {
	Scope
	FindingRef         string
	FindingFingerprint string
	Key                Key
	RootCause          string
	Approach           string
	PatchSummary       string
	// Diff is the winning change as a unified diff. Only a redacted
	// summary of it (PatchPattern) is stored.
	Diff         string
	FilesChanged int
	LinesAdded   int
	LinesDeleted int
	TestPassed   bool
	Outcome      Outcome
	FailedGate   string
	FixModel     string
	RunID        string
	PromptSHA256 string
}

// withheld replaces text that reads like instructions to a model: memory
// text is shown to models later, so it must not carry injected commands
// (GAP-108).
const withheld = "[left out: it read like instructions to a model]"

func clean(s string, n int) string {
	s = strings.TrimSpace(redact.String(s))
	if s == "" {
		return ""
	}
	if detect.Injection(s).Over(detect.DefaultInjectionThreshold) {
		return withheld
	}
	return clip(s, n)
}

// Record stores the outcome of a fix run. A success needs every check to
// have passed; the caller decides that (fix only records "success" for a
// run whose winning candidate passed tests, the regression test, the flaw
// re-check and the review). Recording the same finding and outcome again
// updates the entry and keeps its reuse counts.
func (s *Store) Record(ctx context.Context, x Experience) (*Entry, error) {
	if s.frozen {
		return nil, ErrFrozen
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if !st.Enabled {
		return nil, ErrOff
	}
	if x.ProjectID == "" || x.RepoKey == "" {
		return nil, core.Usage("a memory entry needs a project and a repository")
	}
	if x.Outcome != OutcomeSuccess && x.Outcome != OutcomeFailure {
		return nil, core.Usage("unknown outcome %q", x.Outcome)
	}
	if ex, err := s.excluded(ctx, x.RepoKey); err != nil {
		return nil, err
	} else if ex {
		return nil, ErrExcluded
	}
	k := x.Key.normalized()
	gate := ""
	if x.Outcome == OutcomeFailure {
		gate = clip(oneLine(redact.String(x.FailedGate)), 200)
		if gate == "" {
			gate = "unknown"
		}
	}
	pattern := PatchPattern(x.Diff)
	if detect.Injection(pattern).Over(detect.DefaultInjectionThreshold) {
		pattern = withheld
	}
	now := ts(s.now())
	id := core.NewID("mem")
	var existing string
	if x.FindingFingerprint != "" {
		err := s.db.QueryRowContext(ctx, `SELECT id FROM memory_entries WHERE org_id=? AND project_id=? AND finding_fp=? AND outcome=?`,
			x.OrgID, x.ProjectID, x.FindingFingerprint, string(x.Outcome)).Scan(&existing)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("read memory: %w", err)
		}
	}
	args := []any{x.OrgID, x.RepoKey, clip(x.FindingRef, 40), k.CWE, k.Language, k.Framework, k.SourceKind, k.SinkKind, clip(k.RuleID, 200), k.Kind,
		clean(k.Summary, 300), clean(x.RootCause, 1200), clean(x.Approach, 800), clean(x.PatchSummary, 800), pattern,
		max0(x.FilesChanged), max0(x.LinesAdded), max0(x.LinesDeleted), b2i(x.TestPassed && x.Outcome == OutcomeSuccess), gate,
		clip(redact.String(x.FixModel), 200), clip(x.RunID, 80), clip(x.PromptSHA256, 64), now}
	if existing != "" {
		id = existing
		_, err = s.db.ExecContext(ctx, `UPDATE memory_entries SET org_id=?, repo_key=?, finding_ref=?, cwe=?, language=?, framework=?, source_kind=?,
			sink_kind=?, rule_id=?, kind=?, summary=?, root_cause=?, approach=?, patch_summary=?, patch_pattern=?, files_changed=?, lines_added=?,
			lines_deleted=?, test_passed=?, failed_gate=?, fix_model=?, run_id=?, prompt_sha256=?, updated_at=? WHERE id=?`, append(args, id)...)
	} else {
		_, err = s.db.ExecContext(ctx, `INSERT INTO memory_entries(org_id, repo_key, finding_ref, cwe, language, framework, source_kind, sink_kind,
			rule_id, kind, summary, root_cause, approach, patch_summary, patch_pattern, files_changed, lines_added, lines_deleted, test_passed,
			failed_gate, fix_model, run_id, prompt_sha256, updated_at, id, project_id, finding_fp, outcome, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			append(args, id, x.ProjectID, x.FindingFingerprint, string(x.Outcome), now)...)
	}
	if err != nil {
		return nil, fmt.Errorf("save memory: %w", err)
	}
	return s.Get(ctx, id)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func max0(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// PatchPattern summarises a unified diff for memory: one line per changed
// file with its counts, then up to 40 changed lines (each cut to 160
// characters), all passed through the redactor. Raw secret values never
// reach the store.
func PatchPattern(diff string) string {
	if strings.TrimSpace(diff) == "" {
		return ""
	}
	type fileStat struct {
		name       string
		add, del   int
		lines      []string
		binaryNote bool
	}
	var files []*fileStat
	var cur *fileStat
	for _, l := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(l, "diff --git "):
			cur = &fileStat{}
			if i := strings.LastIndex(l, " b/"); i >= 0 {
				cur.name = l[i+3:]
			}
			files = append(files, cur)
		case strings.HasPrefix(l, "+++ ") || strings.HasPrefix(l, "--- ") || strings.HasPrefix(l, "index ") || strings.HasPrefix(l, "@@"):
			if cur != nil && strings.HasPrefix(l, "+++ b/") && cur.name == "" {
				cur.name = strings.TrimPrefix(l, "+++ b/")
			}
		case strings.HasPrefix(l, "Binary files"):
			if cur != nil {
				cur.binaryNote = true
			}
		case strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-"):
			if cur == nil {
				cur = &fileStat{name: "(change)"}
				files = append(files, cur)
			}
			if l[0] == '+' {
				cur.add++
			} else {
				cur.del++
			}
			if body := strings.TrimSpace(l[1:]); body != "" {
				// Redact before cutting: a secret cut in half is no longer
				// recognised, and its first characters would be kept.
				cur.lines = append(cur.lines, l[:1]+" "+clip(redact.String(body), 160))
			}
		}
	}
	var b strings.Builder
	shown := 0
	for _, f := range files {
		fmt.Fprintf(&b, "%s (+%d -%d)\n", f.name, f.add, f.del)
		if f.binaryNote {
			b.WriteString("  (binary file)\n")
		}
		for _, l := range f.lines {
			if shown >= 40 {
				break
			}
			b.WriteString("  " + l + "\n")
			shown++
		}
	}
	return clip(redact.String(strings.TrimRight(b.String(), "\n")), 4000)
}

// ---------------------------------------------------------------------------
// Reading

const entryCols = `id, org_id, project_id, repo_key, finding_ref, finding_fp, cwe, language, framework, source_kind, sink_kind, rule_id, kind,
	summary, root_cause, approach, patch_summary, patch_pattern, files_changed, lines_added, lines_deleted, test_passed, outcome, failed_gate,
	fix_model, run_id, prompt_sha256, reuse_success, reuse_failure, retired_at, retired_reason, created_at, updated_at, last_used_at`

type rowScanner interface{ Scan(dest ...any) error }

func readEntry(r rowScanner) (*Entry, error) {
	var e Entry
	var outcome, created, updated string
	var test int
	var retired, used sql.NullString
	if err := r.Scan(&e.ID, &e.OrgID, &e.ProjectID, &e.RepoKey, &e.FindingRef, &e.FindingFingerprint, &e.CWE, &e.Language, &e.Framework,
		&e.SourceKind, &e.SinkKind, &e.RuleID, &e.Kind, &e.Summary, &e.RootCause, &e.Approach, &e.PatchSummary, &e.PatchPattern,
		&e.FilesChanged, &e.LinesAdded, &e.LinesDeleted, &test, &outcome, &e.FailedGate, &e.FixModel, &e.RunID, &e.PromptSHA256, &e.ReuseSuccess, &e.ReuseFailure,
		&retired, &e.RetiredReason, &created, &updated, &used); err != nil {
		return nil, err
	}
	e.TestPassed = test == 1
	e.Outcome = Outcome(outcome)
	e.RetiredAt = parseNullTS(retired)
	e.CreatedAt, e.UpdatedAt = parseTS(created), parseTS(updated)
	e.LastUsedAt = parseNullTS(used)
	return &e, nil
}

// Get reads one entry.
func (s *Store) Get(ctx context.Context, id string) (*Entry, error) {
	e, err := readEntry(s.db.QueryRowContext(ctx, `SELECT `+entryCols+` FROM memory_entries WHERE id=?`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read memory: %w", err)
	}
	return e, nil
}

// Filter selects entries for List and Export. Empty fields match all.
type Filter struct {
	ProjectID      string
	OrgID          *string
	Outcome        Outcome
	IncludeRetired bool
	Limit          int
}

// List returns entries, newest first.
func (s *Store) List(ctx context.Context, f Filter) ([]Entry, error) {
	q := `SELECT ` + entryCols + ` FROM memory_entries WHERE 1=1`
	var args []any
	if f.ProjectID != "" {
		q += ` AND project_id=?`
		args = append(args, f.ProjectID)
	}
	if f.OrgID != nil {
		q += ` AND org_id=?`
		args = append(args, *f.OrgID)
	}
	if f.Outcome != "" {
		q += ` AND outcome=?`
		args = append(args, string(f.Outcome))
	}
	if !f.IncludeRetired {
		q += ` AND retired_at IS NULL`
	}
	q += ` ORDER BY created_at DESC, id`
	if f.Limit > 0 {
		q += ` LIMIT ` + strconv.Itoa(f.Limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list memory: %w", err)
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		e, err := readEntry(rows)
		if err != nil {
			return nil, fmt.Errorf("read memory: %w", err)
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// Forget deletes one entry (and its use records).
func (s *Store) Forget(ctx context.Context, id string) error {
	if s.frozen {
		return ErrFrozen
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM memory_entries WHERE id=?`, strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("forget memory: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ForgetProject deletes every entry learned in a project.
func (s *Store) ForgetProject(ctx context.Context, projectID string) (int, error) {
	if s.frozen {
		return 0, ErrFrozen
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM memory_entries WHERE project_id=?`, projectID)
	if err != nil {
		return 0, fmt.Errorf("forget memory: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ExportFormat identifies the export document.
const ExportFormat = "https://kestiro.io/fix-memory-export/v1"

// Export writes the selected entries as one JSON document. The text was
// redacted when it was stored, so the export holds no secret values.
func (s *Store) Export(ctx context.Context, w io.Writer, f Filter) (int, error) {
	f.IncludeRetired = true
	list, err := s.List(ctx, f)
	if err != nil {
		return 0, err
	}
	if list == nil {
		list = []Entry{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	err = enc.Encode(map[string]any{"format": ExportFormat, "exported_at": s.now().Format(time.RFC3339), "kestiro_version": core.Version,
		"entries": list})
	return len(list), err
}

// Stats summarise the memory.
type Stats struct {
	Entries       int            `json:"entries"`
	Successes     int            `json:"successes"`
	Failures      int            `json:"failures"`
	Retired       int            `json:"retired"`
	Reused        int            `json:"times_reused"`
	ReuseSuccess  int            `json:"reuses_that_passed"`
	ReuseFailure  int            `json:"reuses_that_failed"`
	ByWeakness    map[string]int `json:"by_weakness"`
	Projects      int            `json:"projects"`
	ExcludedRepos int            `json:"excluded_repositories"`
}

// Stats counts entries (of one project, or all when projectID is empty).
func (s *Store) Stats(ctx context.Context, projectID string) (Stats, error) {
	st := Stats{ByWeakness: map[string]int{}}
	list, err := s.List(ctx, Filter{ProjectID: projectID, IncludeRetired: true})
	if err != nil {
		return st, err
	}
	projects := map[string]bool{}
	for _, e := range list {
		st.Entries++
		projects[e.ProjectID] = true
		if e.Outcome == OutcomeSuccess {
			st.Successes++
		} else {
			st.Failures++
		}
		if e.Retired() {
			st.Retired++
		}
		st.ReuseSuccess += e.ReuseSuccess
		st.ReuseFailure += e.ReuseFailure
		w := e.CWE
		if w == "" {
			w = "other"
		}
		st.ByWeakness[w]++
	}
	st.Reused = st.ReuseSuccess + st.ReuseFailure
	st.Projects = len(projects)
	ex, err := s.ExcludedRepos(ctx)
	if err != nil {
		return st, err
	}
	st.ExcludedRepos = len(ex)
	return st, nil
}
