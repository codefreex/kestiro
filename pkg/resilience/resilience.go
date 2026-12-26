// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package resilience checks that a business can come back after a bad day.
// It looks at backups and restores them into a throwaway database to measure
// how long that really takes, notices the first signs of mass encryption or
// deletion, compares payments with orders and the database, finds agent jobs
// that stopped halfway, and finds data that contradicts itself.
//
// Checks only read. What changes something is a repair: a list of steps that
// a person approves as a whole. Money never moves: refunds and charges are
// tasks for a person.
package resilience

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

const timeFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	store.Register("resilience", 1, `
CREATE TABLE resilience_items(
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	config TEXT NOT NULL,
	every_minutes INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(kind, name)
);
CREATE TABLE resilience_runs(
	id TEXT PRIMARY KEY,
	item_id TEXT NOT NULL,
	what TEXT NOT NULL,
	status TEXT NOT NULL,
	summary TEXT NOT NULL,
	result_sealed TEXT NOT NULL,
	by_whom TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	finished_at TEXT NOT NULL
);
CREATE INDEX resilience_runs_item ON resilience_runs(item_id, what, started_at);
CREATE TABLE resilience_repairs(
	id TEXT PRIMARY KEY,
	item_id TEXT NOT NULL,
	run_id TEXT NOT NULL,
	status TEXT NOT NULL,
	digest TEXT NOT NULL,
	steps_sealed TEXT NOT NULL,
	approved_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX resilience_repairs_item ON resilience_repairs(item_id, created_at);`)
	store.Register("resilience", 2, `
ALTER TABLE resilience_repairs ADD COLUMN approval_id TEXT NOT NULL DEFAULT '';
ALTER TABLE resilience_repairs ADD COLUMN note TEXT NOT NULL DEFAULT '';`)
}

// Kind is a kind of check.
type Kind string

const (
	KindBackup  Kind = "backup"  // are there backups, and do they restore
	KindWatch   Kind = "watch"   // first signs of mass encryption or deletion
	KindCompare Kind = "compare" // payments, orders and database say the same
	KindJobs    Kind = "jobs"    // work that stopped halfway
	KindHealth  Kind = "health"  // data that contradicts itself
)

// Kinds in the order they are shown.
var Kinds = []Kind{KindBackup, KindWatch, KindCompare, KindJobs, KindHealth}

// Label is the name of the kind for people.
func (k Kind) Label() string {
	switch k {
	case KindBackup:
		return "Backup check"
	case KindWatch:
		return "Early warning"
	case KindCompare:
		return "Payment comparison"
	case KindJobs:
		return "Unfinished jobs"
	case KindHealth:
		return "Data health"
	}
	return string(k)
}

// Statuses of a run.
const (
	StatusOK        = "ok"
	StatusAttention = "attention"
	StatusFailed    = "failed" // the check itself could not be done
)

// Errors.
var (
	ErrNotFound = errors.New("there is no such check")
	ErrBusy     = errors.New("this check is already running")
)

// Item is something that is checked.
type Item struct {
	ID     string          `json:"id"`
	Kind   Kind            `json:"kind"`
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config"`
	// EveryMinutes is how often it is checked by itself; 0 is only by hand.
	EveryMinutes int       `json:"every_minutes"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	// Last is the newest run of the check.
	Last *Run `json:"last_run"`
	// Restore is the newest restore test of a backup.
	Restore *Run `json:"last_restore,omitempty"`
}

// Run is one check that was done.
type Run struct {
	ID         string          `json:"id"`
	ItemID     string          `json:"item_id"`
	What       string          `json:"what"` // check, restore, burst
	Status     string          `json:"status"`
	Summary    string          `json:"summary"`
	Result     json.RawMessage `json:"result"`
	By         string          `json:"by"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at"`
}

// Issue is one thing that is wrong. It becomes a finding.
type Issue struct {
	Rule       string        `json:"rule"`
	Title      string        `json:"title"`
	On         string        `json:"on"`
	Why        string        `json:"why"`
	Fix        string        `json:"fix"`
	Severity   core.Severity `json:"severity"`
	CWE        string        `json:"-"`
	Money      bool          `json:"money,omitempty"`
	Finding    string        `json:"finding_id,omitempty"`
	FindingUID string        `json:"finding_uid,omitempty"`
}

// Engine runs the checks.
type Engine struct {
	DB       *store.DB
	Findings *findings.Store // nil: no findings are made
	Home     string
	HTTP     *http.Client
	Now      func() time.Time
	// Databases runs throwaway databases for restore tests.
	Databases Containers
	// Cloud lists the backups a cloud provider keeps for an account that is
	// connected (nil: none).
	Cloud func(ctx context.Context, account, resource string) (CloudBackups, error)
	// Approvals asks a person; Stop stops every agent; Playbook runs a
	// response plan that was approved beforehand and says what it did.
	Approvals *approvals.Service
	Stop      func(ctx context.Context, reason string) error
	Playbook  func(ctx context.Context, name string, b *Burst) (string, error)
	// Isolate takes a computer off the network after a person agreed.
	Isolate func(ctx context.Context, b *Burst, by string) (string, error)
	// Offline leaves out what is somewhere else: storage, shops, clouds.
	Offline bool
	// Progress gets a short line now and then.
	Progress func(string)

	mu      sync.Mutex
	busy    map[string]bool
	watched map[string]*watchState
	looked  map[string]Looked
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) say(format string, a ...any) {
	if e.Progress != nil {
		e.Progress(fmt.Sprintf(format, a...))
	}
}

func (e *Engine) lock(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.busy[id] {
		return false
	}
	if e.busy == nil {
		e.busy = map[string]bool{}
	}
	e.busy[id] = true
	return true
}

func (e *Engine) unlock(id string) {
	e.mu.Lock()
	delete(e.busy, id)
	e.mu.Unlock()
}

// Busy reports whether a check of the item is running.
func (e *Engine) Busy(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.busy[id]
}

func (e *Engine) local(ctx context.Context) (*rewind.Local, error) {
	return rewind.OpenLocal(ctx, e.DB)
}

// config is what an item is about. Check refuses what cannot work.
type config interface {
	check(ctx context.Context, e *Engine) error
}

func parseConfig(k Kind, raw json.RawMessage) (config, error) {
	var c config
	switch k {
	case KindBackup:
		c = &Backup{}
	case KindWatch:
		c = &Watch{}
	case KindCompare:
		c = &Compare{}
	case KindJobs:
		c = &Jobs{}
	case KindHealth:
		c = &Health{}
	default:
		return nil, core.Usage("Kestiro has no check called %q", k)
	}
	if err := json.Unmarshal(raw, c); err != nil {
		return nil, core.Usage("the settings of this check cannot be read: %v", err)
	}
	return c, nil
}

// Save adds a check or changes the one with the same kind and name.
func (e *Engine) Save(ctx context.Context, k Kind, name string, every int, cfg any) (Item, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 || strings.ContainsAny(name, "\r\n/\\") {
		return Item{}, core.Usage("give the check a name of at most 80 characters, without slashes")
	}
	if every < 0 || every > 60*24*31 {
		return Item{}, core.Usage("a check can run at most every minute and at least every 31 days")
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return Item{}, err
	}
	c, err := parseConfig(k, raw)
	if err != nil {
		return Item{}, err
	}
	if err := c.check(ctx, e); err != nil {
		return Item{}, err
	}
	if raw, err = json.Marshal(c); err != nil {
		return Item{}, err
	}
	now := e.now().Format(timeFormat)
	if _, err := e.DB.ExecContext(ctx, `INSERT INTO resilience_items(id, kind, name, config, every_minutes, created_at, updated_at) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(kind, name) DO UPDATE SET config=excluded.config, every_minutes=excluded.every_minutes, updated_at=excluded.updated_at`,
		core.NewID("chk"), string(k), name, string(raw), every, now, now); err != nil {
		return Item{}, fmt.Errorf("save the check: %w", err)
	}
	return e.Item(ctx, k, name)
}

const itemColumns = `SELECT id, kind, name, config, every_minutes, created_at, updated_at FROM resilience_items`

func scanItem(row interface{ Scan(...any) error }) (Item, error) {
	var it Item
	var kind, cfg, c, u string
	if err := row.Scan(&it.ID, &kind, &it.Name, &cfg, &it.EveryMinutes, &c, &u); err != nil {
		return it, err
	}
	it.Kind, it.Config = Kind(kind), json.RawMessage(cfg)
	it.CreatedAt, _ = time.Parse(timeFormat, c)
	it.UpdatedAt, _ = time.Parse(timeFormat, u)
	return it, nil
}

// Item finds a check by its id, or by its kind and name.
func (e *Engine) Item(ctx context.Context, k Kind, ref string) (Item, error) {
	it, err := scanItem(e.DB.QueryRowContext(ctx, itemColumns+` WHERE id = ? OR (name = ? AND (? = '' OR kind = ?)) ORDER BY id = ? DESC LIMIT 1`, ref, ref, string(k), string(k), ref))
	if errors.Is(err, sql.ErrNoRows) {
		return it, ErrNotFound
	}
	if err != nil {
		return it, err
	}
	return it, e.fill(ctx, &it)
}

func (e *Engine) fill(ctx context.Context, it *Item) error {
	what := "check"
	if it.Kind == KindWatch {
		what = "burst"
	}
	runs, err := e.Runs(ctx, it.ID, what, 1)
	if err != nil {
		return err
	}
	if len(runs) > 0 {
		it.Last = &runs[0]
	}
	if it.Kind == KindBackup {
		if runs, err = e.Runs(ctx, it.ID, "restore", 1); err != nil {
			return err
		}
		if len(runs) > 0 {
			it.Restore = &runs[0]
		}
	}
	return nil
}

// Items lists the checks, of one kind or all.
func (e *Engine) Items(ctx context.Context, k Kind) ([]Item, error) {
	rows, err := e.DB.QueryContext(ctx, itemColumns+` WHERE ? = '' OR kind = ? ORDER BY kind, name`, string(k), string(k))
	if err != nil {
		return nil, fmt.Errorf("read the checks: %w", err)
	}
	out := []Item{}
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := e.fill(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Remove deletes a check with its results. Its open findings are closed.
func (e *Engine) Remove(ctx context.Context, id string) error {
	it, err := e.Item(ctx, "", id)
	if err != nil {
		return err
	}
	if err := e.record(ctx, it, []Issue{}, true); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM resilience_runs WHERE item_id = ?`, `DELETE FROM resilience_repairs WHERE item_id = ?`, `DELETE FROM resilience_items WHERE id = ?`} {
		if _, err := e.DB.ExecContext(ctx, q, it.ID); err != nil {
			return fmt.Errorf("remove the check: %w", err)
		}
	}
	return nil
}

// Runs lists the newest runs of an item; what "" is every kind.
func (e *Engine) Runs(ctx context.Context, item, what string, limit int) ([]Run, error) {
	rows, err := e.DB.QueryContext(ctx, `SELECT id, item_id, what, status, summary, result_sealed, by_whom, started_at, finished_at FROM resilience_runs
		WHERE item_id = ? AND (? = '' OR what = ?) ORDER BY started_at DESC, rowid DESC LIMIT ?`, item, what, what, limit)
	if err != nil {
		return nil, fmt.Errorf("read the results: %w", err)
	}
	defer rows.Close()
	l, err := e.local(ctx)
	if err != nil {
		return nil, err
	}
	out := []Run{}
	for rows.Next() {
		var r Run
		var sealed, s, f string
		if err := rows.Scan(&r.ID, &r.ItemID, &r.What, &r.Status, &r.Summary, &sealed, &r.By, &s, &f); err != nil {
			return nil, err
		}
		text, err := l.Unseal(sealed)
		if err != nil {
			return nil, err
		}
		r.Result = json.RawMessage(text)
		r.StartedAt, _ = time.Parse(timeFormat, s)
		r.FinishedAt, _ = time.Parse(timeFormat, f)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (e *Engine) saveRun(ctx context.Context, r *Run, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	sealed, err := l.Seal(string(raw))
	if err != nil {
		return err
	}
	if r.ID == "" {
		r.ID = core.NewID("run")
	}
	r.Result, r.Summary = raw, redact.String(r.Summary)
	if r.FinishedAt.IsZero() {
		r.FinishedAt = e.now()
	}
	if _, err := e.DB.ExecContext(ctx, `INSERT INTO resilience_runs(id, item_id, what, status, summary, result_sealed, by_whom, started_at, finished_at) VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, summary=excluded.summary, result_sealed=excluded.result_sealed, finished_at=excluded.finished_at`,
		r.ID, r.ItemID, r.What, r.Status, r.Summary, sealed, r.By, r.StartedAt.Format(timeFormat), r.FinishedAt.Format(timeFormat)); err != nil {
		return fmt.Errorf("save the result: %w", err)
	}
	_, err = e.DB.ExecContext(ctx, `DELETE FROM resilience_runs WHERE item_id = ? AND what = ? AND id NOT IN (SELECT id FROM resilience_runs WHERE item_id = ? AND what = ? ORDER BY started_at DESC, rowid DESC LIMIT 60)`,
		r.ItemID, r.What, r.ItemID, r.What)
	return err
}

// Check runs a check now.
func (e *Engine) Check(ctx context.Context, ref, by string) (*Run, error) {
	it, err := e.Item(ctx, "", ref)
	if err != nil {
		return nil, err
	}
	if !e.lock(it.ID) {
		return nil, ErrBusy
	}
	defer e.unlock(it.ID)
	c, err := parseConfig(it.Kind, it.Config)
	if err != nil {
		return nil, err
	}
	r := &Run{ItemID: it.ID, What: "check", StartedAt: e.now(), By: by, Status: StatusOK}
	var issues []Issue
	var res any
	switch c := c.(type) {
	case *Backup:
		res, issues, r.Summary, err = e.checkBackup(ctx, it, c)
	case *Compare:
		res, issues, r.Summary, err = e.compare(ctx, it, c)
	case *Jobs:
		res, issues, r.Summary, err = e.jobs(ctx, it, c)
	case *Health:
		res, issues, r.Summary, err = e.health(ctx, it, c)
	case *Watch:
		return nil, core.Usage("an early warning watches by itself; it has nothing to run")
	}
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	if err != nil {
		r.Status, r.Summary = StatusFailed, plain(err)
		if serr := e.saveRun(ctx, r, map[string]any{"error": plain(err)}); serr != nil {
			return nil, serr
		}
		return r, err
	}
	if len(issues) > 0 {
		r.Status = StatusAttention
	}
	if err := e.record(ctx, it, issues, false); err != nil {
		return nil, err
	}
	// The findings are linked from the result.
	for i := range issues {
		switch x := res.(type) {
		case *CompareResult:
			x.Cases[i].Finding, x.Cases[i].FindingUID = issues[i].Finding, issues[i].FindingUID
		case *JobsResult:
			x.Cases[i].Finding, x.Cases[i].FindingUID = issues[i].Finding, issues[i].FindingUID
		case *HealthResult:
			x.Faults[i].Finding, x.Faults[i].FindingUID = issues[i].Finding, issues[i].FindingUID
		}
	}
	return r, e.saveRun(ctx, r, res)
}

// elsewhere reports whether a check needs a service on the internet.
func elsewhere(it Item) bool {
	c, err := parseConfig(it.Kind, it.Config)
	if err != nil {
		return false
	}
	switch c := c.(type) {
	case *Backup:
		return c.Storage != "" || c.Account != "" || c.Holds == HoldsObjects
	case *Watch:
		return c.Storage != ""
	case *Compare:
		return true
	}
	return false
}

// Due reports whether the check should run by itself now.
func (it Item) Due(now time.Time) bool {
	if it.EveryMinutes == 0 || it.Kind == KindWatch {
		return false
	}
	return it.Last == nil || now.Sub(it.Last.StartedAt) >= time.Duration(it.EveryMinutes)*time.Minute
}

// RunDue runs what is due: checks, and restore tests of backups. done is
// told about each run.
func (e *Engine) RunDue(ctx context.Context, done func(Item, *Run, error)) error {
	items, err := e.Items(ctx, "")
	if err != nil {
		return err
	}
	for _, it := range items {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if e.Busy(it.ID) || e.Offline && elsewhere(it) {
			continue
		}
		if it.Due(e.now()) {
			r, err := e.Check(ctx, it.ID, "Kestiro")
			if ctx.Err() == nil && done != nil {
				done(it, r, err)
			}
		}
		if it.Kind == KindBackup && e.restoreDue(it) {
			r, err := e.TestRestore(ctx, it.ID, "Kestiro")
			if ctx.Err() == nil && done != nil {
				done(it, r, err)
			}
		}
	}
	return nil
}

// plain is an error without secrets, for people.
func plain(err error) string {
	m := redact.String(err.Error())
	if len(m) > 400 {
		m = m[:400]
	}
	return m
}

// sentence is an error as a sentence of its own.
func sentence(err error) string {
	m := strings.TrimSuffix(plain(err), ".") + "."
	return strings.ToUpper(m[:1]) + m[1:]
}

// DefaultProject is the project that findings of these checks go to.
const DefaultProject = "Recovery readiness"

// record turns issues into findings, and closes those that are gone.
func (e *Engine) record(ctx context.Context, it Item, issues []Issue, gone bool) error {
	if e.Findings == nil {
		return nil
	}
	return Report{Findings: e.Findings, Home: e.Home, Folder: "readiness", Project: DefaultProject, Prefix: string(it.Kind) + "/" + it.Name, Rules: "resilience/", Title: it.Kind.Label() + " " + it.Name, Gone: gone}.Save(ctx, issues)
}

// Report turns the issues of one check into findings.
type Report struct {
	Findings *findings.Store
	Home     string
	// Folder under Home stands for the project, which is called Project.
	Folder, Project string
	// Prefix is where the findings are: <Prefix>/<on>.
	Prefix string
	// Rules starts the name of each rule.
	Rules string
	Title string
	// Gone is set when the check itself was removed.
	Gone bool
}

// Save adds or updates the findings and closes the ones that are not seen
// any more. It sets the finding of each issue.
func (r Report) Save(ctx context.Context, issues []Issue) error {
	dir := filepath.Join(r.Home, r.Folder)
	if err := mkdir(dir); err != nil {
		return err
	}
	p, err := r.Findings.EnsureProject(ctx, dir, r.Project)
	if err != nil {
		return err
	}
	mine := findings.Filter{ProjectID: p.ID, FilePrefix: r.Prefix + "/", Kinds: []string{"config"}, Sources: []string{"kestiro"}}
	known, err := r.Findings.List(ctx, mine)
	if err != nil {
		return err
	}
	if len(issues) == 0 && len(known) == 0 {
		return nil
	}
	scan, err := r.Findings.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"config"}, Source: "kestiro"})
	if err != nil {
		return err
	}
	var ins []findings.Input
	seen := map[string]int{}
	for _, x := range issues {
		file := r.Prefix + "/" + x.On
		k := r.Rules + x.Rule + "\x00" + file
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = len(ins)
		ins = append(ins, findings.Input{Source: "kestiro", Context: findings.ContextFactors{HandlesMoneyOrPII: x.Money}, Finding: core.Finding{
			Kind: "config", RuleID: r.Rules + x.Rule, CWE: orElse(x.CWE, "CWE-1053"), Title: x.Title + ": " + orElse(x.On, r.Title), Severity: x.Severity, Label: core.LabelLikely,
			Description: x.Why, Remediation: x.Fix, Confidence: 0.9, Location: core.Location{File: file, Snippet: x.Title},
		}})
	}
	res, err := r.Findings.Ingest(ctx, p.ID, scan.ID, ins, findings.IngestOptions{Actor: "kestiro"})
	if err != nil {
		_, _ = r.Findings.FinishScan(context.WithoutCancel(ctx), scan.ID, findings.ScanFinish{Status: findings.ScanFailed, Note: "the findings could not be saved"})
		return err
	}
	uid := map[string]string{}
	if len(issues) > 0 {
		now, err := r.Findings.List(ctx, mine)
		if err != nil {
			return err
		}
		for _, f := range now {
			uid[f.ID] = f.UID
		}
	}
	for i := range issues {
		if n, ok := seen[r.Rules+issues[i].Rule+"\x00"+r.Prefix+"/"+issues[i].On]; ok && n < len(res.IDs) {
			issues[i].Finding, issues[i].FindingUID = res.IDs[n], uid[res.IDs[n]]
		}
	}
	for i := range known {
		f := &known[i]
		if _, still := seen[f.RuleID+"\x00"+f.Location.File]; still || f.Status != core.StatusOpen && f.Status != core.StatusFixing {
			continue
		}
		note := "The newest check does not see this any more."
		if r.Gone {
			note = "The check was removed."
		}
		if _, err := r.Findings.UpdateStatus(ctx, p.ID, f.ID, findings.StatusChange{To: core.StatusFixed, Actor: "kestiro", Reason: note}); err != nil {
			return err
		}
	}
	_, err = r.Findings.FinishScan(ctx, scan.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100, Note: fmt.Sprintf("%s: %d open", r.Title, len(ins))})
	return err
}

func orElse(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
