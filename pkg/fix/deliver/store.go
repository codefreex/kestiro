// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package deliver takes a finished fix to the people who merge it: it keeps
// the record of every fix, opens the pull request, follows it, merges it when
// the project's own rules allow that, takes it back, and checks the flaw again
// after a deploy. The command line and the console share it.
package deliver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

func init() {
	store.Register("fixes", 1, `
CREATE TABLE IF NOT EXISTS fix_records(
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	finding_uid TEXT NOT NULL,
	status TEXT NOT NULL,
	rev INTEGER NOT NULL DEFAULT 1,
	busy_until TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	doc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS fix_records_project ON fix_records(project_id, created_at);
CREATE INDEX IF NOT EXISTS fix_records_finding ON fix_records(finding_uid);
CREATE TABLE IF NOT EXISTS fix_texts(
	fix_id TEXT NOT NULL,
	candidate INTEGER NOT NULL,
	diff TEXT NOT NULL,
	log TEXT NOT NULL,
	PRIMARY KEY(fix_id, candidate));
CREATE TABLE IF NOT EXISTS fix_events(
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	fix_id TEXT NOT NULL,
	at TEXT NOT NULL,
	actor TEXT NOT NULL,
	kind TEXT NOT NULL,
	text TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS fix_events_fix ON fix_events(fix_id, id);
CREATE TABLE IF NOT EXISTS fix_policies(
	project_id TEXT PRIMARY KEY,
	doc TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	updated_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fix_deploys(
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	finding_uid TEXT NOT NULL,
	at TEXT NOT NULL,
	doc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS fix_deploys_finding ON fix_deploys(finding_uid, at);
CREATE INDEX IF NOT EXISTS fix_deploys_project ON fix_deploys(project_id, at);`)
}

// Status is where a fix is.
type Status string

const (
	StatusMaking  Status = "generating"
	StatusTesting Status = "testing"
	StatusReady   Status = "ready"
	StatusWaiting Status = "waiting_for_approval"
	StatusOpened  Status = "pr_opened"
	StatusMerged  Status = "merged"
	StatusClosed  Status = "closed"
	StatusUndone  Status = "undone"
	StatusFailed  Status = "failed"
	StatusStopped Status = "cancelled"
)

// Running reports whether a fix is still being made.
func (s Status) Running() bool { return s == StatusMaking || s == StatusTesting }

// Label is the customer wording.
func (s Status) Label() string {
	switch s {
	case StatusMaking:
		return "Being written"
	case StatusTesting:
		return "Being tested"
	case StatusReady:
		return "Ready to review"
	case StatusWaiting:
		return "Waiting for approval"
	case StatusOpened:
		return "Proposed"
	case StatusMerged:
		return "Merged"
	case StatusClosed:
		return "Closed without merging"
	case StatusUndone:
		return "Undone"
	case StatusFailed:
		return "No fix"
	case StatusStopped:
		return "Stopped"
	}
	return string(s)
}

// Origins: who asked for a fix.
const (
	OriginPerson   = "person"
	OriginAdvisory = "advisory"
	OriginPackages = "package_watch"
	OriginJob      = "schedule"
	OriginThread   = "thread"
)

// ChangedFile is a file the fix changed, as it was before and after.
type ChangedFile struct {
	Path string `json:"path"`
	// Before and After are false when the file did not exist.
	Before     bool `json:"before"`
	After      bool `json:"after"`
	ExecBefore bool `json:"executable_before,omitempty"`
	ExecAfter  bool `json:"executable_after,omitempty"`
}

// Pull is the proposed change as the code host last showed it.
type Pull struct {
	fix.PRInfo
	State     string           `json:"state"` // open, merged or closed
	Title     string           `json:"title,omitempty"`
	MergeSHA  string           `json:"merge_commit,omitempty"`
	Blocked   string           `json:"blocked,omitempty"`
	Checks    *codehost.Checks `json:"checks,omitempty"`
	CheckedAt time.Time        `json:"checked_at"`
	OpenedAt  time.Time        `json:"opened_at"`
	OpenedBy  string           `json:"opened_by,omitempty"`
}

// Undo is how a fix was taken back.
type Undo struct {
	// Kind is branch_deleted, pull_closed or revert_pull.
	Kind string    `json:"kind"`
	By   string    `json:"by"`
	At   time.Time `json:"at"`
	Text string    `json:"text"`
	Pull *Pull     `json:"pull_request,omitempty"`
}

// Record is one fix from the first step to production.
type Record struct {
	ID           string        `json:"id"`
	ProjectID    string        `json:"project_id"`
	FindingUID   string        `json:"finding_uid"`
	FindingID    string        `json:"finding_id"`
	FindingTitle string        `json:"finding_title"`
	FindingKind  string        `json:"finding_kind,omitempty"`
	Status       Status        `json:"status"`
	Origin       string        `json:"origin"`
	StartedBy    string        `json:"started_by"`
	Error        string        `json:"error,omitempty"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
	Steps        []fix.Step    `json:"steps,omitempty"`
	Result       *fix.Result   `json:"result,omitempty"`
	Files        []ChangedFile `json:"changed_files,omitempty"`
	Title        string        `json:"title,omitempty"`
	Body         string        `json:"body,omitempty"`
	Remote       string        `json:"remote,omitempty"`
	Protected    []string      `json:"protected_branches,omitempty"`
	// Pushed is the commit of a branch that is on the host while the pull
	// request could not be opened.
	Pushed     string      `json:"pushed_commit,omitempty"`
	PushedTo   string      `json:"pushed_branch,omitempty"`
	Pull       *Pull       `json:"pull_request,omitempty"`
	Merge      *Merge      `json:"merge,omitempty"`
	Undo       *Undo       `json:"undo,omitempty"`
	Production *Production `json:"production,omitempty"`
	ApprovalID string      `json:"approval_id,omitempty"`
	// Package is the package and version of an upgrade that a watcher asked for.
	Package string `json:"package,omitempty"`

	rev int64
}

// Winner is the used candidate (nil when there is none).
func (r *Record) Winner() *fix.Candidate {
	if r.Result == nil || r.Result.Winner == 0 {
		return nil
	}
	for _, c := range r.Result.Candidates {
		if c.N == r.Result.Winner {
			return c
		}
	}
	return nil
}

// Text is what one candidate changed and what its tests printed.
type Text struct {
	Candidate int    `json:"candidate"`
	Diff      string `json:"diff"`
	Log       string `json:"log"`
}

// Event is one line of a fix's history.
type Event struct {
	At    time.Time `json:"at"`
	Actor string    `json:"actor"`
	Kind  string    `json:"kind"`
	Text  string    `json:"text"`
}

// Kestiro is the actor of what Kestiro does by itself.
const Kestiro = "kestiro"

// Service keeps the fixes of this computer.
type Service struct {
	DB       *store.DB
	Findings *findings.Store
	// Accounts are the connected code host accounts.
	Accounts codehost.Accounts
	// Open replaces codehost.Open (tests).
	Open func(ctx context.Context, remote string, a codehost.Accounts) (codehost.Host, codehost.Account, error)

	// Approvals, Recorder and Automation gate what Kestiro does by itself.
	// Without them it does nothing by itself.
	Approvals  *approvals.Service
	Recorder   *recorder.Recorder
	Automation func(ctx context.Context) (Levels, error)
	// Stopped says whether Stop agents is on, and why. Nil means that nobody
	// can tell, so nothing is done.
	Stopped func(ctx context.Context) (reason string, on bool)
	// Tell is called for everything worth telling a person.
	Tell func(ctx context.Context, r *Record, e Event)
	// Checked is called with every check after a deploy.
	Checked func(ctx context.Context, c *DeployCheck)
	Now     func() time.Time
	// Beat is how often a running program says that it is still at work (0: 20
	// seconds).
	Beat time.Duration
}

// Levels are the automation settings of this computer.
type Levels struct {
	Config autonomy.Config
	// Env is the level chosen for each environment.
	Env map[string]autonomy.Level
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) open(ctx context.Context, remote string) (codehost.Host, codehost.Account, error) {
	if s.Open != nil {
		return s.Open(ctx, remote, s.Accounts)
	}
	return codehost.Open(ctx, remote, s.Accounts)
}

// notStopped refuses while Stop agents is on.
func (s *Service) notStopped(ctx context.Context) error {
	if s.Stopped == nil {
		return core.Refused("Kestiro cannot tell whether Stop agents is on, so nothing was changed")
	}
	if why, on := s.Stopped(ctx); on {
		return core.Refused("Stop agents is on (%s), so nothing was changed. Let agents work again first", orText(why, "no reason given"))
	}
	return nil
}

const ts = "2006-01-02T15:04:05.000000Z"

// ErrNotFound means that there is no such fix.
var ErrNotFound = errors.New("there is no such fix")

// ErrBusy means that somebody else is changing this fix right now.
var ErrBusy = errors.New("this fix is being changed by somebody else right now; try again in a minute")

// Begin records a fix that starts now.
func (s *Service) Begin(ctx context.Context, f *findings.Finding, origin, by string) (*Record, error) {
	return s.begin(ctx, core.NewID("fix"), f, origin, by, false)
}

// errMaking means that a fix for the same finding is being made already.
var errMaking = errors.New("a fix for this finding is being made already")

// begin saves a new record. With alone, it does so only when no other fix for
// the finding is being made: the database decides, so that two programs that
// ask in the same moment never both start.
func (s *Service) begin(ctx context.Context, id string, f *findings.Finding, origin, by string, alone bool) (*Record, error) {
	now := s.now()
	r := &Record{ID: id, ProjectID: f.ProjectID, FindingUID: f.UID, FindingID: f.ID, FindingTitle: redact.String(f.Title), FindingKind: string(f.Kind),
		Status: StatusMaking, Origin: origin, StartedBy: by, CreatedAt: now, UpdatedAt: now, rev: 1}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO fix_records(id,project_id,finding_uid,status,rev,created_at,updated_at,doc) SELECT ?,?,?,?,1,?,?,?
		WHERE NOT (? AND EXISTS (SELECT 1 FROM fix_records WHERE finding_uid=? AND status IN (?,?)))`,
		r.ID, r.ProjectID, r.FindingUID, string(r.Status), now.Format(ts), now.Format(ts), string(raw),
		alone, r.FindingUID, string(StatusMaking), string(StatusTesting))
	if err != nil {
		return nil, fmt.Errorf("save fix: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return nil, errors.Join(errMaking, err)
	}
	return r, s.event(ctx, r, by, "started", "Started a fix for "+r.FindingID)
}

const recCols = `rev, doc`

func scanRec(row interface{ Scan(...any) error }) (*Record, error) {
	var r Record
	var doc string
	var rev int64
	if err := row.Scan(&rev, &doc); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read fix: %w", err)
	}
	if err := json.Unmarshal([]byte(doc), &r); err != nil {
		return nil, fmt.Errorf("read fix: %w", err)
	}
	r.rev = rev
	return &r, nil
}

// Get finds a fix by its id.
func (s *Service) Get(ctx context.Context, id string) (*Record, error) {
	return scanRec(s.DB.QueryRowContext(ctx, `SELECT `+recCols+` FROM fix_records WHERE id=?`, id))
}

// Find returns the newest fix with this id, or for this finding. A fix of the
// finding in one of the states in except counts only when there is no other: a
// later try that found nothing does not hide the branch of an earlier one.
func (s *Service) Find(ctx context.Context, projectID, ref string, except ...Status) (*Record, error) {
	if r, err := s.Get(ctx, ref); err == nil || !errors.Is(err, ErrNotFound) {
		if err == nil && projectID != "" && r.ProjectID != projectID {
			return nil, ErrNotFound
		}
		return r, err
	}
	f, err := s.Findings.Get(ctx, projectID, ref)
	if err != nil {
		return nil, err
	}
	list, err := s.List(ctx, Filter{FindingUID: f.UID})
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%w for %s; make one with kestiro fix %s", ErrNotFound, f.ID, f.ID)
	}
	for _, r := range list {
		if !slices.Contains(except, r.Status) {
			return r, nil
		}
	}
	return list[0], nil
}

// Filter narrows List.
type Filter struct {
	ProjectID  string
	FindingUID string
	Statuses   []Status
	Limit      int
}

// List returns fixes, newest first.
func (s *Service) List(ctx context.Context, f Filter) ([]*Record, error) {
	q, args := `SELECT `+recCols+` FROM fix_records WHERE 1=1`, []any{}
	if f.ProjectID != "" {
		q, args = q+` AND project_id=?`, append(args, f.ProjectID)
	}
	if f.FindingUID != "" {
		q, args = q+` AND finding_uid=?`, append(args, f.FindingUID)
	}
	if len(f.Statuses) > 0 {
		q += ` AND status IN (?` + strings.Repeat(`,?`, len(f.Statuses)-1) + `)`
		for _, st := range f.Statuses {
			args = append(args, string(st))
		}
	}
	q += ` ORDER BY created_at DESC, rowid DESC`
	if f.Limit > 0 {
		q += fmt.Sprintf(` LIMIT %d`, f.Limit)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list fixes: %w", err)
	}
	defer rows.Close()
	out := []*Record{}
	for rows.Next() {
		r, err := scanRec(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Update changes a fix. When somebody else changed it in the meantime, change
// runs again on the newer one, so it must not do anything outside the record.
func (s *Service) Update(ctx context.Context, id string, change func(*Record) error) (*Record, error) {
	for range 20 {
		r, err := s.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if err := change(r); err != nil {
			return r, err
		}
		now := s.now()
		r.UpdatedAt = now
		raw, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		res, err := s.DB.ExecContext(ctx, `UPDATE fix_records SET status=?, rev=rev+1, updated_at=?, doc=? WHERE id=? AND rev=?`,
			string(r.Status), now.Format(ts), string(raw), id, r.rev)
		if err != nil {
			return nil, fmt.Errorf("save fix: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 1 {
			r.rev++
			return r, nil
		}
	}
	return nil, ErrBusy
}

// held is how long a fix stays reserved when the program that reserved it is
// gone.
const held = 3 * time.Minute

// hold keeps other processes from acting on this fix on the code host at the
// same time, however long that takes. It ends by itself when this process dies.
func (s *Service) hold(ctx context.Context, id string) (free func(), err error) {
	now := s.now()
	until := now.Add(held).Format(ts)
	res, err := s.DB.ExecContext(ctx, `UPDATE fix_records SET busy_until=? WHERE id=? AND busy_until<?`, until, id, now.Format(ts))
	if err != nil {
		return nil, fmt.Errorf("reserve fix: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.Get(ctx, id); err != nil {
			return nil, err
		}
		return nil, ErrBusy
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(s.every())
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				next := s.now().Add(held).Format(ts)
				if res, err := s.DB.ExecContext(ctx, `UPDATE fix_records SET busy_until=? WHERE id=? AND busy_until=?`, next, id, until); err == nil {
					if n, _ := res.RowsAffected(); n > 0 {
						until = next
					}
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
		_, _ = s.DB.ExecContext(context.WithoutCancel(ctx), `UPDATE fix_records SET busy_until='' WHERE id=? AND busy_until=?`, id, until)
	}, nil
}

// every is how often a running program says that it is still at work.
func (s *Service) every() time.Duration {
	if s.Beat > 0 {
		return s.Beat
	}
	return beat
}

// Step saves a step of a running fix, so that a person who opens the page
// later sees everything from the start.
func (s *Service) Step(ctx context.Context, id string, st fix.Step) error {
	_, err := s.Update(ctx, id, func(r *Record) error {
		for i := range r.Steps {
			if r.Steps[i].N == st.N {
				r.Steps[i] = st
				return nil
			}
		}
		r.Steps = append(r.Steps, st)
		if r.Status.Running() && (st.Kind == fix.StepBuild || st.Kind == fix.StepTests || st.Kind == fix.StepFlaw) {
			r.Status = StatusTesting
		}
		return nil
	})
	return err
}

// Finish saves how a run ended.
func (s *Service) Finish(ctx context.Context, id string, root string, protected []string, res *fix.Result, runErr error) (*Record, error) {
	ctx = context.WithoutCancel(ctx) // a stopped run is saved too
	var files []ChangedFile
	var texts []Text
	if res != nil {
		if res.Commit != "" {
			files = changedFiles(ctx, root, res.Base, res.Commit)
		}
		for _, c := range res.Candidates {
			texts = append(texts, Text{c.N, redact.String(c.Diff), redact.String(c.TestLog)})
		}
	}
	for _, t := range texts {
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO fix_texts(fix_id,candidate,diff,log) VALUES(?,?,?,?) ON CONFLICT(fix_id,candidate) DO UPDATE SET diff=excluded.diff, log=excluded.log`,
			id, t.Candidate, t.Diff, t.Log); err != nil {
			return nil, fmt.Errorf("save fix: %w", err)
		}
	}
	now := s.now()
	r, err := s.Update(ctx, id, func(r *Record) error {
		if res != nil {
			if len(res.Steps) > 0 {
				r.Steps = res.Steps
			}
			cp := *res
			cp.Steps, cp.PR = nil, nil
			r.Result, r.Files, r.Body, r.Remote, r.Protected = &cp, files, res.PRBody, res.Remote, protected
			r.Title = fix.PRTitle(&findings.Finding{ID: r.FindingID, Title: r.FindingTitle})
			if res.PR != nil {
				r.Pull = &Pull{PRInfo: *res.PR, State: codehost.PullOpen, Title: r.Title, CheckedAt: now, OpenedAt: now, OpenedBy: r.StartedBy}
			}
		}
		r.Error = ""
		switch {
		case res != nil && res.Outcome == fix.OutcomeReady && r.Pull != nil:
			r.Status = StatusOpened
		case res != nil && res.Outcome == fix.OutcomeReady:
			// The branch is there, even when the pull request could not be opened.
			r.Status = StatusReady
			var p *fix.PushedError
			if errors.As(runErr, &p) {
				r.Pushed, r.PushedTo = p.Commit, p.Branch
			}
		case runErr != nil && (errors.Is(runErr, context.Canceled) || errors.Is(runErr, verify.ErrAgentsStopped)):
			r.Status = StatusStopped
		default:
			r.Status = StatusFailed
		}
		if runErr != nil {
			r.Error = redact.String(runErr.Error())
		} else if r.Status == StatusFailed {
			r.Error = "No candidate passed every check."
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	kind, text := "ready", "A fix for "+r.FindingID+" is ready to review"
	switch r.Status {
	case StatusOpened:
		kind, text = "pr_opened", fmt.Sprintf("Opened %s #%d for %s", r.Pull.Host.Request(), r.Pull.Number, r.FindingID)
	case StatusFailed:
		kind, text = "failed", "No fix for "+r.FindingID+": "+r.Error
	case StatusStopped:
		kind, text = "stopped", "The fix for "+r.FindingID+" was stopped"
	}
	return r, s.event(ctx, r, Kestiro, kind, text)
}

// Texts returns a candidate's changes and test output.
func (s *Service) Texts(ctx context.Context, id string, candidate int) (*Text, error) {
	t := Text{Candidate: candidate}
	err := s.DB.QueryRowContext(ctx, `SELECT diff, log FROM fix_texts WHERE fix_id=? AND candidate=?`, id, candidate).Scan(&t.Diff, &t.Log)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read fix: %w", err)
	}
	return &t, nil
}

// event writes a line of history and tells people.
func (s *Service) event(ctx context.Context, r *Record, actor, kind, text string) error {
	e := Event{At: s.now(), Actor: actor, Kind: kind, Text: redact.String(text)}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO fix_events(fix_id,at,actor,kind,text) VALUES(?,?,?,?,?)`, r.ID, e.At.Format(ts), e.Actor, e.Kind, e.Text); err != nil {
		return fmt.Errorf("save fix history: %w", err)
	}
	if s.Tell != nil {
		s.Tell(ctx, r, e)
	}
	return nil
}

// History returns what happened with a fix, oldest first.
func (s *Service) History(ctx context.Context, id string) ([]Event, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT at,actor,kind,text FROM fix_events WHERE fix_id=? ORDER BY id`, id)
	if err != nil {
		return nil, fmt.Errorf("read fix history: %w", err)
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		var at string
		if err := rows.Scan(&at, &e.Actor, &e.Kind, &e.Text); err != nil {
			return nil, fmt.Errorf("read fix history: %w", err)
		}
		e.At, _ = time.Parse(ts, at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Happened is one history entry of any fix, for a screen that follows them all.
type Happened struct {
	Event
	// Seq orders the entries of this computer.
	Seq   int64  `json:"seq"`
	FixID string `json:"fix_id"`
	// ProjectID is set for a change of the rules, FindingID for a fix.
	ProjectID string `json:"project_id,omitempty"`
	FindingID string `json:"finding_id,omitempty"`
}

// Since lists what happened after an entry, oldest first. LastSeq is the
// newest entry.
func (s *Service) Since(ctx context.Context, seq int64, limit int) ([]Happened, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT e.id, e.fix_id, e.at, e.actor, e.kind, e.text, COALESCE(json_extract(r.doc,'$.finding_id'),''), COALESCE(r.project_id,'')
		FROM fix_events e LEFT JOIN fix_records r ON r.id=e.fix_id WHERE e.id>? ORDER BY e.id LIMIT ?`, seq, limit)
	if err != nil {
		return nil, fmt.Errorf("read fix history: %w", err)
	}
	defer rows.Close()
	var out []Happened
	for rows.Next() {
		var h Happened
		var at string
		if err := rows.Scan(&h.Seq, &h.FixID, &at, &h.Actor, &h.Kind, &h.Text, &h.FindingID, &h.ProjectID); err != nil {
			return nil, fmt.Errorf("read fix history: %w", err)
		}
		h.At, _ = time.Parse(ts, at)
		if p, ok := strings.CutPrefix(h.FixID, policyID("")); ok {
			h.FixID, h.ProjectID = "", p
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// LastSeq is the number of the newest history entry.
func (s *Service) LastSeq(ctx context.Context) (n int64, err error) {
	if err = s.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(id),0) FROM fix_events`).Scan(&n); err != nil {
		return 0, fmt.Errorf("read fix history: %w", err)
	}
	return n, nil
}

// changedFiles lists what the commits changed, with the executable bit.
func changedFiles(ctx context.Context, root, base, commit string) []ChangedFile {
	raw, err := verify.GitBytes(ctx, root, "diff", "--raw", "--no-renames", "--abbrev=40", "-z", base, commit)
	if err != nil {
		return nil
	}
	parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	var out []ChangedFile
	for i := 0; i+1 < len(parts); i += 2 {
		// ":100644 100755 <sha> <sha> M" then the path.
		meta := strings.Fields(strings.TrimPrefix(parts[i], ":"))
		if len(meta) != 5 {
			return nil
		}
		out = append(out, ChangedFile{Path: parts[i+1], Before: meta[0] != "000000", After: meta[1] != "000000",
			ExecBefore: meta[0] == "100755", ExecAfter: meta[1] == "100755"})
	}
	return out
}

func orText(s, other string) string {
	if strings.TrimSpace(s) == "" {
		return other
	}
	return s
}
