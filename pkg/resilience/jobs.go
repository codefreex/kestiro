// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// Jobs finds work that stopped halfway: rows of a database where some steps
// of a job are done and the next is not, or agent sessions that ended in the
// middle of their changes.
type Jobs struct {
	// Agents looks at the recorded agent sessions; the rest is then empty.
	Agents bool `json:"agents"`
	// Place is a recorded database and Table where one row is one job.
	Place string `json:"place"`
	Table string `json:"table"`
	Key   string `json:"key"`
	// Moved is the column with the time a job last moved.
	Moved string `json:"moved"`
	// Only leaves out rows that are not such a job (a condition).
	Only string `json:"only"`
	// StuckMinutes is how long a job may stand still (60).
	StuckMinutes int       `json:"stuck_minutes"`
	Steps        []JobStep `json:"steps"`
	// Back is what takes a job back altogether.
	Back Way `json:"back"`
	// Days is how far back it looks (30).
	Days int `json:"days"`
}

// JobStep is one step of a job.
type JobStep struct {
	Name string `json:"name"`
	// Done is a condition on the row (named t) that is true when the step is
	// done, for example EXISTS (SELECT 1 FROM shipments s WHERE s.order_id = t.id).
	Done string `json:"done"`
	// Way completes the step.
	Way
}

// Way is how to complete or take back work: values that Kestiro writes to
// the row, or a task for a person.
type Way struct {
	Set  map[string]string `json:"set,omitempty"`
	Task string            `json:"task,omitempty"`
}

// JobsResult is what a check of unfinished jobs saw.
type JobsResult struct {
	Looked   int            `json:"looked"`
	Finished int            `json:"finished"`
	Steps    map[string]int `json:"stopped_after"`
	Cases    []Case         `json:"cases"`
	Notes    []string       `json:"notes"`
}

func (j *Jobs) check(ctx context.Context, e *Engine) error {
	if j.StuckMinutes == 0 {
		j.StuckMinutes = 60
	}
	if j.Days == 0 {
		j.Days = 30
	}
	if j.StuckMinutes < 1 || j.Days < 1 || j.Days > 730 {
		return core.Usage("a job counts as stopped after at least a minute; Kestiro looks 1 to 730 days back")
	}
	if j.Agents {
		if j.Place != "" || len(j.Steps) > 0 {
			return core.Usage("a check of agent sessions has no database and no steps")
		}
		return nil
	}
	if len(j.Steps) < 2 || len(j.Steps) > 20 {
		return core.Usage("a job has 2 to 20 steps")
	}
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	src, err := l.Source(ctx, j.Place)
	if err != nil {
		return core.Usage("no recorded database is named %q; add it with kestiro recover capture", j.Place)
	}
	r, err := openReader(ctx, src)
	if err != nil {
		return core.Usage("%s", plain(err))
	}
	defer r.close()
	if err := r.shape(ctx); err != nil {
		return err
	}
	t := r.table(j.Table)
	if t == nil {
		return core.Usage("the database has no table %q", j.Table)
	}
	j.Table = t.full()
	if j.Key == "" {
		j.Key = first(t.PK)
	}
	if j.Moved == "" {
		j.Moved = named(t, []string{"updated_at", "modified_at", "created_at"})
	}
	if t.col(j.Key) == nil || j.Moved == "" || t.col(j.Moved) == nil {
		return core.Usage("name the key of %s and the column with the time a job last moved", j.Table)
	}
	if j.Only != "" {
		if err := condition(j.Only); err != nil {
			return core.Usage("the condition for the rows: %v", err)
		}
	}
	names := map[string]bool{}
	for i := range j.Steps {
		s := &j.Steps[i]
		if s.Name = strings.TrimSpace(s.Name); s.Name == "" || names[s.Name] {
			return core.Usage("give every step its own name")
		}
		names[s.Name] = true
		if err := condition(s.Done); err != nil {
			return core.Usage("step %q: %v", s.Name, err)
		}
		if err := s.Way.fits(t); err != nil {
			return core.Usage("step %q: %v", s.Name, err)
		}
	}
	if err := j.Back.fits(t); err != nil {
		return core.Usage("taking a job back: %v", err)
	}
	// Ask the database once, so that a mistake shows now.
	if _, _, err := r.rows(ctx, 1, j.query(r, t, e.now())); err != nil {
		return core.Usage("the database does not accept these conditions: %s", plain(err))
	}
	return nil
}

func (w Way) fits(t *table) error {
	for c := range w.Set {
		if t.col(c) == nil {
			return fmt.Errorf("%s has no column %q", t.full(), c)
		}
	}
	return nil
}

func (j *Jobs) query(r *reader, t *table, now time.Time) string {
	cols := []string{r.text("t." + r.q(j.Key)), r.text("t." + r.q(j.Moved))}
	for _, s := range j.Steps {
		cols = append(cols, "CASE WHEN ("+s.Done+") THEN 1 ELSE 0 END")
	}
	set := map[string]bool{}
	for _, w := range j.ways() {
		for c := range w.Set {
			set[c] = true
		}
	}
	for _, c := range sortedKeys(set) {
		cols = append(cols, "CASE WHEN t."+r.q(c)+" IS NULL THEN '"+nullText+"' ELSE "+r.text("t."+r.q(c))+" END")
	}
	lit := func(d time.Duration) string {
		return "'" + now.Add(-d).UTC().Format("2006-01-02 15:04:05") + "'"
	}
	moved := "t." + r.q(j.Moved)
	q := "SELECT " + strings.Join(cols, ", ") + " FROM " + r.name(t) + " t WHERE " + moved + " < " + lit(time.Duration(j.StuckMinutes)*time.Minute) + " AND " + moved + " > " + lit(time.Duration(j.Days)*24*time.Hour)
	if j.Only != "" {
		q += " AND (" + j.Only + ")"
	}
	return q + " ORDER BY " + moved + " DESC"
}

func (j *Jobs) ways() []Way {
	out := []Way{j.Back}
	for _, s := range j.Steps {
		out = append(out, s.Way)
	}
	return out
}

const maxCases = 500

func (e *Engine) jobs(ctx context.Context, it Item, j *Jobs) (any, []Issue, string, error) {
	res := &JobsResult{Steps: map[string]int{}, Cases: []Case{}, Notes: []string{}}
	var err error
	if j.Agents {
		err = e.agentJobs(ctx, j, res)
	} else {
		err = e.rowJobs(ctx, j, res)
	}
	if err != nil {
		return nil, nil, "", err
	}
	var issues []Issue
	for _, k := range res.Cases {
		issues = append(issues, Issue{Rule: "job-" + k.Rule, Title: k.Title, On: k.ID, Why: k.Explain, Fix: "Open the check in Kestiro: finish the job or take it back.", Severity: k.Severity, CWE: "CWE-841"})
		if len(issues) == 100 {
			break
		}
	}
	what := "job"
	if j.Agents {
		what = "agent session"
	}
	sum := fmt.Sprintf("%s looked at; none stopped halfway.", plural(res.Looked, what, what+"s"))
	if n := len(res.Cases); n > 0 {
		sum = fmt.Sprintf("%s looked at; %d stopped halfway.", plural(res.Looked, what, what+"s"), n)
	}
	return res, issues, sum, nil
}

func (e *Engine) rowJobs(ctx context.Context, j *Jobs, res *JobsResult) error {
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	src, err := l.Source(ctx, j.Place)
	if err != nil {
		return err
	}
	r, err := openReader(ctx, src)
	if err != nil {
		return err
	}
	defer r.close()
	if err := r.shape(ctx); err != nil {
		return err
	}
	t := r.table(j.Table)
	if t == nil {
		return fmt.Errorf("the database has no table %q any more", j.Table)
	}
	_, rows, err := r.rows(ctx, 100001, j.query(r, t, e.now()))
	if err != nil {
		return fmt.Errorf("read %s: %w", j.Table, err)
	}
	if len(rows) > 100000 {
		res.Notes = append(res.Notes, "Only the newest 100000 jobs were looked at.")
		rows = rows[:100000]
	}
	set := map[string]bool{}
	for _, w := range j.ways() {
		for c := range w.Set {
			set[c] = true
		}
	}
	cols := sortedKeys(set)
	for _, x := range rows {
		res.Looked++
		var did, open []JobStep
		later := false
		for i, s := range j.Steps {
			if x[2+i] == "1" {
				later = later || len(open) > 0
				did = append(did, s)
			} else {
				open = append(open, s)
			}
		}
		if len(open) == 0 {
			res.Finished++
			continue
		}
		if len(did) == 0 {
			continue // not begun
		}
		res.Steps[did[len(did)-1].Name]++
		if len(res.Cases) >= maxCases {
			continue
		}
		have := map[string]string{}
		for i, c := range cols {
			have[c] = x[2+len(j.Steps)+i]
		}
		at := storeTime(x[1])
		names := func(l []JobStep) string {
			var out []string
			for _, s := range l {
				out = append(out, s.Name)
			}
			return strings.Join(out, ", ")
		}
		k := Case{ID: "stopped-" + x[0], Rule: "stopped", Title: "A job stopped halfway", Severity: core.SevMedium, Refs: []Ref{{Where: "database " + j.Place, ID: j.Table + " " + x[0]}}, Options: []Option{},
			Explain: fmt.Sprintf("%s %s has done %s, but not %s. Nothing has moved for %s.", j.Table, x[0], names(did), names(open), long(e.now().Sub(at)))}
		if !at.IsZero() {
			k.At = &at
		}
		if later {
			k.Rule, k.Title = "skipped", "A job left out a step"
			k.ID, k.Severity = "skipped-"+x[0], core.SevHigh
			k.Explain = fmt.Sprintf("%s %s has done %s, but %s before that was left out.", j.Table, x[0], did[len(did)-1].Name, names(open))
		}
		on := Option{ID: "finish", Label: "Finish it"}
		for _, s := range open {
			on.Steps = append(on.Steps, j.steps(s.Way, x[0], have, "Complete "+s.Name+" of "+j.Table+" "+x[0]+".")...)
		}
		if len(on.Steps) > 0 {
			k.Options = append(k.Options, on)
		}
		if back := j.steps(j.Back, x[0], have, "Take back "+j.Table+" "+x[0]+"."); len(back) > 0 {
			k.Options = append(k.Options, Option{ID: "back", Label: "Take it back", Steps: back})
		}
		res.Cases = append(res.Cases, k)
	}
	sortCases(res.Cases)
	return nil
}

// steps are what completes or takes back one job. have is updated, so that
// two steps that write the same column follow each other.
func (j *Jobs) steps(w Way, row string, have map[string]string, text string) []RepairStep {
	var out []RepairStep
	if w.Task != "" {
		out = append(out, RepairStep{Kind: StepTask, Text: strings.ReplaceAll(w.Task, "{key}", row)})
	}
	s := RepairStep{Kind: StepWrite, Text: text, Place: j.Place, Table: j.Table, Key: j.Key, Row: row, From: map[string]string{}, To: map[string]string{}}
	for c, v := range w.Set {
		if have[c] != v {
			s.From[c], s.To[c] = have[c], v
		}
	}
	if len(s.To) > 0 {
		out = append(out, s)
	}
	return out
}

// agentJobs finds agent sessions that changed something and then stopped in
// the middle: their last action failed, was refused, was stopped, or never
// came back.
func (e *Engine) agentJobs(ctx context.Context, j *Jobs, res *JobsResult) error {
	now := e.now()
	since := now.Add(-time.Duration(j.Days) * 24 * time.Hour)
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	type work struct {
		n      int64
		places map[string]bool
		last   time.Time
	}
	did := map[string]*work{}
	add := func(list []rewind.SessionSummary, place string) {
		for _, s := range list {
			if s.Actor != rewind.ActorAgent || s.RecoveryID != "" {
				continue // a person's work, or taken back already
			}
			w := did[s.SessionID]
			if w == nil {
				w = &work{places: map[string]bool{}}
				did[s.SessionID] = w
			}
			w.n += s.Changes
			w.places[place] = true
			if s.Last.After(w.last) {
				w.last = s.Last
			}
		}
	}
	stores, err := l.Stores(ctx)
	if err != nil {
		return err
	}
	for _, s := range stores {
		c, err := l.StoreCapture(ctx, s.Name)
		if err != nil {
			return err
		}
		list, err := c.Sessions(ctx, since)
		if err != nil {
			return err
		}
		add(list, s.Name)
	}
	sources, err := l.Sources(ctx)
	if err != nil {
		return err
	}
	for _, s := range sources {
		t, err := rewind.Open(ctx, s.Engine, s.DSN, s.Name)
		if err == nil {
			var list []rewind.SessionSummary
			if list, err = t.Sessions(ctx, since); err == nil {
				add(list, s.Name)
			}
			t.Close()
		}
		if err != nil {
			res.Notes = append(res.Notes, s.Name+" could not be read: "+plain(err))
		}
	}
	rec := recorder.New(e.DB)
	ids := make([]string, 0, len(did))
	for id := range did {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		w := did[id]
		se, err := rec.Session(ctx, id)
		if err != nil {
			continue // not a session that Kestiro guards
		}
		list, err := rec.Records(ctx, id)
		if err != nil || len(list) == 0 {
			continue
		}
		last := list[len(list)-1]
		if now.Sub(last.Time) < time.Duration(j.StuckMinutes)*time.Minute {
			continue // still at work
		}
		res.Looked++
		why, tail := ending(list)
		if why == "" {
			res.Finished++
			continue
		}
		res.Steps[why]++
		at := last.Time
		agent := orElse(se.Agent, "An agent")
		k := Case{ID: "session-" + id, Rule: "session", Title: "An agent stopped in the middle of its work", Severity: core.SevMedium, At: &at, Refs: []Ref{{Where: "agent session", ID: id, Link: "/sessions/" + id}},
			Explain: fmt.Sprintf("%s made %s in %s, and then %s. Nothing has moved for %s.", agent, plural(int(w.n), "change", "changes"), strings.Join(sortedKeys(w.places), ", "), why, long(now.Sub(at))),
			Options: []Option{
				{ID: "finish", Label: "Finish it", Steps: []RepairStep{{Kind: StepTask, Link: "/sessions/" + id,
					Text: "Give this to the agent: Your last session stopped before it was done. Its last steps were: " + tail + ". Look at the present state first, do not repeat what is done, and complete the rest."}}},
				{ID: "back", Label: "Take it back", Steps: []RepairStep{{Kind: StepTask, Link: "/recovery?session=" + id, Text: "Take back everything this session changed: kestiro undo --session " + id}}},
			}}
		res.Cases = append(res.Cases, k)
	}
	sortCases(res.Cases)
	return nil
}

// ending says why a session stopped in the middle; "" when it did not.
func ending(list []recorder.Record) (why, tail string) {
	answered := map[int64]string{}
	var calls []recorder.Record
	stop := false
	for _, r := range list {
		switch r.Kind {
		case recorder.KindCall:
			calls = append(calls, r)
			stop = false
		case recorder.KindResult:
			var d struct {
				CallSeq int64  `json:"call_seq"`
				Status  string `json:"status"`
			}
			_ = json.Unmarshal(r.Data, &d)
			answered[d.CallSeq] = d.Status
		case recorder.KindEvent:
			stop = r.Tool == "kill-switch"
		}
	}
	if len(calls) == 0 {
		return "", ""
	}
	var steps []string
	for _, c := range calls[max(0, len(calls)-3):] {
		s := c.Tool
		switch {
		case refused(c):
			s += " (refused)"
		case answered[c.Seq] == "failed":
			s += " (failed)"
		}
		steps = append(steps, s)
	}
	tail = strings.Join(steps, ", ")
	last := calls[len(calls)-1]
	st, back := answered[last.Seq]
	switch {
	case stop:
		return "it was stopped", tail
	case refused(last):
		return "its next action was refused", tail
	case st == "failed":
		return "its last action failed", tail
	case !back && len(answered) > 0:
		return "its last action never came back", tail
	}
	return "", tail
}

func refused(r recorder.Record) bool {
	switch r.Decision {
	case "deny", "denied", "block", "blocked", "expired", "timeout":
		return true
	}
	return false
}
