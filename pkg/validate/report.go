// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/shield"
)

// ProjectName is the project that holds the findings about protection.
const ProjectName = "Protection of this computer"

// FindingSource is recorded as the source of these findings.
const FindingSource = "kestiro-protection-test"

func (s *Step) key() string { return s.ID + "|" + s.Target + "|" + s.Area + "|" + s.Control }

// place is where the findings list shows the finding.
func (s *Step) place() string {
	if s.Control != "" {
		return "protection/" + s.Control + "/" + s.ID
	}
	return "protection/" + s.Area + "/" + s.ID
}

// report turns the outcome of a test into a finding about the protection,
// or closes the finding when the protection works again. named says that the
// person chose this test, instead of taking all that fit.
func (e *Engine) report(ctx context.Context, r *Run, s *Step, named bool, res *Result) error {
	if !res.Counts {
		return nil
	}
	before, err := e.passedBefore(ctx, s.key())
	if err != nil {
		return err
	}
	if (res.Outcome == NotRunning || res.Outcome == SwitchedOff) && !before && (r.ScheduleID == "" || !named) {
		// The customer never used this protection. That is worth knowing,
		// but nothing is broken.
		res.Counts = false
		res.Why += " You have not used it before, so this is not counted as a problem."
		return nil
	}
	if res.Outcome == WrongAlarm {
		return e.countWrongAlarm(ctx, s, res)
	}
	if res.Good {
		if err := e.markPassed(ctx, s.key(), r.ID); err != nil {
			return err
		}
	}
	if e.Findings == nil {
		return nil
	}
	p, err := e.project(ctx)
	if err != nil {
		return err
	}
	if res.Good {
		return e.closeFinding(ctx, p.ID, s, r)
	}
	return e.openFinding(ctx, p.ID, s, r, res)
}

// FindingsDir is the folder of the project that holds the findings about
// protection.
func (e *Engine) FindingsDir() string { return filepath.Join(e.dir(), "project") }

func (e *Engine) project(ctx context.Context) (*findings.Project, error) {
	dir := e.FindingsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return e.Findings.EnsureProject(ctx, dir, ProjectName)
}

func (e *Engine) openFinding(ctx context.Context, project string, s *Step, r *Run, res *Result) error {
	sev := core.SevHigh
	if res.Outcome == Noticed {
		sev = core.SevMedium
	}
	var list []string
	for _, t := range res.Techniques {
		list = append(list, t.List+" "+t.ID+" ("+t.Name+")")
	}
	where := res.AreaName
	if s.Target != thisComputer {
		where += " for " + s.Target
	}
	desc := fmt.Sprintf("A protection test on %s did not go as it should. %s\n\nWhat the test did: %s\n\nWhat happened: %s",
		r.StartedAt.Format("2 January 2006 15:04 MST"), s.ExpectText, s.Does, res.Why)
	if len(list) > 0 {
		desc += "\n\nA real attack of this kind: " + strings.Join(list, ", ") + "."
	}
	desc += "\n\nThis is about your protection, not about a hole in your app. Protection test " + r.ID + "."
	scan, err := e.Findings.StartScan(ctx, project, findings.ScanStart{Kinds: []string{"config"}, Source: FindingSource})
	if err != nil {
		return err
	}
	got, err := e.Findings.Ingest(ctx, project, scan.ID, []findings.Input{{Source: FindingSource, Finding: core.Finding{
		Kind: "config", RuleID: "protection-test." + s.ID, Title: clip(where+": "+lower(res.Label)+" ("+lower(s.Title)+")", 300), Description: desc,
		Severity: sev, Label: core.LabelLikely, Confidence: 0.95, Location: core.Location{File: s.place(), Snippet: res.Label},
		Remediation: strings.TrimSpace(res.Fix + "\n\nThen run the test again. The finding closes by itself when the protection works."),
	}}}, findings.IngestOptions{Actor: "protection test"})
	fin := findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100}
	if err != nil {
		fin = findings.ScanFinish{Status: findings.ScanFailed, Note: "the finding could not be saved"}
	}
	if _, ferr := e.Findings.FinishScan(ctx, scan.ID, fin); err == nil {
		err = ferr
	}
	if err != nil {
		return err
	}
	if len(got.IDs) > 0 {
		res.Finding = got.IDs[0]
	}
	return nil
}

func (e *Engine) closeFinding(ctx context.Context, project string, s *Step, r *Run) error {
	have, err := e.Findings.List(ctx, findings.Filter{ProjectID: project, FilePrefix: s.place(), Sources: []string{FindingSource},
		Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}})
	if err != nil {
		return err
	}
	for _, f := range have {
		if f.Location.File != s.place() || f.RuleID != "protection-test."+s.ID {
			continue
		}
		if _, err := e.Findings.UpdateStatus(ctx, project, f.ID, findings.StatusChange{To: core.StatusFixed, Actor: "protection test",
			Reason: "Protection test " + r.ID + " went as it should."}); err != nil {
			return err
		}
	}
	return nil
}

// dropOwnTraces closes the findings that the live protection made from the
// tests of a run. A finding belongs to a test when it is about the request
// or the program of that test and was not open before the run (before holds
// those), so a real attack is never hidden.
func (e *Engine) dropOwnTraces(ctx context.Context, r *Run, before map[string]bool) error {
	if e.Findings == nil {
		return nil
	}
	requests, markers := map[string]string{}, []string{}
	var last time.Time
	evs := &shield.EventStore{DB: e.DB.DB}
	for _, res := range r.Results {
		if res.Marker == "" || len(res.Events) == 0 {
			continue
		}
		markers = append(markers, res.Marker)
		for _, uid := range res.Events {
			id, at, err := e.requestOf(ctx, evs, uid)
			if err != nil {
				return err
			}
			if id != "" {
				requests["request "+id] = res.Marker
			}
			if at.After(last) {
				last = at
			}
		}
	}
	if len(markers) == 0 {
		return nil
	}
	// The program that saw the attack writes the finding right after the
	// event, so the newest one gets a moment.
	if d := time.Second - time.Since(last); d > 0 && d <= time.Second {
		time.Sleep(d)
	}
	have, err := e.liveAttacks(ctx)
	if err != nil {
		return err
	}
	for _, f := range have {
		mine := ""
		for _, ref := range f.References {
			mine = max(mine, requests[ref])
		}
		for _, m := range markers {
			if strings.Contains(f.Location.Snippet, m) {
				mine = m
			}
		}
		if mine == "" || before[f.UID] {
			continue
		}
		if _, err := e.Findings.UpdateStatus(ctx, f.ProjectID, f.ID, findings.StatusChange{To: core.StatusFixed, Actor: "protection test",
			Reason: "This was Kestiro's own protection test " + mine + "."}); err != nil {
			return err
		}
	}
	return nil
}

// liveAttacks lists the open findings that the live protection made.
func (e *Engine) liveAttacks(ctx context.Context) ([]findings.Finding, error) {
	if e.Findings == nil {
		return nil, nil
	}
	return e.Findings.List(ctx, findings.Filter{Sources: []string{shield.FindingSource}, Statuses: []core.FindingStatus{core.StatusOpen}, Limit: 5000})
}

// requestOf returns the request of an event and when it was.
func (e *Engine) requestOf(ctx context.Context, evs *shield.EventStore, uid string) (string, time.Time, error) {
	rows, err := evs.DB.QueryContext(ctx, `SELECT request_id, at FROM shield_events WHERE uid = ?`, uid)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("read the events of a test: %w", err)
	}
	defer rows.Close()
	var id, at string
	for rows.Next() {
		if err := rows.Scan(&id, &at); err != nil {
			return "", time.Time{}, err
		}
	}
	t, _ := time.Parse(time.RFC3339Nano, at)
	return id, t, rows.Err()
}

func lower(s string) string {
	if len(s) > 1 && s[1] >= 'a' && s[1] <= 'z' {
		return strings.ToLower(s[:1]) + s[1:]
	}
	return s
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
