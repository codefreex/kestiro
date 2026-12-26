// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package health computes a project's security health score from stored
// findings and scans (UI-002). The formula is published and simple: nothing
// is invented for a day that has no stored value.
package health

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("health", 1, `CREATE TABLE IF NOT EXISTS health_daily(
		project_id TEXT NOT NULL,
		day TEXT NOT NULL,
		score INTEGER NOT NULL,
		parts TEXT NOT NULL,
		recorded_at TEXT NOT NULL,
		PRIMARY KEY (project_id, day))`)
}

// Formula is the published rule, in the words the console shows.
const Formula = "Start at 100. Subtract 20 for each open critical finding, 10 for each open high, 4 for each open medium and 1 for each open low. Subtract 10 when this project has never been scanned, or 5 when the last scan is older than 14 days. The score never goes below 0."

// Part is one line of the score.
type Part struct {
	Name   string `json:"name"`
	Delta  int    `json:"delta"`
	Detail string `json:"detail"`
}

// Score is today's health of one project.
type Score struct {
	ProjectID string    `json:"project_id"`
	Score     int       `json:"score"`
	Formula   string    `json:"formula"`
	Parts     []Part    `json:"parts"`
	Raise     []string  `json:"raise"`
	At        time.Time `json:"at"`
}

// Day is one stored daily value.
type Day struct {
	Day   string `json:"day"`
	Score int    `json:"score"`
}

// Compute scores a project from its findings and latest scan. It does not
// write anything.
func Compute(projectID string, fs []findings.Finding, lastScan *findings.Scan, now time.Time) Score {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s := Score{ProjectID: projectID, Score: 100, Formula: Formula, At: now.UTC(), Parts: []Part{}, Raise: []string{}}
	counts := map[core.Severity]int{}
	for _, f := range fs {
		if findings.ActiveStatus(f.Status) {
			counts[f.Severity]++
		}
	}
	sub := func(name string, n, each int, word string) {
		if n == 0 {
			return
		}
		d := n * each
		s.Score -= d
		s.Parts = append(s.Parts, Part{Name: name, Delta: -d, Detail: fmt.Sprintf("%d open %s", n, word)})
		s.Raise = append(s.Raise, fmt.Sprintf("Fix or accept the %d open %s finding(s).", n, word))
	}
	sub("critical", counts[core.SevCritical], 20, "critical")
	sub("high", counts[core.SevHigh], 10, "high")
	sub("medium", counts[core.SevMedium], 4, "medium")
	sub("low", counts[core.SevLow], 1, "low")
	switch {
	case lastScan == nil:
		s.Score -= 10
		s.Parts = append(s.Parts, Part{Name: "scan", Delta: -10, Detail: "this project has never been scanned"})
		s.Raise = append(s.Raise, "Run a scan: kestiro scan")
	case now.Sub(lastScan.StartedAt) > 14*24*time.Hour && !lastScan.StartedAt.IsZero():
		s.Score -= 5
		s.Parts = append(s.Parts, Part{Name: "scan", Delta: -5, Detail: "the last scan is older than 14 days"})
		s.Raise = append(s.Raise, "Run a fresh scan: kestiro scan")
	}
	if s.Score < 0 {
		s.Score = 0
	}
	if len(s.Raise) == 0 {
		s.Raise = append(s.Raise, "Keep scanning and fixing; nothing in the formula is pulling the score down.")
	}
	return s
}

// Record stores today's score. A second call on the same UTC day replaces it.
func Record(ctx context.Context, db *store.DB, s Score) error {
	day := s.At.UTC().Format("2006-01-02")
	parts, err := json.Marshal(s.Parts)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO health_daily(project_id, day, score, parts, recorded_at) VALUES(?,?,?,?,?)
		ON CONFLICT(project_id, day) DO UPDATE SET score=excluded.score, parts=excluded.parts, recorded_at=excluded.recorded_at`,
		s.ProjectID, day, s.Score, string(parts), s.At.UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("record health: %w", err)
	}
	return nil
}

// Trend returns stored daily values, oldest first. Days without a stored
// value are left out.
func Trend(ctx context.Context, db *store.DB, projectID string, limit int) ([]Day, error) {
	if limit <= 0 {
		limit = 90
	}
	rows, err := db.QueryContext(ctx, `SELECT day, score FROM health_daily WHERE project_id=? ORDER BY day DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, fmt.Errorf("read health trend: %w", err)
	}
	defer rows.Close()
	var rev []Day
	for rows.Next() {
		var d Day
		if err := rows.Scan(&d.Day, &d.Score); err != nil {
			return nil, err
		}
		rev = append(rev, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	if rev == nil {
		rev = []Day{}
	}
	return rev, nil
}

// LastScan returns the newest scan of a project, or nil.
func LastScan(ctx context.Context, st *findings.Store, projectID string) (*findings.Scan, error) {
	ss, err := st.Scans(ctx, projectID, 1)
	if err != nil {
		return nil, err
	}
	if len(ss) == 0 {
		return nil, nil
	}
	return &ss[0], nil
}
