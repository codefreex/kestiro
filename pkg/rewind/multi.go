// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// MultiPlan holds one plan per database a session changed (B4: "session
// spans two databases").
type MultiPlan struct {
	Sessions []string          `json:"sessions"`
	Plans    []*Plan           `json:"plans"`
	Errors   map[string]string `json:"errors,omitempty"`
	Warning  string            `json:"warning,omitempty"`
}

// PartialWarning explains per-database application.
func partialWarning(n int) string {
	return fmt.Sprintf("These sessions changed %d databases. Each database is recovered in its own transaction, one after another. If one fails, the databases already recovered stay recovered, and Kestiro lists which ones so you can undo them or try again.", n)
}

// PreviewAll previews the sessions on every target that has changes from
// them. Resolutions are keyed by target name, then row reference.
func PreviewAll(ctx context.Context, targets []*Target, sessions []string, res map[string]map[string]Resolution) (*MultiPlan, error) {
	sorted := sortedTargets(targets)
	mp := &MultiPlan{Sessions: uniqSorted(sessions)}
	for _, t := range sorted {
		p, err := t.Preview(ctx, sessions, PlanOptions{Resolutions: res[t.Name]})
		switch {
		case errors.Is(err, ErrNoChanges):
			continue
		case err != nil:
			if mp.Errors == nil {
				mp.Errors = map[string]string{}
			}
			mp.Errors[t.Name] = err.Error()
			continue
		}
		mp.Plans = append(mp.Plans, p)
	}
	if len(mp.Plans) == 0 && len(mp.Errors) == 0 {
		return nil, ErrNoChanges
	}
	if len(mp.Plans)+len(mp.Errors) > 1 {
		mp.Warning = partialWarning(len(mp.Plans) + len(mp.Errors))
	}
	return mp, nil
}

// SourceError is a failure in one database.
type SourceError struct {
	Source string `json:"source"`
	Error  string `json:"error"`
}

// MultiResult reports a recovery over several databases.
type MultiResult struct {
	Applied    []*Recovery  `json:"applied"`
	Failed     *SourceError `json:"failed,omitempty"`
	NotStarted []string     `json:"not_started,omitempty"`
	Partial    bool         `json:"partial"`
	Warning    string       `json:"warning,omitempty"`
}

// ApplyAll applies the approved plan of each database in name order. It
// stops at the first failure and reports a partial state clearly.
func ApplyAll(ctx context.Context, targets []*Target, sessions []string, opts map[string]ApplyOptions) (*MultiResult, error) {
	sorted := sortedTargets(targets)
	out := &MultiResult{}
	var todo []*Target
	for _, t := range sorted {
		if _, ok := opts[t.Name]; ok {
			todo = append(todo, t)
		}
	}
	if len(todo) == 0 {
		return nil, errors.New("no approved plan for any database")
	}
	for i, t := range todo {
		rec, err := t.Apply(ctx, sessions, opts[t.Name])
		if err != nil {
			msg := err.Error()
			if rec != nil && rec.Status == StatusFailed {
				msg = strings.Join(rec.Reasons, "; ")
			}
			out.Failed = &SourceError{Source: t.Name, Error: msg}
			for _, rest := range todo[i+1:] {
				out.NotStarted = append(out.NotStarted, rest.Name)
			}
			if rec != nil {
				out.Applied = append(out.Applied, rec)
			}
			break
		}
		out.Applied = append(out.Applied, rec)
	}
	var done []string
	for _, r := range out.Applied {
		if r.Status == StatusVerified {
			done = append(done, fmt.Sprintf("%s (recovery %s)", r.Source, r.ID))
		}
	}
	if out.Failed != nil {
		out.Partial = len(done) > 0
		var b strings.Builder
		if out.Partial {
			b.WriteString("Partly recovered. Recovered: " + strings.Join(done, ", ") + ". ")
		}
		b.WriteString(fmt.Sprintf("Failed with nothing changed: %s (%s).", out.Failed.Source, out.Failed.Error))
		if len(out.NotStarted) > 0 {
			b.WriteString(" Not started: " + strings.Join(out.NotStarted, ", ") + ".")
		}
		if out.Partial {
			b.WriteString(" Undo the recovered databases with kestiro recover undo, or fix the problem and apply the rest.")
		}
		out.Warning = b.String()
		return out, fmt.Errorf("recovery stopped at %s: %s", out.Failed.Source, out.Failed.Error)
	}
	if len(todo) > 1 {
		out.Warning = partialWarning(len(todo))
	}
	return out, nil
}

func sortedTargets(ts []*Target) []*Target {
	out := append([]*Target(nil), ts...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
