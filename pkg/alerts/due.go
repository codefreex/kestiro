// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package alerts

import (
	"context"
	"fmt"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// dueShare is the part of the time to fix a finding after which people are
// told that the rest is running out.
const dueShare = 0.8

// dueSoon tells people about open findings that just used 80% of their
// time, and starts the jobs that wait for one. A finding that crossed the
// line more than a day ago is a backlog, not news, and is left alone.
func (h *Hub) dueSoon(ctx context.Context) error {
	set, err := h.center.Settings(ctx)
	if err != nil {
		return err
	}
	now := h.now()
	for _, sev := range []core.Severity{core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow} {
		days := set.Due.Of(sev)
		if days <= 0 {
			continue
		}
		total := time.Duration(days) * 24 * time.Hour
		line := time.Duration(float64(total) * dueShare)
		// It is still news on the day it is due: this computer may have been
		// off over the weekend.
		type row struct {
			uid, project, name, title, first string
			seq                              int64
		}
		list, err := each(ctx, h, `SELECT f.uid,f.seq,f.project_id,COALESCE(p.name,''),f.title,f.first_seen FROM findings f LEFT JOIN projects p ON p.id=f.project_id
			WHERE f.severity=? AND f.label<>? AND f.status IN (?,?) AND f.first_seen<=? AND f.first_seen>=? ORDER BY f.first_seen LIMIT ?`,
			[]any{string(sev), string(core.LabelLead), string(core.StatusOpen), string(core.StatusFixing),
				now.Add(-line).Format(time.RFC3339Nano), now.Add(-max(line+tooOld, total)).Format(time.RFC3339Nano), batch},
			func(s scanner) (r row, err error) {
				return r, s(&r.uid, &r.seq, &r.project, &r.name, &r.title, &r.first)
			})
		if err != nil {
			return fmt.Errorf("findings that are due: %w", err)
		}
		for _, r := range list {
			due := parseTime(r.first).Add(total)
			label := notify.FindingLabel(r.seq)
			e := notify.Event{Type: notify.EventFindingOverdue, Time: now, Severity: sev, FindingSeq: r.seq, Thread: "finding:" + r.uid,
				Title: "Due " + due.Local().Format("2 Jan") + ": " + r.title, Summary: fmt.Sprintf("%s has been open for %d of the %d days your team gives itself for a finding this serious.", label, int(now.Sub(parseTime(r.first)).Hours()/24), days),
				Fields: []notify.Field{{Label: "Project", Value: r.name}}, Link: h.page(ctx, "/findings/"+label)}
			if err := h.publish(ctx, "due:"+r.uid, e); err != nil {
				return err
			}
			if err := watchers.Post(ctx, h.DB, watchers.Signal{Kind: watchers.TriggerDueSoon, SourceID: label + ":" + r.uid[max(0, len(r.uid)-8):], ProjectID: r.project, At: now,
				Detail: fmt.Sprintf("%s (%s) %s. First seen %s, due %s.", label, sev, r.title, r.first, due.Format("2006-01-02"))}); err != nil {
				return err
			}
		}
	}
	return nil
}
