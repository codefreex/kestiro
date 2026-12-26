// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package watchers

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/redact"
)

// longestRun is the age at which a run without a program behind it no longer
// blocks the next one.
const longestRun = 2 * time.Hour

// busy reports whether a run of the job is going, here or in another program
// on this computer.
func (sv *Service) busy(ctx context.Context, jobID string) bool {
	if sv.runningJob(jobID) != nil {
		return true
	}
	runs, err := sv.St.Running(ctx)
	if err != nil {
		return true
	}
	for _, r := range runs {
		if r.JobID == jobID && sv.now().Sub(r.StartedAt) < longestRun {
			return true
		}
	}
	return false
}

func (sv *Service) tell(ctx context.Context, key string, e notify.Event) {
	if sv.Alert == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = sv.now()
	}
	if err := sv.Alert(ctx, key, e); err != nil {
		sv.logf("scheduled jobs: %s", redact.String(err.Error()))
	}
}

// pauseAndTell pauses a job by itself and tells people why.
func (sv *Service) pauseAndTell(ctx context.Context, j Job, reason string) {
	if _, err := sv.Pause(ctx, j.ID, reason); err != nil {
		sv.logf("scheduled job %s: pause: %v", j.ID, err)
		return
	}
	sv.tell(ctx, "job-paused:"+j.ID+":"+newID(""), notify.Event{ID: j.ID, Type: notify.EventJobPaused, Severity: core.SevHigh,
		Title: "Scheduled job paused: " + j.Name, Summary: reason, Thread: "job:" + j.ID})
}

// pauseChanged pauses a job whose review no longer covers what it would do.
func (sv *Service) pauseChanged(ctx context.Context, j Job, now Pins) {
	if j.State != StateActive {
		return
	}
	what := changedPins(j.ReviewedPins, now)
	if what == "" {
		what = "something it uses changed"
	}
	sv.pauseAndTell(ctx, j, "Since its review, "+what+". Review it again, then resume it.")
}

// afterRun looks at how a run ended: it pauses the job when a run went over
// a limit or too many failed in a row, and tells people.
func (sv *Service) afterRun(ctx context.Context, j Job, r Run, code string, allowed float64) {
	// A run that ends for its own budget had less than the usual amount when
	// the day or the month was nearly used: then that budget is used up, and
	// the job did nothing wrong.
	own, left := code == missions.CodeOwnBudget, -1.0
	if own && allowed > 0 && allowed < j.Budget.PerRunUSD-0.005 {
		own, left = false, allowed-r.USD
	}
	if day, month, err := sv.spent(ctx, j); err == nil {
		sv.budgetAlerts(ctx, j, day, month, left)
	}
	caps := j.Caps.withDefaults()
	stop := ""
	switch {
	case r.Status == RunStopped:
		return // a person did that
	case code == missions.CodeInterrupted:
		return // Kestiro was closed; the job did nothing wrong
	case code == missions.CodeRunLimit:
		stop = "A run reached the most it may change: " + strings.TrimSuffix(r.Detail, ".") + ". Look at what it did, then resume it or raise the limit."
	case own:
		stop = fmt.Sprintf("A run stopped before it could go over its budget of USD %.2f: it had used USD %.2f and was not done. Raise the budget for one run or give it less to do, then resume it.", j.Budget.PerRunUSD, r.USD)
	case code == missions.CodeBudget && r.USD >= j.Budget.PerRunUSD-0.005:
		// A budget of the team or of the day, or a run with too many steps,
		// is a failed run that says so itself.
		stop = fmt.Sprintf("A run used its whole budget of USD %.2f before it was done. Raise the budget for one run or give it less to do, then resume it.", j.Budget.PerRunUSD)
	case allowed > 0 && r.USD > allowed*1.01+0.005:
		stop = fmt.Sprintf("A run cost USD %.2f, more than the USD %.2f it was allowed. Check the price of its model in Settings, then resume it.", r.USD, allowed)
	}
	if stop != "" {
		sv.pauseIfActive(ctx, j, stop)
		return
	}
	if r.Status == RunFailed {
		n, err := sv.St.failedInARow(ctx, j.ID, j.ResumedAt)
		if err == nil && n >= caps.Failures {
			sv.pauseIfActive(ctx, j, fmt.Sprintf("%d runs in a row failed. The last one: %s Fix the cause, then resume it.", n, sentence(orWords(r.Detail, "no reason was given"))))
			return
		}
		sv.tell(ctx, "job-failed:"+r.ID, notify.Event{ID: j.ID, Type: notify.EventJobFailed, Severity: core.SevMedium, Title: "Scheduled job failed: " + j.Name,
			Summary: clip(orWords(r.Detail, "No reason was given."), 600), Fields: []notify.Field{{Label: "Failed runs in a row", Value: fmt.Sprintf("%d of %d before it is paused", n, caps.Failures)}}, Thread: "job:" + j.ID})
		return
	}
	if j.SendResult && r.Status == RunFinished && r.Detail != "" {
		sv.tell(ctx, "job-result:"+r.ID, notify.Event{ID: j.ID, Type: notify.EventJobResult, Severity: core.SevInfo, Title: j.Name, Summary: r.Detail, Thread: "job-result:" + r.ID})
	}
}

func (sv *Service) pauseIfActive(ctx context.Context, j Job, reason string) {
	if j.State == StateActive {
		sv.pauseAndTell(ctx, j, reason)
		return
	}
	// A run started by hand on a paused job: nothing to pause, still news.
	sv.tell(ctx, "job-failed:"+j.ID+":"+newID(""), notify.Event{ID: j.ID, Type: notify.EventJobFailed, Severity: core.SevHigh,
		Title: "Scheduled job stopped: " + j.Name, Summary: reason, Thread: "job:" + j.ID})
}

// budgetKey names what people were told about a job's budget. It holds the
// limit, so a raised budget is watched anew.
func budgetKey(period, mark string, limit float64) string {
	return fmt.Sprintf("budget:%s:%s:%g", period, mark, limit)
}

// usedUp reports whether a run already stopped because the rest of the day's
// or the month's budget could not pay for its next step.
func (sv *Service) usedUp(ctx context.Context, j Job) bool {
	now := sv.now().In(sv.loc(j))
	return sv.St.seen(ctx, j.ID, budgetKey(now.Format("2006-01-02"), "100", j.Budget.PerDayUSD)) ||
		sv.St.seen(ctx, j.ID, budgetKey(now.Format("2006-01"), "100", j.Budget.PerMonthUSD))
}

// budgetAlerts tells people once when a job used 80% and 100% of its budget
// for the day or the month. A run that stopped because no more than left was
// there for its next step used up the budget that had no more than that;
// left is negative for every other run.
func (sv *Service) budgetAlerts(ctx context.Context, j Job, day, month, left float64) {
	now := sv.now().In(sv.loc(j))
	for _, w := range []struct {
		name, period string
		used, limit  float64
	}{
		{"today", now.Format("2006-01-02"), day, j.Budget.PerDayUSD},
		{"this month", now.Format("2006-01"), month, j.Budget.PerMonthUSD},
	} {
		if w.limit <= 0 {
			continue
		}
		// A run needs at least a cent, so less than that left is all used.
		mark, e := "", notify.Event{}
		switch {
		case w.limit-w.used < 0.01, left >= 0 && w.limit-w.used <= left+0.005:
			mark = "100"
			why := ""
			if w.limit-w.used >= 0.01 {
				why = " Its next step could cost more than what is left."
			}
			e = notify.Event{Type: notify.EventBudgetReached, Severity: core.SevHigh, Title: "Budget used up: " + j.Name,
				Summary: fmt.Sprintf("The scheduled job used USD %.2f of USD %.2f for %s.%s It does not run again until the next period or until you raise the budget.", w.used, w.limit, w.name, why)}
		case w.used >= 0.8*w.limit && !sv.St.seen(ctx, j.ID, budgetKey(w.period, "100", w.limit)):
			mark = "80"
			e = notify.Event{Type: notify.EventBudgetWarning, Severity: core.SevMedium, Title: fmt.Sprintf("%.0f%% of the budget used: %s", 100*w.used/w.limit, j.Name),
				Summary: fmt.Sprintf("The scheduled job used USD %.2f of USD %.2f for %s. It stops at the limit.", w.used, w.limit, w.name)}
		default:
			continue
		}
		key := budgetKey(w.period, mark, w.limit)
		if fresh, err := sv.St.MarkSeen(ctx, j.ID, key); err != nil || !fresh {
			continue
		}
		e.ID, e.Thread = j.ID, "job:"+j.ID
		sv.tell(ctx, "job-"+key+":"+j.ID, e)
	}
}

// failedInARow counts the failed runs since the last one that worked and
// since the job was last resumed.
func (st *Store) failedInARow(ctx context.Context, jobID string, since time.Time) (int, error) {
	runs, err := st.Runs(ctx, jobID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range runs {
		switch {
		case r.Status == RunRunning, r.Status == RunStopped, r.Status == RunOverBudget:
			continue
		case r.Status == RunFailed && !r.StartedAt.Before(since):
			n++
			continue
		}
		break
	}
	return n, nil
}

func orWords(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func sentence(s string) string {
	s = clip(s, 400)
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "…") {
		s += "."
	}
	return s
}
