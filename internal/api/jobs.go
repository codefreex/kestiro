// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// jobRegistry tracks long-running work (scans, fixes, verification,
// reports, playbook replays, recoveries) started from the console. Jobs run
// in their own goroutines with a context that Close cancels. Finished and
// in-flight jobs are also written to the local database so a restart can
// still show what happened.
type jobRegistry struct {
	now  func() time.Time
	db   *store.DB
	mu   sync.Mutex
	jobs map[string]*jobEntry
}

type jobEntry struct {
	job    Job
	cancel context.CancelFunc
}

func newJobRegistry(now func() time.Time, db *store.DB) *jobRegistry {
	j := &jobRegistry{now: now, db: db, jobs: map[string]*jobEntry{}}
	j.recover()
	return j
}

func (j *jobRegistry) recover() {
	if j.db == nil {
		return
	}
	rows, err := j.db.Query(`SELECT body FROM api_jobs`)
	if err != nil {
		return
	}
	defer rows.Close()
	now := j.now()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return
		}
		var job Job
		if json.Unmarshal([]byte(raw), &job) != nil || job.ID == "" {
			continue
		}
		if job.Status == "queued" || job.Status == "running" {
			job.Status = "cancelled"
			job.FinishedAt = timePtr(now)
			job.Error = problemf("cancelled", "kestiro ui restarted, so this job stopped. Start it again.")
			j.persistLocked(job)
		}
		j.jobs[job.ID] = &jobEntry{job: job}
	}
}

func (j *jobRegistry) persistLocked(job Job) {
	if j.db == nil {
		return
	}
	b, err := json.Marshal(job)
	if err != nil {
		return
	}
	_, _ = j.db.Exec(`INSERT INTO api_jobs(id, created_at, body) VALUES(?,?,?)
		ON CONFLICT(id) DO UPDATE SET body=excluded.body`, job.ID, job.CreatedAt.UTC().Format(time.RFC3339Nano), string(b))
}

// start registers a job and runs fn in a goroutine. fn reports progress
// through the setter; its error ends the job as failed.
func (j *jobRegistry) start(kind string, subject *SubjectRef, fn func(ctx context.Context, progress func(pct float64)) error, done func(Job)) Job {
	ctx, cancel := context.WithCancel(context.Background())
	id := core.NewID("job")
	now := j.now()
	e := &jobEntry{job: Job{ID: id, Kind: kind, Status: "queued", Subject: subject, CreatedAt: now}, cancel: cancel}
	j.mu.Lock()
	j.jobs[id] = e
	j.persistLocked(e.job)
	j.mu.Unlock()
	snapshot := e.job
	go func() {
		defer cancel()
		j.update(id, func(job *Job) {
			job.Status = "running"
			job.StartedAt = timePtr(j.now())
			job.ProgressPct = ptr(0.0)
		})
		err := fn(ctx, func(pct float64) {
			j.update(id, func(job *Job) { job.ProgressPct = ptr(pct) })
		})
		j.update(id, func(job *Job) {
			job.FinishedAt = timePtr(j.now())
			switch {
			case ctx.Err() != nil && err != nil:
				job.Status = "cancelled"
			case err != nil:
				job.Status = "failed"
				p, ok := err.(*Problem)
				if !ok {
					p = problemf("internal", "%s", plainJobError(err))
				}
				job.Error = p
			default:
				job.Status = "done"
				job.ProgressPct = ptr(100.0)
			}
		})
		if done != nil {
			done(j.get(id))
		}
	}()
	return snapshot
}

func (j *jobRegistry) update(id string, f func(*Job)) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e, ok := j.jobs[id]; ok {
		f(&e.job)
		j.persistLocked(e.job)
	}
}

func (j *jobRegistry) get(id string) Job {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e, ok := j.jobs[id]; ok {
		return e.job
	}
	return Job{}
}

func (j *jobRegistry) lookup(id string) (Job, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	e, ok := j.jobs[id]
	if ok {
		return e.job, true
	}
	if j.db == nil {
		return Job{}, false
	}
	var raw string
	err := j.db.QueryRow(`SELECT body FROM api_jobs WHERE id=?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return Job{}, false
	}
	var job Job
	if json.Unmarshal([]byte(raw), &job) != nil {
		return Job{}, false
	}
	j.jobs[id] = &jobEntry{job: job}
	return job, true
}

func (j *jobRegistry) cancelJob(id string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	e, ok := j.jobs[id]
	if !ok || e.job.FinishedAt != nil || e.cancel == nil {
		return false
	}
	e.cancel()
	return true
}

func (j *jobRegistry) cancelAll() {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, e := range j.jobs {
		if e.cancel != nil {
			e.cancel()
		}
	}
}

// plainJobError keeps engine messages (written for people) and drops
// anything that looks like an internal trace.
func plainJobError(err error) string {
	msg := redact.String(err.Error())
	if len(msg) > 400 {
		msg = msg[:400] + "..."
	}
	return msg
}

// GET /jobs/{job_id}
func (s *Server) hGetJob(w http.ResponseWriter, r *http.Request) {
	job, ok := s.jobs.lookup(r.PathValue("job_id"))
	if !ok {
		writeProblem(w, r, problemf("not_found", "There is no such job."))
		return
	}
	writeJSON(w, http.StatusOK, job)
}
