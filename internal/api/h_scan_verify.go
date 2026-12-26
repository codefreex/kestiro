// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/verify"
)

// Reproducing a scan's serious findings: the step after the checks of a
// scan. It runs with every scan unless the person switches it off, and can
// be continued later, for example once Docker is running.

// ScanVerification is where that step is.
type ScanVerification struct {
	// Status is waiting (the checks still run), running, done or stopped.
	Status    string `json:"status"`
	Total     int    `json:"total"`
	Done      int    `json:"done"`
	Confirmed int    `json:"confirmed"`
	// Current is the finding being reproduced now.
	Current *ScanFinding `json:"current,omitempty"`
	// Left are findings that were not tried yet; Continue picks them up.
	Left []ScanFinding `json:"left,omitempty"`
	// LiveCheck are leaked keys and passwords. Only the provider can say
	// whether they still work.
	LiveCheck  []ScanFinding `json:"live_check,omitempty"`
	StopReason string        `json:"stop_reason,omitempty"`
	Detail     string        `json:"detail,omitempty"`
}

// ScanFinding names one finding: KST-12, and the uid that opens it.
type ScanFinding struct {
	ID  string `json:"id"`
	UID string `json:"uid"`
}

// ScanVerifyJob continues reproducing the serious findings of a stored scan.
type ScanVerifyJob struct {
	ProjectID   string
	ProjectRoot string
	ScanID      string // the findings store's scan id
	OnVerify    func(scanID string, p verify.AutoProgress)
}

func (s *Server) mountScanVerify(m *http.ServeMux) {
	m.HandleFunc("POST /api/v1/scans/{scan_id}/verify", s.hVerifyScan)
}

func (s *Server) scanFindings(ctx context.Context, projectID string, ids ...string) []ScanFinding {
	var out []ScanFinding
	for _, id := range ids {
		if id == "" {
			continue
		}
		if f, err := s.fnd.Get(ctx, projectID, id); err == nil {
			out = append(out, ScanFinding{ID: f.ID, UID: f.UID})
		}
	}
	return out
}

func first(fs []ScanFinding) *ScanFinding {
	if len(fs) == 0 {
		return nil
	}
	return &fs[0]
}

// loadVerification reads the state that the check itself keeps, so a scan
// from a terminal or from before a restart shows it too.
func (s *Server) loadVerification(ctx context.Context, projectID, storeID string) *ScanVerification {
	a, err := verify.LoadAutoState(ctx, s.o.DB, projectID, storeID)
	if err != nil || a == nil {
		return nil // on an error the scan itself is still worth showing
	}
	return &ScanVerification{Status: a.Status, Total: a.Total, Done: a.Done, Confirmed: a.Confirmed, StopReason: string(a.Stopped), Detail: a.Why,
		Current: first(s.scanFindings(ctx, projectID, a.Current)), Left: s.scanFindings(ctx, projectID, a.Left...), LiveCheck: s.scanFindings(ctx, projectID, a.Secrets...)}
}

// onVerify shows the progress. The first call also means that the checks are
// finished and their findings are stored.
func (s *Server) onVerify(as *apiScan) func(string, verify.AutoProgress) {
	return func(storeID string, p verify.AutoProgress) {
		var counts *SeverityCounts
		as.mu.Lock()
		fresh := as.storeID == ""
		as.mu.Unlock()
		current := first(s.scanFindings(context.Background(), as.scan.ProjectID, p.Current))
		if fresh {
			if fs, err := s.fnd.List(context.Background(), findings.Filter{ProjectID: as.scan.ProjectID, ScanID: storeID}); err == nil {
				c := countSeverities(fs)
				counts = &c
			}
		}
		as.mu.Lock()
		defer as.mu.Unlock()
		as.storeID = storeID
		if counts != nil {
			as.scan.Counts = counts
		}
		for i := range as.scan.Steps {
			if as.scan.Steps[i].Status == "running" {
				as.scan.Steps[i].Status = "done"
			}
		}
		as.scan.Verification = &ScanVerification{Status: "running", Total: p.Total, Done: p.Done, Confirmed: p.Confirmed, Current: current}
	}
}

// finishVerification settles the step when the scan's job ends.
func (s *Server) finishVerification(as *apiScan) {
	as.mu.Lock()
	storeID, project := as.storeID, as.scan.ProjectID
	as.mu.Unlock()
	var done *ScanVerification
	if storeID != "" {
		done = s.loadVerification(context.Background(), project, storeID)
	}
	as.mu.Lock()
	as.scan.Verification = done // nil: nothing in this scan needed it
	as.mu.Unlock()
}

// POST /scans/{scan_id}/verify
func (s *Server) hVerifyScan(w http.ResponseWriter, r *http.Request) {
	if pr := decode(r, &struct{}{}, true); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	sc, as, err := s.findScan(r.Context(), r.PathValue("scan_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.o.Runners.VerifyScan == nil {
		writeProblem(w, r, problemf("engine_unavailable", "Reproducing findings is not part of this build."))
		return
	}
	p, err := s.fnd.Project(r.Context(), sc.ProjectID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	storeID := sc.ID
	if as != nil {
		as.mu.Lock()
		storeID = as.storeID
		as.mu.Unlock()
	}
	if sc.Status == "queued" || sc.Status == "running" || storeID == "" {
		writeProblem(w, r, problemf("conflict", "This scan is still running, or it stored no findings."))
		return
	}
	reg := s.scanReg()
	reg.mu.Lock()
	for _, x := range reg.scans {
		x.mu.Lock()
		busy := x.scan.ProjectID == p.ID && (x.scan.Status == "queued" || x.scan.Status == "running")
		x.mu.Unlock()
		if busy {
			reg.mu.Unlock()
			writeProblem(w, r, problemf("conflict", "A scan of %s is already running.", p.Name))
			return
		}
	}
	if as == nil {
		as = &apiScan{scan: *sc, storeID: storeID}
		reg.scans[sc.ID] = as
	}
	as.mu.Lock()
	before := as.scan
	as.scan.Status, as.scan.StopReason, as.scan.FinishedAt = "queued", "", nil
	as.scan.Verification = &ScanVerification{Status: "waiting"}
	as.mu.Unlock()
	reg.mu.Unlock()

	subj := &SubjectRef{Type: "scan", ID: sc.ID, Label: "Scan of " + p.Name}
	job := ScanVerifyJob{ProjectID: p.ID, ProjectRoot: p.Root, ScanID: storeID, OnVerify: s.onVerify(as)}
	restore := func() {
		s.finishVerification(as)
		as.mu.Lock()
		as.scan.Status, as.scan.StopReason, as.scan.FinishedAt = before.Status, before.StopReason, before.FinishedAt
		as.mu.Unlock()
	}
	j := s.jobs.start("scan", subj, func(ctx context.Context, _ func(float64)) error {
		as.mu.Lock()
		as.scan.Status = "running"
		as.mu.Unlock()
		res, err := s.o.Runners.VerifyScan(ctx, job)
		restore()
		as.mu.Lock()
		if err == nil && as.scan.Verification == nil {
			as.scan.Verification = &ScanVerification{Status: "done"} // nothing in this scan needs a test
		}
		as.mu.Unlock()
		if err == nil && res != nil {
			s.bus.Publish(RuntimeEvent{Source: "scan", Kind: "scan.finished", ActorKind: "kestiro", ActorName: "Kestiro",
				Title: "Tried to reproduce the serious findings of " + p.Name, Subject: subj,
				Summary: countWord(res.Confirmed, "finding", "findings") + " confirmed with a signed proof."})
		}
		return err
	}, nil)
	as.mu.Lock()
	as.jobID = j.ID
	as.mu.Unlock()
	s.audit(r, "scan.verify_started", "Started reproducing the serious findings of "+p.Name, nil)
	writeJSON(w, http.StatusAccepted, as.snapshot())
}
