// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// LiveTester runs harmless checks against one address a programme lets
// Kestiro test. It has to stay on the address of the permission, keep its
// rate and send its identification with every request. It stores what it
// finds for root in Service.DB and its signed record in Service.ProofDir.
type LiveTester interface {
	Test(ctx context.Context, p *Permission, root string) error
}

// RunLive starts a test of one address and waits for its end.
func (s *Service) RunLive(ctx context.Context, programID, target string, t LiveTester, by string, onStep func(Copy)) (*Copy, error) {
	c, err := s.StartLive(ctx, programID, target, by)
	if err != nil {
		return nil, err
	}
	return s.RunTest(ctx, c.ID, t, onStep)
}

// StartLive checks that a programme's written permission covers the address
// (GAP-048, DSK-003) and notes the test. It sends nothing.
func (s *Service) StartLive(ctx context.Context, programID, target, by string) (*Copy, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	perm, err := s.liveAllowed(ctx, programID, target)
	if err != nil {
		return nil, err
	}
	c := &Copy{ID: core.NewID("cpy"), Kind: KindLive, Target: perm.Decision.Target.String(), Key: perm.Decision.Target.String(), ScopeEntry: perm.Match.Value, ScopeRef: perm.Match.Ref, ProgramID: perm.Program.ID,
		State: CopyScanning, Note: "Waiting to start", StartedBy: by, CreatedAt: s.now().Truncate(time.Millisecond)}
	if err := s.saveCopy(ctx, c); err != nil {
		return nil, err
	}
	return c, s.record(ctx, by, "live_test_requested", c.ID, map[string]any{"programme": c.ProgramID, "target": c.Target})
}

func (s *Service) liveAllowed(ctx context.Context, programID, target string) (*Permission, error) {
	p, err := s.Program(ctx, programID)
	if err != nil {
		return nil, err
	}
	if pause, err := s.pausedFor(ctx, p.Platform); err != nil {
		return nil, err
	} else if pause != nil {
		return nil, core.Refused("disclosure is paused: %s", pause.Reason)
	}
	return s.CheckTarget(ctx, p.ID, target)
}

// RunTest runs a test that StartLive noted and drafts reports for what was
// confirmed. The permission is checked again right before the first request
// (DSK-009), and the run ends within a second when it is taken back or Stop
// agents is turned on.
func (s *Service) RunTest(ctx context.Context, id string, t LiveTester, onStep func(Copy)) (*Copy, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	c, err := s.Copy(ctx, id)
	if err != nil {
		return nil, err
	}
	if c.Kind != KindLive || !c.busy() {
		return nil, core.Usage("%s is not a test that waits to start", id)
	}
	perm, err := s.liveAllowed(ctx, c.ProgramID, c.Target)
	if err != nil {
		return c, s.endRun(ctx, ctx, c, err, onStep)
	}
	c.Note = "Testing"
	root := s.copyDir(c.ID)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create the folder of the test: %w", err)
	}
	if err := s.saveCopy(ctx, c); err != nil {
		return nil, err
	}
	if err := s.record(ctx, c.StartedBy, "live_test_started", c.ID, map[string]any{"programme": c.ProgramID, "target": c.Target, "entry": c.ScopeEntry, "rate": perm.Rate, "user_agent": perm.UserAgent}); err != nil {
		return nil, err
	}
	if onStep != nil {
		onStep(*c)
	}
	run, cancel := s.stoppable(ctx, func(ctx context.Context) error {
		p, err := s.Program(ctx, c.ProgramID)
		switch {
		case err != nil:
			return err
		case p.State != ProgramActive || p.Authorization == nil || p.Change != nil || p.Authorization.ScopeDigest != perm.Program.digest() || !s.now().Before(p.Authorization.ExpiresAt):
			return core.Refused("the permission of %s was taken back or changed", p.Name)
		}
		return nil
	})
	defer cancel(nil)
	err = t.Test(run, perm, root)
	if err == nil && run.Err() == nil {
		err = s.draftLive(run, c)
	}
	return c, s.endRun(ctx, run, c, err, onStep)
}

func (s *Service) draftLive(ctx context.Context, c *Copy) error {
	fs, err := s.copyFindings(ctx, c)
	if err != nil {
		return err
	}
	c.Found, c.Tried = len(fs), len(fs)
	for _, f := range fs {
		if why := notEligible(&f); why != "" {
			c.hold(&f, why)
			continue
		}
		c.Proven++
		r, err := s.intake(ctx, c, f.UID, nil, "")
		if err != nil {
			if core.CodeOf(err) == core.ExitRefused {
				c.hold(&f, err.Error())
				continue
			}
			return err
		}
		c.Reports = append(c.Reports, r.ID)
	}
	c.Note = ""
	return nil
}

// stoppable returns a context that ends within a second when Stop agents is
// turned on or check fails.
func (s *Service) stoppable(ctx context.Context, check func(context.Context) error) (context.Context, context.CancelCauseFunc) {
	run, cancel := context.WithCancelCause(ctx)
	go func() {
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-t.C:
				if why, on := s.o.Stopped(); on {
					cancel(core.Refused("Stop agents ended this (%s)", why))
					return
				}
				if check != nil {
					if err := check(run); err != nil && run.Err() == nil {
						cancel(err)
						return
					}
				}
			}
		}
	}()
	return run, cancel
}

// endRun writes down how a run ended.
func (s *Service) endRun(ctx, run context.Context, c *Copy, err error, onStep func(Copy)) error {
	if err == nil && run.Err() != nil {
		err = context.Cause(run)
	}
	// The end is written down even when the program is closing.
	ctx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	switch {
	case err == nil:
		c.State = CopyDone
	case run.Err() != nil:
		c.State, c.Note = CopyStopped, oneLine(redact.String(context.Cause(run).Error()), 300)
		if errors.Is(context.Cause(run), context.Canceled) {
			c.Note = "Stopped by a person"
		}
		err = context.Cause(run)
	case core.CodeOf(err) == core.ExitRefused:
		c.State, c.Note = CopyForbidden, oneLine(redact.String(err.Error()), 500)
	default:
		c.State, c.Note = CopyFailed, oneLine(redact.String(err.Error()), 500)
	}
	if serr := s.saveCopy(ctx, c); serr != nil && err == nil {
		err = serr
	}
	if onStep != nil {
		onStep(*c)
	}
	if lerr := s.record(ctx, requester, "research_"+c.State, c.ID, map[string]any{"found": c.Found, "tried": c.Tried, "proven": c.Proven, "reports": len(c.Reports), "note": c.Note}); lerr != nil && err == nil {
		err = lerr
	}
	return err
}

// Overview is the state of disclosure in numbers.
type Overview struct {
	On         bool           `json:"on"`
	Stopped    string         `json:"stopped,omitempty"`
	Programmes int            `json:"programmes"`
	Changed    int            `json:"programmes_changed"`
	Reports    map[string]int `json:"reports"`
	Acceptance Acceptance     `json:"acceptance"`
	Platforms  []PlatformLine `json:"platforms"`
	Pauses     []Pause        `json:"pauses"`
	// Review time: the middle of all reviews, in seconds. The goal is under
	// two minutes.
	MedianReview *int    `json:"median_review_seconds,omitempty"`
	Next         []Due   `json:"next"`
	Ledger       *Ledger `json:"ledger"`
}

// PlatformLine is one platform in the overview.
type PlatformLine struct {
	PlatformInfo
	Cap        Cap        `json:"cap"`
	Acceptance Acceptance `json:"acceptance"`
	Paused     string     `json:"paused,omitempty"`
	Sent       int        `json:"sent"`
}

// Due is a deadline that comes up.
type Due struct {
	Report string    `json:"report"`
	Title  string    `json:"title"`
	At     time.Time `json:"at"`
	Days   int       `json:"days"`
}

// Overview counts everything for the first screen.
func (s *Service) Overview(ctx context.Context) (*Overview, error) {
	o := &Overview{Reports: map[string]int{ReportReview: 0, ReportReady: 0, ReportHanded: 0, ReportSent: 0, ReportClosed: 0, ReportDropped: 0}, Next: []Due{}, Pauses: []Pause{}}
	var err error
	if o.On, err = s.On(ctx); err != nil {
		return nil, err
	}
	if why, on := s.o.Stopped(); on {
		o.Stopped = why
	}
	ps, err := s.Programs(ctx)
	if err != nil {
		return nil, err
	}
	o.Programmes = len(ps)
	for _, p := range ps {
		if p.Change != nil {
			o.Changed++
		}
	}
	rs, err := s.Reports(ctx, ReportFilter{})
	if err != nil {
		return nil, err
	}
	sent, secs := map[Platform]int{}, []int{}
	for _, r := range rs {
		o.Reports[r.State]++
		if r.Sent != nil {
			sent[r.Platform]++
		}
		if r.Reviewed != nil && r.Reviewed.Seconds > 0 {
			secs = append(secs, r.Reviewed.Seconds)
		}
		if r.Clock != nil && r.Clock.FixAt == nil && r.Publication == nil && (r.Outcome == "" || r.Outcome == OutcomeAccepted) {
			end := r.Clock.Ends()
			o.Next = append(o.Next, Due{Report: r.ID, Title: r.Draft.Title, At: end, Days: int(end.Sub(s.now()) / (24 * time.Hour))})
		}
	}
	sort.Slice(o.Next, func(i, j int) bool { return o.Next[i].At.Before(o.Next[j].At) })
	if len(o.Next) > 10 {
		o.Next = o.Next[:10]
	}
	if len(secs) > 0 {
		sort.Ints(secs)
		m := secs[(len(secs)-1)/2]
		o.MedianReview = &m
	}
	since := s.now().AddDate(0, 0, -BrakeDays)
	if o.Acceptance, err = s.acceptance(ctx, "", since, BrakeMin); err != nil {
		return nil, err
	}
	for _, i := range s.Platforms() {
		l := PlatformLine{PlatformInfo: i, Sent: sent[i.ID]}
		if l.Cap, err = s.Cap(ctx, i.ID); err != nil {
			return nil, err
		}
		if l.Acceptance, err = s.acceptance(ctx, i.ID, since, BrakeMin); err != nil {
			return nil, err
		}
		if p, err := s.pausedFor(ctx, i.ID); err != nil {
			return nil, err
		} else if p != nil {
			l.Paused = p.Reason
		}
		o.Platforms = append(o.Platforms, l)
	}
	if o.Pauses, err = s.Pauses(ctx); err != nil {
		return nil, err
	}
	if o.Ledger, err = s.Published(); err != nil {
		return nil, err
	}
	return o, nil
}
