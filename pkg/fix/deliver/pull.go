// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/verify"
)

// Plan is what opening a pull request will do, for the person to confirm.
type Plan struct {
	Host     codehost.Kind `json:"host,omitempty"`
	HostName string        `json:"host_name"`
	// Request is what the host calls it: pull request or merge request.
	Request string `json:"request"`
	Repo    string `json:"repo"`
	WebURL  string `json:"web_url,omitempty"`
	// Account says where the token comes from, never the token.
	Account string `json:"account,omitempty"`
	Branch  string `json:"branch"`
	Onto    string `json:"onto"`
	Title   string `json:"title"`
	Draft   bool   `json:"draft"`
	// Problem says why it cannot be opened now, and Connect names the
	// connector to set up when that is the reason.
	Problem string `json:"problem,omitempty"`
	Connect string `json:"connect,omitempty"`
}

// target is the open repository of a fix.
type target struct {
	host codehost.Host
	acc  codehost.Account
	info *codehost.RepoInfo
	root string
}

func (s *Service) target(ctx context.Context, r *Record) (*target, error) {
	p, err := s.Findings.Project(ctx, r.ProjectID)
	if err != nil {
		return nil, err
	}
	h, acc, err := s.open(ctx, verify.Inspect(ctx, p.Root, orText(r.Remote, "origin")).Remote)
	if err != nil {
		return nil, err
	}
	if r.Pull != nil && !strings.EqualFold(h.Repo(), r.Pull.Repo) {
		return nil, core.Refused("the %s remote now points at %s, but %s #%d is in %s. Nothing was changed", orText(r.Remote, "origin"), h.Repo(), r.Pull.Host.Request(), r.Pull.Number, r.Pull.Repo)
	}
	info, err := h.Info(ctx)
	if err != nil {
		return nil, err
	}
	return &target{h, acc, info, p.Root}, nil
}

// canOpen checks everything that can be checked before a branch is published.
func (s *Service) canOpen(ctx context.Context, r *Record, t *target) error {
	k := t.host.Kind()
	switch {
	case r.Status == StatusMerged:
		return core.Usage("%s #%d is merged already: %s", r.Pull.Host.Request(), r.Pull.Number, r.Pull.URL)
	case r.Status == StatusOpened:
		return core.Usage("%s #%d is open already: %s", r.Pull.Host.Request(), r.Pull.Number, r.Pull.URL)
	case r.Status != StatusReady || r.Result == nil || r.Winner() == nil:
		return core.Usage("only a fix that is ready can be proposed. The last one for %s: %s", r.FindingID, strings.ToLower(r.Status.Label()))
	case t.info.Archived:
		return core.Refused("%s is archived on %s, so nothing can be proposed there", t.host.Repo(), k.Name())
	}
	if _, err := verify.Git(ctx, t.root, "rev-parse", "--verify", "--quiet", r.Result.Commit+"^{commit}"); err != nil && r.Pushed == "" {
		return core.Usage("the commit of this fix (%s) is not in %s any more. Make the fix again with kestiro fix %s", short(r.Result.Commit), t.root, r.FindingID)
	}
	there, err := t.host.HasCommit(ctx, r.Result.Base)
	if err != nil {
		return err
	}
	if !there {
		return core.Usage("the fix builds on commit %s, which is not on %s yet. Push your branch first, then try again", short(r.Result.Base), k.Name())
	}
	return nil
}

// Preview says what opening the pull request of a fix would do. A reason why
// it cannot be done is in Plan.Problem, not an error.
func (s *Service) Preview(ctx context.Context, id string) (*Plan, error) {
	r, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	pl := &Plan{HostName: codehost.Kind("").Name(), Request: codehost.Kind("").Request(), Title: r.Title, Draft: true}
	if r.Result != nil {
		pl.Branch, pl.Onto = orText(r.PushedTo, r.Result.Branch), r.Result.DefaultBranch
	}
	p, err := s.Findings.Project(ctx, r.ProjectID)
	if err != nil {
		return nil, err
	}
	if rem, ok := codehost.ParseRemote(verify.Inspect(ctx, p.Root, orText(r.Remote, "origin")).Remote); ok {
		pl.Repo, pl.Host = rem.Path, rem.Kind
		if rem.Kind != "" {
			pl.HostName, pl.Request = rem.Kind.Name(), rem.Kind.Request()
		}
	}
	if err := s.notStopped(ctx); err != nil {
		pl.Problem = redact.String(err.Error())
		return pl, nil
	}
	t, err := s.target(ctx, r)
	if err == nil {
		k := t.host.Kind()
		pl.Host, pl.HostName, pl.Request, pl.Repo, pl.WebURL, pl.Account, pl.Onto = k, k.Name(), k.Request(), t.host.Repo(), t.info.WebURL, t.acc.Source, t.info.DefaultBranch
		err = s.canOpen(ctx, r, t)
	}
	if err != nil {
		pl.Problem = redact.String(err.Error())
		var nc *codehost.NotConnected
		if errors.As(err, &nc) {
			pl.Connect = string(nc.Kind)
		}
	}
	return pl, nil
}

// OpenPull publishes the fix on a new branch and opens a draft pull request.
// by is the person who asked for it, or Kestiro when a rule allowed it.
func (s *Service) OpenPull(ctx context.Context, id, by string, draft bool) (*Record, error) {
	if err := s.notStopped(ctx); err != nil {
		return nil, err
	}
	free, err := s.hold(ctx, id)
	if err != nil {
		return nil, err
	}
	defer free()
	r, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	t, err := s.target(ctx, r)
	if err != nil {
		return r, err
	}
	if err := s.canOpen(ctx, r, t); err != nil {
		return r, err
	}
	base := r.Result.Branch
	p := fix.Proposal{Host: t.host, Root: t.root, Base: r.Result.Base, Commit: r.Result.Commit, Branch: orText(r.PushedTo, base), Protected: r.Protected,
		Title: r.Title, Body: r.Body, Draft: draft, Pushed: r.Pushed, Status: fix.StatusLine(r.FindingID, r.Result.Shown)}
	var pr *fix.PRInfo
	for n := 2; ; n++ {
		pr, err = fix.Propose(ctx, p)
		// A branch with this name from an earlier fix is never overwritten.
		if !errors.Is(err, codehost.ErrBranchExists) || n > 20 {
			break
		}
		p.Branch, p.Pushed = fmt.Sprintf("%s-%d", base, n), ""
	}
	if err != nil {
		var pushed *fix.PushedError
		r2, uerr := s.Update(ctx, id, func(r *Record) error {
			if errors.As(err, &pushed) {
				r.Pushed, r.PushedTo = pushed.Commit, pushed.Branch
			}
			return nil
		})
		if uerr != nil {
			return r, errors.Join(err, uerr)
		}
		_ = s.event(ctx, r2, by, "pr_failed", fmt.Sprintf("Could not open the %s: %v", t.host.Kind().Request(), err))
		return r2, err
	}
	now := s.now()
	r, err = s.Update(ctx, id, func(r *Record) error {
		r.Pull = &Pull{PRInfo: *pr, State: codehost.PullOpen, Title: r.Title, CheckedAt: now, OpenedAt: now, OpenedBy: by}
		r.Status, r.Pushed, r.PushedTo, r.Error = StatusOpened, "", "", ""
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("the %s is open (%s), but it could not be saved: %w", t.host.Kind().Request(), pr.URL, err)
	}
	s.finding(ctx, r, core.StatusFixing, fmt.Sprintf("fix proposed in %s #%d (%s)", t.host.Kind().Request(), pr.Number, pr.Branch), by)
	return r, s.event(ctx, r, by, "pr_opened", fmt.Sprintf("Opened %s #%d for %s: %s", t.host.Kind().Request(), pr.Number, r.FindingID, pr.URL))
}

// finding moves the finding of a fix, and those the same upgrade also closes.
func (s *Service) finding(ctx context.Context, r *Record, to core.FindingStatus, reason, by string) {
	uids := []string{r.FindingUID}
	if w := r.Winner(); w != nil && w.Upgrade != nil {
		uids = append(uids, w.Upgrade.AlsoFixes...)
	}
	for _, uid := range uids {
		f, err := s.Findings.Get(ctx, r.ProjectID, uid)
		if err != nil || f.Status == core.StatusAccepted || f.Status == core.StatusNotReproduced || f.Status == to {
			continue // a person's decision stays
		}
		_, _ = s.Findings.UpdateStatus(ctx, r.ProjectID, uid, findings.StatusChange{To: to, Reason: reason, Actor: by})
	}
}

// Refresh reads the pull request of a fix (or of its undo) from the host. A
// merge does not close the finding: only a check that no longer finds the flaw
// does.
func (s *Service) Refresh(ctx context.Context, id string) (*Record, error) {
	r, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	undoOpen := r.Undo != nil && r.Undo.Pull != nil && r.Undo.Pull.State == codehost.PullOpen
	if r.Pull == nil || r.Status != StatusOpened && !undoOpen {
		return r, nil
	}
	t, err := s.target(ctx, r)
	if err != nil {
		return r, err
	}
	if undoOpen {
		p, checks, err := look(ctx, t.host, r.Undo.Pull.Number)
		if err != nil {
			return r, err
		}
		was := r.Undo.Pull.State
		r, err = s.Update(ctx, id, func(r *Record) error {
			r.Undo.Pull.take(p, checks, s.now())
			if p.State == codehost.PullMerged {
				r.Status = StatusUndone
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if was != p.State && p.State == codehost.PullMerged {
			s.finding(ctx, r, core.StatusOpen, "the fix was taken back", r.Undo.By)
			return r, s.event(ctx, r, r.Undo.By, "undone", "The fix for "+r.FindingID+" was taken back")
		}
		if was != p.State {
			return r, s.event(ctx, r, Kestiro, "undo_closed", "The change that takes the fix back was closed, so the fix stays")
		}
		return r, nil
	}
	p, checks, err := look(ctx, t.host, r.Pull.Number)
	if err != nil {
		return r, err
	}
	r, err = s.Update(ctx, id, func(r *Record) error {
		r.Pull.take(p, checks, s.now())
		switch p.State {
		case codehost.PullMerged:
			r.Status = StatusMerged
		case codehost.PullClosed:
			r.Status = StatusClosed
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	what := fmt.Sprintf("%s #%d", r.Pull.Host.Request(), r.Pull.Number)
	if p.State != codehost.PullOpen {
		s.unask(ctx, r, Kestiro, what+" is not open any more")
	}
	switch p.State {
	case codehost.PullMerged:
		return r, s.event(ctx, r, r.Pull.Host.Name(), "merged", fmt.Sprintf("%s for %s was merged. After you deploy it, check it with kestiro fix deployed", upper(what), r.FindingID))
	case codehost.PullClosed:
		s.finding(ctx, r, core.StatusOpen, what+" was closed without merging", Kestiro)
		return r, s.event(ctx, r, r.Pull.Host.Name(), "closed", fmt.Sprintf("%s for %s was closed without merging", upper(what), r.FindingID))
	}
	return r, nil
}

// unask takes back a question about a fix that nobody has to answer any more.
func (s *Service) unask(ctx context.Context, r *Record, by, why string) {
	if r.ApprovalID != "" && s.Approvals != nil {
		_, _ = s.Approvals.Cancel(ctx, r.ApprovalID, by, why) // it may be answered already
	}
}

func look(ctx context.Context, h codehost.Host, number int) (*codehost.Pull, *codehost.Checks, error) {
	p, err := h.Pull(ctx, number)
	if err != nil {
		return nil, nil, err
	}
	if p.State != codehost.PullOpen {
		return p, nil, nil
	}
	c, err := h.Checks(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	return p, c, nil
}

func (p *Pull) take(n *codehost.Pull, c *codehost.Checks, now time.Time) {
	p.State, p.Draft, p.Blocked, p.MergeSHA, p.CheckedAt = n.State, n.Draft, redact.String(n.Blocked), n.MergeSHA, now
	if c != nil {
		p.Checks = c
	}
	if n.URL != "" {
		p.URL = n.URL
	}
}

// Undo takes a fix back with one step: a branch that is only local is deleted,
// an open pull request is closed, and for a merged one a pull request is
// opened that puts the files back. Nothing is ever written to the default
// branch directly.
func (s *Service) Undo(ctx context.Context, id, by string) (*Record, error) {
	if err := s.notStopped(ctx); err != nil {
		return nil, err
	}
	free, err := s.hold(ctx, id)
	if err != nil {
		return nil, err
	}
	defer free()
	r, err := s.Refresh(ctx, id) // it may have been merged in the meantime
	if err != nil {
		return r, err
	}
	if r.Undo != nil && !(r.Undo.Pull != nil && r.Undo.Pull.State == codehost.PullClosed) {
		return r, core.Usage("this fix is being taken back already: %s", r.Undo.Text)
	}
	u := &Undo{By: by, At: s.now()}
	switch r.Status {
	case StatusReady, StatusWaiting:
		p, err := s.Findings.Project(ctx, r.ProjectID)
		if err != nil {
			return r, err
		}
		u.Kind, u.Text = "branch_deleted", "The local branch "+r.Result.Branch+" was deleted"
		head, err := verify.Git(ctx, p.Root, "rev-parse", "--verify", "--quiet", "refs/heads/"+r.Result.Branch)
		switch {
		case err != nil:
			u.Text = "The local branch " + r.Result.Branch + " was gone already"
		case strings.TrimSpace(head) != r.Result.Commit:
			return r, core.Refused("somebody added commits to %s after the fix was made, so it was not deleted. Delete the branch yourself if you do not need it", r.Result.Branch)
		default:
			if _, err := verify.Git(ctx, p.Root, "branch", "-D", r.Result.Branch); err != nil {
				return r, core.Refused("the branch %s could not be deleted: %v. Switch to another branch first", r.Result.Branch, err)
			}
		}
		if r.Pushed != "" {
			// An earlier try published the branch, but could not propose it.
			u.Text += ". The branch " + r.PushedTo + " is still on " + s.hostName(ctx, r) + ": delete it there if nobody needs it"
		}
	case StatusOpened:
		t, err := s.target(ctx, r)
		if err != nil {
			return r, err
		}
		if err := t.host.ClosePull(ctx, r.Pull.Number); err != nil {
			return r, err
		}
		u.Kind, u.Text = "pull_closed", fmt.Sprintf("%s #%d was closed", upper(r.Pull.Host.Request()), r.Pull.Number)
	case StatusMerged:
		p, err := s.revert(ctx, r, by)
		if err != nil {
			return r, err
		}
		u.Kind, u.Pull = "revert_pull", p
		u.Text = fmt.Sprintf("%s #%d takes the fix back when you merge it", upper(p.Host.Request()), p.Number)
	default:
		return r, core.Usage("there is nothing to take back. The last fix for %s: %s", r.FindingID, strings.ToLower(r.Status.Label()))
	}
	s.unask(ctx, r, by, "the fix was taken back")
	r, err = s.Update(ctx, id, func(r *Record) error {
		r.Undo = u
		if u.Pull == nil {
			r.Status, r.ApprovalID = StatusUndone, ""
			if r.Pull != nil {
				r.Pull.State = codehost.PullClosed
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	kind := "undone"
	if u.Pull != nil {
		kind = "undo_opened"
	} else {
		s.finding(ctx, r, core.StatusOpen, "the fix was taken back", by)
	}
	return r, s.event(ctx, r, by, kind, u.Text)
}

// hostName is what people call the place where the project's code is.
func (s *Service) hostName(ctx context.Context, r *Record) string {
	if p, err := s.Findings.Project(ctx, r.ProjectID); err == nil {
		if rem, ok := codehost.ParseRemote(verify.Inspect(ctx, p.Root, orText(r.Remote, "origin")).Remote); ok {
			return rem.Kind.Name()
		}
	}
	return codehost.Kind("").Name()
}

// revert opens a pull request that takes a merged fix out again. It builds on
// the branch as it is now and removes only what the fix changed.
func (s *Service) revert(ctx context.Context, r *Record, by string) (*Pull, error) {
	if len(r.Files) == 0 {
		return nil, core.Usage("Kestiro does not know which files this fix changed, so it cannot take them back. Use the revert button on %s", r.Pull.Host.Name())
	}
	t, err := s.target(ctx, r)
	if err != nil {
		return nil, err
	}
	onto := orText(r.Pull.Base, t.info.DefaultBranch)
	b, err := t.host.Branch(ctx, onto)
	if err != nil {
		return nil, err
	}
	read := func(ref, path string) ([]byte, bool, error) {
		c, err := t.host.ReadFile(ctx, ref, path)
		if codehost.IsNotFound(err) {
			return nil, false, nil
		}
		return c, err == nil, err
	}
	cs := codehost.CommitSpec{Message: "Take back the fix for " + r.FindingID + "\n\nThis takes back " + r.Pull.URL + "\n",
		Author: &codehost.Signature{Name: "Kestiro", Email: "fix@kestiro.io", Date: s.now()}}
	for _, f := range r.Files {
		now, isNow, err := read(b.SHA, f.Path)
		if err != nil {
			return nil, err
		}
		var before, after []byte
		if f.Before {
			if before, _, err = read(r.Result.Base, f.Path); err != nil {
				return nil, err
			}
		}
		if f.After {
			if after, _, err = read(r.Pull.HeadSHA, f.Path); err != nil {
				return nil, err
			}
		}
		ch, change, err := takeBack(ctx, f, before, after, now, isNow)
		if err != nil {
			return nil, err
		}
		if change {
			cs.Files = append(cs.Files, ch)
		}
	}
	if len(cs.Files) == 0 {
		return nil, core.Usage("%s has none of this fix any more, so there is nothing to take back", onto)
	}
	branch := "kestiro/undo-" + r.FindingID
	var push *codehost.PushResult
	for n := 2; ; n++ {
		if err := fix.CheckBranch(branch, t.info.DefaultBranch, r.Protected); err != nil {
			return nil, err
		}
		push, err = t.host.PushBranch(ctx, codehost.PushRequest{Branch: branch, BaseSHA: b.SHA, Commits: []codehost.CommitSpec{cs}, Protected: r.Protected})
		if !errors.Is(err, codehost.ErrBranchExists) || n > 20 {
			break
		}
		branch = fmt.Sprintf("kestiro/undo-%s-%d", r.FindingID, n)
	}
	if err != nil {
		return nil, err
	}
	title := fmt.Sprintf("%sTake back the fix for %s", codehost.TitlePrefix, r.FindingID)
	names := make([]string, 0, len(cs.Files))
	for _, f := range cs.Files {
		names = append(names, "`"+f.Path+"`")
	}
	body := fmt.Sprintf("%s asked Kestiro to take back #%d.\n\n**After you merge this, the flaw is there again:** %s (%s).\n\nFiles: %s. Only the lines that the fix changed are put back; later changes by others stay.\n",
		by, r.Pull.Number, r.FindingTitle, r.FindingID, strings.Join(names, ", "))
	pr, err := t.host.OpenPull(ctx, codehost.NewPull{Title: title, Head: branch, Base: onto, Body: body})
	if err != nil {
		return nil, &fix.PushedError{Branch: branch, Commit: push.HeadSHA, Err: err}
	}
	now := s.now()
	return &Pull{PRInfo: fix.PRInfo{Host: t.host.Kind(), Repo: t.host.Repo(), Number: pr.Number, URL: pr.URL, Draft: pr.Draft, Branch: branch, Base: onto, HeadSHA: push.HeadSHA},
		State: codehost.PullOpen, Title: title, CheckedAt: now, OpenedAt: now, OpenedBy: by}, nil
}

// takeBack works out one file of a revert.
func takeBack(ctx context.Context, f ChangedFile, before, after, now []byte, isNow bool) (ch codehost.FileChange, change bool, err error) {
	changed := func() error {
		return core.Refused("%s was changed in the same place after the fix, so it cannot be taken back automatically. Take it back by hand", f.Path)
	}
	switch {
	case !f.Before && !isNow, f.Before && isNow && bytes.Equal(now, before):
		return ch, false, nil // gone or put back already
	case !f.Before && bytes.Equal(now, after):
		return codehost.FileChange{Path: f.Path, Delete: true}, true, nil
	case !f.Before, f.After && !isNow:
		return ch, false, changed() // somebody built on the new file, or removed it
	case !f.After && !isNow, bytes.Equal(now, after):
		return codehost.FileChange{Path: f.Path, Content: before, Executable: f.ExecBefore}, true, nil
	case !f.After:
		return ch, false, changed()
	}
	merged, ok, err := mergeFile(ctx, now, after, before)
	if err != nil {
		return ch, false, err
	}
	if !ok {
		return ch, false, changed()
	}
	return codehost.FileChange{Path: f.Path, Content: merged, Executable: f.ExecAfter}, !bytes.Equal(merged, now), nil
}

// mergeFile puts the change from base to other into ours.
func mergeFile(ctx context.Context, ours, base, other []byte) (merged []byte, ok bool, err error) {
	dir, err := os.MkdirTemp("", "kestiro-undo-")
	if err != nil {
		return nil, false, err
	}
	defer os.RemoveAll(dir)
	args := []string{"merge-file", "-p", "-q"}
	for i, b := range [][]byte{ours, base, other} {
		p := filepath.Join(dir, fmt.Sprint(i))
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return nil, false, err
		}
		args = append(args, p)
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return nil, false, nil // conflicts, or not text
	}
	return out, err == nil, err
}

func short(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}

func upper(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
