// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify"
)

// Ways a fix was shown to work (FIX-003).
const (
	// ShownByTest: a test failed before the change and passes after it.
	ShownByTest = "failing_test"
	// ShownByCheck: the check that found the flaw finds it no more. It is used
	// for secrets, settings and package versions, where no test can fail first.
	ShownByCheck = "own_check"
	// ShownByNothing: nobody could write a failing test. The fix may be right,
	// but nothing shows it, so it is never merged without a person.
	ShownByNothing = "none"
)

// ShownText is the customer wording.
func ShownText(s string) string {
	switch s {
	case ShownByTest:
		return "A test failed before the fix and passes after it"
	case ShownByCheck:
		return "The check that found the flaw does not find it any more"
	}
	return "No failing test: nothing shows that the flaw is gone"
}

// shownBy says how a candidate was shown to work.
func shownBy(kind scan.Kind, reg *RegressionInfo, c *Candidate) string {
	switch {
	case reg != nil && reg.FailedBefore && c.RegressionPassed != nil && *c.RegressionPassed:
		return ShownByTest
	case c.ProofGone != nil && *c.ProofGone && kind != scan.KindCode:
		return ShownByCheck
	}
	return ShownByNothing
}

// PRInfo is the opened pull request (or merge request).
type PRInfo struct {
	// Host is the product: github, gitlab, bitbucket or azure_devops.
	Host    codehost.Kind `json:"host,omitempty"`
	Repo    string        `json:"repo"`
	Number  int           `json:"number"`
	URL     string        `json:"url"`
	Draft   bool          `json:"draft"`
	Branch  string        `json:"branch,omitempty"`
	Base    string        `json:"base,omitempty"`
	HeadSHA string        `json:"head_commit,omitempty"`
}

// Proposal is a finished fix that is to be proposed on a code host.
type Proposal struct {
	Host codehost.Host
	// Root is a folder of the Git repository that has the commits.
	Root string
	// Base is the commit the fix builds on and Commit its newest commit.
	Base, Commit string
	Branch       string
	// Onto is the branch to merge into ("" is the default branch).
	Onto      string
	Protected []string
	Title     string
	Body      string
	Draft     bool
	// Pushed is what an earlier try published on Branch. When the branch still
	// is there with it, it is used.
	Pushed string
	// Description of Kestiro's own status on the commit ("" sets none).
	Status string
}

// PushedError means that the branch is on the host, but the pull request could
// not be opened. Commit is what the next try needs.
type PushedError struct {
	Branch, Commit string
	Err            error
}

func (e *PushedError) Error() string {
	return fmt.Sprintf("the branch %s is published, but the change could not be proposed: %v", e.Branch, e.Err)
}
func (e *PushedError) Unwrap() error { return e.Err }

// Propose publishes the fix as a new branch and opens a pull request for it. It
// never writes to a default, protected or existing branch.
func Propose(ctx context.Context, p Proposal) (*PRInfo, error) {
	info, err := p.Host.Info(ctx)
	if err != nil {
		return nil, err
	}
	onto := p.Onto
	if onto == "" {
		onto = info.DefaultBranch
	}
	if err := CheckBranch(p.Branch, info.DefaultBranch, p.Protected); err != nil {
		return nil, err
	}
	head := ""
	if p.Pushed != "" {
		if b, err := p.Host.Branch(ctx, p.Branch); err == nil && strings.EqualFold(b.SHA, p.Pushed) && !b.Protected {
			head = b.SHA
		}
	}
	if head == "" {
		commits, err := commitSpecs(ctx, p.Root, p.Base, p.Commit)
		if err != nil {
			return nil, err
		}
		res, err := p.Host.PushBranch(ctx, codehost.PushRequest{Branch: p.Branch, BaseSHA: p.Base, Commits: commits, Protected: p.Protected})
		if err != nil {
			return nil, err
		}
		head = res.HeadSHA
	}
	pr, err := p.Host.OpenPull(ctx, codehost.NewPull{Title: p.Title, Head: p.Branch, Base: onto, Body: p.Body, Draft: p.Draft})
	if err != nil {
		return nil, &PushedError{Branch: p.Branch, Commit: head, Err: err}
	}
	if p.Status != "" {
		// Many tokens may not set a status. The text of the proposal says the same.
		_ = p.Host.SetStatus(ctx, head, codehost.Status{State: codehost.CheckPassed, Description: p.Status, URL: pr.URL})
	}
	return &PRInfo{Host: p.Host.Kind(), Repo: p.Host.Repo(), Number: pr.Number, URL: pr.URL, Draft: pr.Draft, Branch: p.Branch, Base: onto, HeadSHA: head}, nil
}

// commitSpecs reads the commits base..head for publishing.
func commitSpecs(ctx context.Context, root, base, head string) ([]codehost.CommitSpec, error) {
	top, err := verify.Git(ctx, root, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	list, err := verify.Git(ctx, top, "rev-list", "--reverse", base+".."+head)
	if err != nil {
		return nil, err
	}
	var out []codehost.CommitSpec
	for _, sha := range strings.Fields(list) {
		msg, err := verify.Git(ctx, top, "log", "-1", "--format=%B", sha)
		if err != nil {
			return nil, err
		}
		raw, err := verify.GitBytes(ctx, top, "diff-tree", "-r", "--no-commit-id", "--name-status", "--no-renames", "-z", sha+"^", sha)
		if err != nil {
			return nil, err
		}
		parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		cs := codehost.CommitSpec{Message: msg, Author: &codehost.Signature{Name: "Kestiro", Email: "fix@kestiro.io", Date: time.Now().UTC()}}
		for i := 0; i+1 < len(parts); i += 2 {
			status, p := parts[i], parts[i+1]
			if strings.HasPrefix(status, "D") {
				cs.Files = append(cs.Files, codehost.FileChange{Path: p, Delete: true})
				continue
			}
			content, err := verify.GitBytes(ctx, top, "show", sha+":"+p)
			if err != nil {
				return nil, err
			}
			mode, _ := verify.Git(ctx, top, "ls-tree", "--full-tree", sha, "--", p)
			cs.Files = append(cs.Files, codehost.FileChange{Path: p, Content: content, Executable: strings.HasPrefix(mode, "100755")})
		}
		out = append(out, cs)
	}
	return out, nil
}

// openHost checks, before anything is spent, that the fix can be proposed on
// the project's code host.
func (e *engine) openHost(ctx context.Context) (def string, err error) {
	h := e.o.Host
	if h == nil {
		return "", core.Usage("opening a pull request needs an account on the project's code host; or use --no-pr")
	}
	r, ok := codehost.ParseRemote(e.ri.Remote)
	if !ok || !strings.EqualFold(r.Path, h.Repo()) || r.Kind != "" && r.Kind != h.Kind() {
		return "", core.Usage("the %s remote is on %s (%s), but the fix would go to %s on %s. Use --no-pr to keep the fix on a local branch",
			e.o.Remote, orText(r.Host, "no code host"), r.Path, h.Repo(), h.Kind().Name())
	}
	info, err := h.Info(ctx)
	if err != nil {
		return "", err
	}
	there, err := h.HasCommit(ctx, e.ri.Head)
	if err != nil {
		return "", err
	}
	if !there {
		return "", core.Usage("your current commit %s is not on %s yet. Push your branch first, then run kestiro fix again", e.ri.Head[:10], h.Kind().Name())
	}
	return info.DefaultBranch, nil
}

func orText(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

// WhyNoFix says in one sentence why none of the candidates can be used.
func WhyNoFix(cs []*Candidate) string {
	for _, c := range cs {
		if c.Review != nil && !c.Review.Approved() {
			if why := c.Review.Reason(); why != "" {
				return fmt.Sprintf("The reviewer turned down candidate %d (%.2f): %s", c.N, c.Review.Score, why)
			}
		}
	}
	for _, c := range cs {
		if c.Discarded != "" {
			return fmt.Sprintf("Candidate %d: %s", c.N, cutLine(c.Discarded, 300))
		}
	}
	return ""
}

// StatusLine is Kestiro's word on the commit of a fix.
func StatusLine(id, shown string) string {
	switch shown {
	case ShownByTest:
		return id + ": the new test fails without this fix and passes with it"
	case ShownByCheck:
		return id + ": Kestiro does not find the flaw any more"
	}
	return ""
}

// asPushed reads a PushedError.
func asPushed(err error) (*PushedError, bool) {
	var p *PushedError
	return p, errors.As(err, &p)
}
