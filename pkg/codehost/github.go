// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost

import (
	"context"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/github"
)

type gitHubHost struct {
	c           *github.Client
	owner, name string
}

func newGitHub(base, token, repo string, hc *http.Client) (Host, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return nil, core.Usage("%q is not a GitHub repository (owner/name)", repo)
	}
	return &gitHubHost{c: github.New(base, token, hc), owner: owner, name: name}, nil
}

func (h *gitHubHost) Kind() Kind   { return GitHub }
func (h *gitHubHost) Repo() string { return h.owner + "/" + h.name }

func (h *gitHubHost) Info(ctx context.Context) (*RepoInfo, error) {
	r, err := h.c.Repo(ctx, h.owner, h.name)
	if err != nil {
		return nil, err
	}
	return &RepoInfo{FullName: r.FullName, DefaultBranch: r.DefaultBranch, WebURL: r.HTMLURL, Archived: r.Archived}, nil
}

func (h *gitHubHost) Branch(ctx context.Context, name string) (*Branch, error) {
	b, err := h.c.Branch(ctx, h.owner, h.name, name)
	if err != nil {
		return nil, err
	}
	return &Branch{Name: b.Name, SHA: b.Commit.SHA, Protected: b.Protected}, nil
}

func (h *gitHubHost) HasCommit(ctx context.Context, sha string) (bool, error) {
	_, err := h.c.GitCommit(ctx, h.owner, h.name, sha)
	if IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func (h *gitHubHost) ReadFile(ctx context.Context, ref, path string) ([]byte, error) {
	return h.c.File(ctx, h.owner, h.name, ref, path)
}

func (h *gitHubHost) CheckBranch(ctx context.Context, branch string, protected []string) (string, bool, error) {
	return guard(ctx, h, branch, protected)
}

func (h *gitHubHost) PushBranch(ctx context.Context, p PushRequest) (*PushResult, error) {
	if _, err := prepush(ctx, h, p); err != nil {
		return nil, err
	}
	r, err := h.c.PushBranch(ctx, github.PushRequest{Owner: h.owner, Repo: h.name, Branch: p.Branch, BaseSHA: p.BaseSHA, Commits: p.Commits, Protected: p.Protected})
	if err != nil {
		return nil, err
	}
	return &PushResult{Branch: r.Branch, HeadSHA: r.HeadSHA, Commits: r.Commits, DefaultBranch: r.DefaultBranch}, nil
}

func (h *gitHubHost) OpenPull(ctx context.Context, p NewPull) (*Pull, error) {
	p, err := titled(p)
	if err != nil {
		return nil, err
	}
	np := github.NewPull{Title: p.Title, Head: p.Head, Base: p.Base, Body: p.Body, Draft: p.Draft}
	pr, err := h.c.CreatePull(ctx, h.owner, h.name, np)
	if err != nil && p.Draft && statusOf(err) == http.StatusUnprocessableEntity && strings.Contains(strings.ToLower(err.Error()), "draft") {
		// Some plans have no draft pull requests in private repositories.
		np.Draft = false
		pr, err = h.c.CreatePull(ctx, h.owner, h.name, np)
	}
	if err != nil {
		return nil, err
	}
	return &Pull{Number: pr.Number, URL: pr.HTMLURL, Title: pr.Title, State: PullOpen, Draft: pr.Draft, Branch: p.Head, Base: p.Base}, nil
}

func (h *gitHubHost) Pull(ctx context.Context, number int) (*Pull, error) {
	d, err := h.c.Pull(ctx, h.owner, h.name, number)
	if err != nil {
		return nil, err
	}
	p := &Pull{Number: d.Number, URL: d.HTMLURL, Title: d.Title, State: PullOpen, Draft: d.Draft, Branch: d.Head.Ref, Base: d.Base.Ref, HeadSHA: d.Head.SHA}
	if d.Head.Repo == nil {
		p.from = "a repository that is gone"
	} else if !strings.EqualFold(d.Head.Repo.FullName, h.Repo()) {
		p.from = d.Head.Repo.FullName
	}
	switch {
	case d.Merged:
		p.State, p.MergeSHA = PullMerged, d.MergeCommitSHA
		return p, nil
	case d.State == "closed":
		p.State = PullClosed
		return p, nil
	}
	switch d.MergeableState {
	case "clean", "has_hooks", "unstable": // unstable: a check that is not required failed; Checks says so
	case "draft":
	case "dirty":
		p.Blocked = "it conflicts with " + d.Base.Ref
	case "behind":
		p.Blocked = "the rules of " + d.Base.Ref + " ask for a branch that is up to date"
	case "blocked":
		p.Blocked = "the rules of " + d.Base.Ref + " are not met yet (for example a review or a required check)"
	default:
		p.Unknown = true
	}
	return p, nil
}

func (h *gitHubHost) Ready(ctx context.Context, number int) error {
	return h.c.MarkReady(ctx, h.owner, h.name, number)
}

func (h *gitHubHost) ClosePull(ctx context.Context, number int) error {
	return h.c.ClosePull(ctx, h.owner, h.name, number)
}

func (h *gitHubHost) Comment(ctx context.Context, number int, body string) error {
	return h.c.CommentPull(ctx, h.owner, h.name, number, body)
}

func (h *gitHubHost) SetStatus(ctx context.Context, sha string, s Status) error {
	state := map[string]string{CheckPassed: "success", CheckFailed: "failure"}[s.State]
	if state == "" {
		state = "pending"
	}
	return h.c.CreateStatus(ctx, h.owner, h.name, sha, github.CommitStatus{State: state, Context: StatusContext, Description: clip(s.Description, 130), TargetURL: s.URL})
}

func (h *gitHubHost) Checks(ctx context.Context, p *Pull) (*Checks, error) {
	st, runs, err := h.c.CommitChecks(ctx, h.owner, h.name, p.HeadSHA)
	if err != nil {
		return nil, err
	}
	var items []Check
	for _, s := range st {
		if s.Context == StatusContext {
			continue
		}
		items = append(items, Check{Name: s.Context, URL: s.TargetURL, State: word(s.State, "success", "", "pending")})
	}
	for _, r := range runs {
		c := Check{Name: r.Name, URL: r.HTMLURL, State: CheckRunning}
		if r.Status == "completed" {
			switch r.Conclusion {
			case "success":
				c.State = CheckPassed
			case "skipped", "neutral": // ran nothing: says nothing
				c.State = CheckNone
			default:
				c.State = CheckFailed
			}
		}
		items = append(items, c)
	}
	return sumChecks(items), nil
}

// word maps a host's state to ours; what is neither passed, skipped nor
// running is failed.
func word(s, passed, skipped string, running ...string) string {
	switch {
	case s == passed:
		return CheckPassed
	case s != "" && s == skipped:
		return CheckNone
	}
	for _, r := range running {
		if s == r {
			return CheckRunning
		}
	}
	return CheckFailed
}

func (h *gitHubHost) Merge(ctx context.Context, number int, m MergeRequest) (*Pull, error) {
	p, err := settled(ctx, h, number)
	if err != nil {
		return nil, err
	}
	if err := mergeable(p, m); err != nil {
		return nil, err
	}
	if err := h.c.Merge(ctx, h.owner, h.name, number, m.HeadSHA, m.Message); err != nil {
		return nil, err
	}
	return h.Pull(ctx, number)
}
