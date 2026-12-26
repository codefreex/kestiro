// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/github"
)

// Kind is a code host product. The values are the connector ids.
type Kind string

const (
	GitHub    Kind = "github"
	GitLab    Kind = "gitlab"
	Bitbucket Kind = "bitbucket"
	Azure     Kind = "azure_devops"
)

// Kinds in display order.
var Kinds = []Kind{GitHub, GitLab, Bitbucket, Azure}

// Name is the product name.
func (k Kind) Name() string {
	switch k {
	case GitHub:
		return "GitHub"
	case GitLab:
		return "GitLab"
	case Bitbucket:
		return "Bitbucket"
	case Azure:
		return "Azure DevOps"
	}
	return "the code host"
}

// Request is what the host calls a proposed change.
func (k Kind) Request() string {
	if k == GitLab {
		return "merge request"
	}
	return "pull request"
}

// The types every host shares.
type (
	// FileChange is one file in a commit. Delete removes the path.
	FileChange = github.FileChange
	// CommitSpec is one commit to publish.
	CommitSpec = github.CommitSpec
	// Signature is a commit author.
	Signature = github.Signature
)

// TitlePrefix starts every title and BodyFooter ends every text of a change
// Kestiro proposes (04 section 8).
const (
	TitlePrefix = github.TitlePrefix
	BodyFooter  = github.BodyFooter
)

// StatusContext names Kestiro's own commit status. It never counts as the
// project's own checks (see Checks).
const StatusContext = "kestiro/fix"

// RepoInfo is a repository as the host describes it.
type RepoInfo struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	WebURL        string `json:"web_url,omitempty"`
	Archived      bool   `json:"archived,omitempty"`
}

// Branch is a branch on the host.
type Branch struct {
	Name      string `json:"name"`
	SHA       string `json:"sha"`
	Protected bool   `json:"protected"`
}

// NewPull is a change to propose.
type NewPull struct {
	Title string
	Head  string
	Base  string
	Body  string
	Draft bool
}

// Pull states.
const (
	PullOpen   = "open"
	PullMerged = "merged"
	PullClosed = "closed"
)

// Pull is a proposed change (a pull request or merge request).
type Pull struct {
	Number int    `json:"number"`
	URL    string `json:"url"`
	Title  string `json:"title,omitempty"`
	State  string `json:"state"`
	Draft  bool   `json:"draft"`
	Branch string `json:"branch,omitempty"`
	Base   string `json:"base,omitempty"`
	// HeadSHA is the newest commit of the proposal.
	HeadSHA string `json:"head_sha,omitempty"`
	// MergeSHA is the commit the merge made on the base branch.
	MergeSHA string `json:"merge_sha,omitempty"`
	// Blocked says why the host does not allow a merge now, "" when it does.
	// Unknown is true while the host still works that out.
	Blocked string `json:"blocked,omitempty"`
	Unknown bool   `json:"-"`
	// from is the repository the head branch is in, when it is another one.
	from string
}

// FromElsewhere reports whether the change comes from a fork.
func (p *Pull) FromElsewhere() bool { return p.from != "" }

// Check states.
const (
	CheckPassed  = "passed"
	CheckFailed  = "failed"
	CheckRunning = "running"
	CheckNone    = "none"
)

// Check is one of the project's own checks on a commit.
type Check struct {
	Name  string `json:"name"`
	State string `json:"state"`
	URL   string `json:"url,omitempty"`
}

// Checks are the project's own checks on a commit. State is passed only when
// at least one check ran and none failed or is still running. Kestiro's own
// status is left out: it must never be what makes a change look tested.
type Checks struct {
	State string  `json:"state"`
	Items []Check `json:"items,omitempty"`
}

func sumChecks(items []Check) *Checks {
	c := &Checks{State: CheckNone, Items: items}
	for _, it := range items {
		switch {
		case it.State == CheckFailed:
			c.State = CheckFailed
			return c
		case it.State == CheckRunning:
			c.State = CheckRunning
		case c.State == CheckNone && it.State == CheckPassed:
			c.State = CheckPassed
		}
	}
	return c
}

// Status is Kestiro's own word on a commit.
type Status struct {
	// State is passed, failed or running.
	State       string
	Description string
	URL         string
}

// PushRequest publishes commits as a new branch.
type PushRequest struct {
	Branch string
	// BaseSHA is the commit the new commits build on. It must be on the host.
	BaseSHA string
	Commits []CommitSpec
	// Protected are more branch name patterns that must never be written.
	Protected []string
}

// PushResult says what was published.
type PushResult struct {
	Branch        string   `json:"branch"`
	HeadSHA       string   `json:"head_sha"`
	Commits       []string `json:"commits"`
	DefaultBranch string   `json:"default_branch"`
}

// MergeRequest asks the host to merge.
type MergeRequest struct {
	// HeadSHA must still be the newest commit, or the host refuses.
	HeadSHA string
	Message string
}

// Host is one repository on a code host. No implementation ever writes to
// a default or protected branch, moves an existing branch, or turns off a
// rule of the host to merge.
type Host interface {
	Kind() Kind
	// Repo is the repository's path on the host (owner/name).
	Repo() string
	Info(ctx context.Context) (*RepoInfo, error)
	// Branch and ReadFile return an error that IsNotFound knows when the
	// branch or file is not there.
	Branch(ctx context.Context, name string) (*Branch, error)
	HasCommit(ctx context.Context, sha string) (bool, error)
	ReadFile(ctx context.Context, ref, path string) ([]byte, error)
	// CheckBranch refuses (exit 3) a default or protected branch and says
	// whether the branch exists already.
	CheckBranch(ctx context.Context, branch string, protected []string) (defaultBranch string, exists bool, err error)
	PushBranch(ctx context.Context, p PushRequest) (*PushResult, error)
	OpenPull(ctx context.Context, p NewPull) (*Pull, error)
	Pull(ctx context.Context, number int) (*Pull, error)
	// Ready takes a draft out of draft state.
	Ready(ctx context.Context, number int) error
	ClosePull(ctx context.Context, number int) error
	Comment(ctx context.Context, number int, body string) error
	SetStatus(ctx context.Context, sha string, s Status) error
	Checks(ctx context.Context, p *Pull) (*Checks, error)
	Merge(ctx context.Context, number int, m MergeRequest) (*Pull, error)
}

// ErrBranchExists means the branch is already on the host.
var ErrBranchExists = github.ErrBranchExists

// Error is a failed call to a host. Message is safe to show to people.
type Error struct {
	Host    string
	Status  int
	Op      string
	Message string
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("%s refused to %s (HTTP %d)", e.Host, e.Op, e.Status)
	}
	return fmt.Sprintf("%s refused to %s (HTTP %d): %s", e.Host, e.Op, e.Status, e.Message)
}

// IsNotFound reports that the thing asked for is not on the host.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound || github.IsNotFound(err)
}

func statusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	var g *github.Error
	if errors.As(err, &g) {
		return g.Status
	}
	return 0
}

// New opens a repository on a host. base is the address of the host's API
// ("" for the public service), repo the repository's path on it.
func New(kind Kind, base, token, repo string, hc *http.Client) (Host, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	hc = sameHostOnly(hc)
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	switch kind {
	case GitHub:
		return newGitHub(base, token, repo, hc)
	case GitLab:
		return newGitLab(base, token, repo, hc)
	case Bitbucket:
		return newBitbucket(base, token, repo, hc)
	case Azure:
		return newAzure(base, token, repo, hc)
	}
	return nil, core.Usage("Kestiro knows no code host called %q", string(kind))
}

// sameHostOnly refuses to follow an answer to another server, so a token is
// never sent anywhere but to the address the person named.
func sameHostOnly(hc *http.Client) *http.Client {
	c := *hc
	next := hc.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && (req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme) {
			return http.ErrUseLastResponse
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}
	return &c
}

// guard is the check every host makes before it writes a branch. It never
// lets a default or protected branch through.
func guard(ctx context.Context, h Host, branch string, protected []string) (string, bool, error) {
	info, err := h.Info(ctx)
	if err != nil {
		return "", false, err
	}
	name := h.Kind().Name()
	def := info.DefaultBranch
	if info.Archived {
		return def, false, core.Refused("%s is archived, so no fix can be proposed there", info.FullName)
	}
	if branch == "" {
		return def, false, core.Usage("no branch name given")
	}
	if def == "" {
		// Without the default branch nobody can say that this is not it.
		return def, false, core.Refused("%s did not say which branch of %s is the default one, so Kestiro does not write to it", name, info.FullName)
	}
	if strings.EqualFold(branch, def) {
		return def, false, core.Refused("%s is the default branch of %s; Kestiro never writes to it. Fixes go to a new branch", branch, info.FullName)
	}
	if ok, pat := github.MatchProtected(branch, protected); ok {
		return def, false, core.Refused("%s is a protected branch (matches %q in your project settings); Kestiro never writes to it", branch, pat)
	}
	b, err := h.Branch(ctx, branch)
	switch {
	case IsNotFound(err):
		return def, false, nil
	case err != nil:
		return def, false, err
	case b.Protected:
		return def, true, core.Refused("%s is protected on %s; Kestiro never writes to a protected branch", branch, name)
	}
	return def, true, nil
}

// prepush runs guard and the checks on what is to be published.
func prepush(ctx context.Context, h Host, p PushRequest) (string, error) {
	if len(p.Commits) == 0 {
		return "", core.Usage("nothing to publish")
	}
	for _, c := range p.Commits {
		if len(c.Files) == 0 {
			return "", core.Usage("a commit changes no file")
		}
		for _, f := range c.Files {
			if err := checkPath(f.Path); err != nil {
				return "", err
			}
		}
	}
	def, exists, err := h.CheckBranch(ctx, p.Branch, p.Protected)
	if err != nil {
		return "", err
	}
	if exists {
		return "", existsError(p.Branch)
	}
	ok, err := h.HasCommit(ctx, p.BaseSHA)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", core.Usage("commit %s is not on %s yet. Push your current branch first, then try again", short(p.BaseSHA), h.Kind().Name())
	}
	return def, nil
}

func existsError(branch string) error {
	return fmt.Errorf("%s: %w; Kestiro never overwrites a branch. Delete it or choose another name", branch, ErrBranchExists)
}

func checkPath(p string) error {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\r\n\x00") {
		return core.Usage("invalid file path %q in a commit", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
			return core.Usage("invalid file path %q in a commit", p)
		}
	}
	return nil
}

func short(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}

// isSHA reports a full commit id.
func isSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}

// wildcard applies a host's branch rule, where * also matches a slash.
func wildcard(rule, branch string) bool {
	if !strings.ContainsAny(rule, "*?[") {
		return strings.EqualFold(rule, branch)
	}
	ok, err := path.Match(strings.ReplaceAll(rule, "/", "\x01"), strings.ReplaceAll(branch, "/", "\x01"))
	return err == nil && ok
}

// titled gives a proposal the fixed title prefix and closing line.
func titled(p NewPull) (NewPull, error) {
	if p.Head == "" || p.Base == "" || strings.EqualFold(p.Head, p.Base) {
		return p, core.Refused("a change needs a branch other than %s", p.Base)
	}
	if !strings.HasPrefix(p.Title, TitlePrefix) {
		p.Title = TitlePrefix + p.Title
	}
	if !strings.HasSuffix(strings.TrimSpace(p.Body), BodyFooter) {
		p.Body = strings.TrimRight(p.Body, "\n") + "\n\n---\n" + BodyFooter + "\n"
	}
	return p, nil
}

// mergeable is the check every host makes before it merges.
func mergeable(p *Pull, m MergeRequest) error {
	switch {
	case p.State != PullOpen:
		return core.Refused("#%d is %s already", p.Number, p.State)
	case p.FromElsewhere():
		// Somebody else can change that branch at any time.
		return core.Refused("#%d comes from %s; Kestiro merges only its own branches", p.Number, p.from)
	case p.Draft:
		return core.Refused("#%d is still a draft", p.Number)
	case m.HeadSHA == "":
		return core.Usage("say which commit of #%d was checked", p.Number)
	case !strings.EqualFold(p.HeadSHA, m.HeadSHA):
		return core.Refused("#%d changed after it was checked (now at %s, checked at %s), so it was not merged", p.Number, short(p.HeadSHA), short(m.HeadSHA))
	case p.Blocked != "":
		return core.Refused("#%d cannot be merged: %s", p.Number, p.Blocked)
	}
	return nil
}

// settled reads a proposal until the host has worked out whether it can be
// merged, for a short while.
func settled(ctx context.Context, h Host, number int) (*Pull, error) {
	for i := 0; ; i++ {
		p, err := h.Pull(ctx, number)
		if err != nil || !p.Unknown || i >= 10 {
			if err == nil && p.Unknown && p.Blocked == "" {
				p.Blocked = h.Kind().Name() + " has not said yet whether it can be merged; try again in a minute"
			}
			return p, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(settleWait):
		}
	}
}

// settleWait is the pause between two looks (shorter in tests).
var settleWait = time.Second
