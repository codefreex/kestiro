// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package github is a thin client for the parts of the GitHub REST API that
// Kestiro needs to propose fixes (FIX-008): repository and branch lookups,
// the Git data API (blobs, trees, commits, refs) and pull requests.
//
// It never pushes to a default or protected branch: PushBranch checks both
// on the server before it creates anything, and refuses (exit code 3) when
// the branch is either. It never updates an existing branch, so it cannot
// overwrite someone's work.
//
// The token comes from GH_TOKEN or GITHUB_TOKEN, or from Kestiro's key store
// (system keychain) under the name "github". It is sent only in the
// Authorization header and never appears in errors or logs.
package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// DefaultBaseURL is the public GitHub API.
const DefaultBaseURL = "https://api.github.com"

// KeyName is the key store entry that holds a GitHub token.
const KeyName = "github"

// TokenEnv lists the environment variables read for a token, in order.
var TokenEnv = []string{"GH_TOKEN", "GITHUB_TOKEN"}

// KeyLookup reads a stored key (package keys implements it).
type KeyLookup interface {
	Lookup(name string, envNames ...string) (secret, source string, err error)
}

// ErrNoToken means no GitHub token was found.
var ErrNoToken = errors.New("no GitHub token found")

// Token returns a GitHub token and where it came from: GH_TOKEN, then
// GITHUB_TOKEN, then the key store entry "github".
func Token(keys KeyLookup, getenv func(string) string) (token, source string, err error) {
	for _, e := range TokenEnv {
		if v := strings.TrimSpace(getenv(e)); v != "" {
			return v, "environment variable " + e, nil
		}
	}
	if keys != nil {
		if v, src, err := keys.Lookup(KeyName); err == nil && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), src, nil
		}
	}
	return "", "", ErrNoToken
}

// Client talks to one GitHub API endpoint.
type Client struct {
	BaseURL   string
	token     string
	HTTP      *http.Client
	UserAgent string
}

// New returns a client for baseURL ("" means api.github.com).
func New(baseURL, token string, hc *http.Client) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), token: token, HTTP: hc, UserAgent: "kestiro/" + core.Version}
}

// Error is a failed API call. Message is safe to show to people.
type Error struct {
	Status  int
	Op      string
	Message string
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("GitHub refused to %s (HTTP %d)", e.Op, e.Status)
	}
	return fmt.Sprintf("GitHub refused to %s (HTTP %d): %s", e.Op, e.Status, e.Message)
}

// IsNotFound reports a 404.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

func (c *Client) do(ctx context.Context, op, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", c.UserAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("reach GitHub to %s: %s", op, c.scrub(err.Error()))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var ge struct {
			Message string `json:"message"`
			Errors  []struct {
				Message string `json:"message"`
				Code    string `json:"code"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(raw, &ge)
		msg := ge.Message
		for _, x := range ge.Errors {
			if x.Message != "" {
				msg += "; " + x.Message
			} else if x.Code != "" {
				msg += "; " + x.Code
			}
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			msg = "the token was not accepted; check GH_TOKEN or the saved token"
		case http.StatusForbidden:
			if msg == "" {
				msg = "the token lacks permission"
			}
		}
		return &Error{Status: resp.StatusCode, Op: op, Message: c.scrub(clip(msg, 300))}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("read GitHub answer to %s: %w", op, err)
		}
	}
	return nil
}

// scrub removes the token and anything secret-looking from text.
func (c *Client) scrub(s string) string {
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "[token]")
	}
	return redact.String(s)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func esc(s string) string { return url.PathEscape(s) }

func refPath(branch string) string {
	parts := strings.Split(branch, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// Repo is the part of a repository Kestiro reads.
type Repo struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
	HTMLURL       string `json:"html_url"`
	Permissions   struct {
		Push bool `json:"push"`
	} `json:"permissions"`
}

// Repo reads a repository.
func (c *Client) Repo(ctx context.Context, owner, repo string) (*Repo, error) {
	var r Repo
	if err := c.do(ctx, "read the repository", http.MethodGet, "/repos/"+esc(owner)+"/"+esc(repo), nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Branch is a branch and whether it is protected.
type Branch struct {
	Name      string `json:"name"`
	Protected bool   `json:"protected"`
	Commit    struct {
		SHA string `json:"sha"`
	} `json:"commit"`
}

// Branch reads a branch. A missing branch returns an error for which
// IsNotFound is true.
func (c *Client) Branch(ctx context.Context, owner, repo, name string) (*Branch, error) {
	var b Branch
	if err := c.do(ctx, "read branch "+name, http.MethodGet, "/repos/"+esc(owner)+"/"+esc(repo)+"/branches/"+refPath(name), nil, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

// Commit is a Git commit object.
type Commit struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
	Message string `json:"message"`
}

// GitCommit reads a commit through the Git data API.
func (c *Client) GitCommit(ctx context.Context, owner, repo, sha string) (*Commit, error) {
	var cm Commit
	if err := c.do(ctx, "read commit "+short(sha), http.MethodGet, "/repos/"+esc(owner)+"/"+esc(repo)+"/git/commits/"+esc(sha), nil, &cm); err != nil {
		return nil, err
	}
	return &cm, nil
}

// CreateBlob uploads file content and returns its SHA.
func (c *Client) CreateBlob(ctx context.Context, owner, repo string, content []byte) (string, error) {
	in := map[string]string{"content": base64.StdEncoding.EncodeToString(content), "encoding": "base64"}
	var out struct {
		SHA string `json:"sha"`
	}
	if err := c.do(ctx, "upload a file", http.MethodPost, "/repos/"+esc(owner)+"/"+esc(repo)+"/git/blobs", in, &out); err != nil {
		return "", err
	}
	return out.SHA, nil
}

// TreeEntry is one path in a new tree. A nil SHA deletes the path.
type TreeEntry struct {
	Path string  `json:"path"`
	Mode string  `json:"mode"`
	Type string  `json:"type"`
	SHA  *string `json:"sha"`
}

// CreateTree creates a tree on top of baseTree and returns its SHA.
func (c *Client) CreateTree(ctx context.Context, owner, repo, baseTree string, entries []TreeEntry) (string, error) {
	in := map[string]any{"base_tree": baseTree, "tree": entries}
	var out struct {
		SHA string `json:"sha"`
	}
	if err := c.do(ctx, "create a file tree", http.MethodPost, "/repos/"+esc(owner)+"/"+esc(repo)+"/git/trees", in, &out); err != nil {
		return "", err
	}
	return out.SHA, nil
}

// Signature is a commit author or committer.
type Signature struct {
	Name  string    `json:"name"`
	Email string    `json:"email"`
	Date  time.Time `json:"date"`
}

// NewCommit describes a commit to create.
type NewCommit struct {
	Message   string     `json:"message"`
	Tree      string     `json:"tree"`
	Parents   []string   `json:"parents"`
	Author    *Signature `json:"author,omitempty"`
	Committer *Signature `json:"committer,omitempty"`
}

// CreateCommit creates a commit object and returns its SHA.
func (c *Client) CreateCommit(ctx context.Context, owner, repo string, nc NewCommit) (string, error) {
	var out struct {
		SHA string `json:"sha"`
	}
	if err := c.do(ctx, "create a commit", http.MethodPost, "/repos/"+esc(owner)+"/"+esc(repo)+"/git/commits", nc, &out); err != nil {
		return "", err
	}
	return out.SHA, nil
}

// createRef creates refs/heads/<branch>. It never moves an existing ref.
func (c *Client) createRef(ctx context.Context, owner, repo, branch, sha string) error {
	in := map[string]string{"ref": "refs/heads/" + branch, "sha": sha}
	return c.do(ctx, "create branch "+branch, http.MethodPost, "/repos/"+esc(owner)+"/"+esc(repo)+"/git/refs", in, nil)
}

// PullRequest is a created or found pull request.
type PullRequest struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Draft   bool   `json:"draft"`
	Title   string `json:"title"`
	Head    struct {
		Ref string `json:"ref"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

// NewPull describes a pull request to open.
type NewPull struct {
	Title string `json:"title"`
	Head  string `json:"head"`
	Base  string `json:"base"`
	Body  string `json:"body"`
	Draft bool   `json:"draft"`
}

// TitlePrefix starts every pull request title Kestiro opens (04 §8).
const TitlePrefix = "[Kestiro] "

// BodyFooter ends every pull request body Kestiro opens (04 §8).
const BodyFooter = "Found and fixed by Kestiro"

// CreatePull opens a pull request. The title gets the [Kestiro] prefix and
// the body the "Found and fixed by Kestiro" footer when they are missing.
func (c *Client) CreatePull(ctx context.Context, owner, repo string, p NewPull) (*PullRequest, error) {
	if !strings.HasPrefix(p.Title, TitlePrefix) {
		p.Title = TitlePrefix + p.Title
	}
	if !strings.HasSuffix(strings.TrimSpace(p.Body), BodyFooter) {
		p.Body = strings.TrimRight(p.Body, "\n") + "\n\n---\n" + BodyFooter + "\n"
	}
	if p.Head == p.Base {
		return nil, core.Refused("a pull request needs a branch other than %s", p.Base)
	}
	var pr PullRequest
	if err := c.do(ctx, "open the pull request", http.MethodPost, "/repos/"+esc(owner)+"/"+esc(repo)+"/pulls", p, &pr); err != nil {
		return nil, err
	}
	return &pr, nil
}

// FileChange is one file in a commit. Delete removes the path.
type FileChange struct {
	Path       string
	Content    []byte
	Executable bool
	Delete     bool
}

// CommitSpec is one commit to publish.
type CommitSpec struct {
	Message string
	Files   []FileChange
	Author  *Signature
}

// PushRequest publishes commits as a new branch.
type PushRequest struct {
	Owner, Repo string
	// Branch is the new branch name (without refs/heads/).
	Branch string
	// BaseSHA is the commit the new commits build on. It must already be on
	// GitHub (push your branch first).
	BaseSHA string
	Commits []CommitSpec
	// Protected are extra branch name patterns that must never be written
	// (from the project settings), matched with path.Match.
	Protected []string
}

// PushResult says what was published.
type PushResult struct {
	Branch        string   `json:"branch"`
	HeadSHA       string   `json:"head_sha"`
	Commits       []string `json:"commits"`
	DefaultBranch string   `json:"default_branch"`
}

// ErrBranchExists means the branch is already on GitHub.
var ErrBranchExists = errors.New("the branch already exists on GitHub")

// CheckBranch refuses (exit 3) when branch is the repository's default
// branch, a protected branch on GitHub, or matches a protected pattern. It
// returns the default branch and whether the branch already exists.
func (c *Client) CheckBranch(ctx context.Context, owner, repo, branch string, protected []string) (defaultBranch string, exists bool, err error) {
	r, err := c.Repo(ctx, owner, repo)
	if err != nil {
		return "", false, err
	}
	if r.Archived {
		return r.DefaultBranch, false, core.Refused("%s is archived, so no fix can be proposed there", r.FullName)
	}
	if branch == "" {
		return r.DefaultBranch, false, core.Usage("no branch name given")
	}
	if strings.EqualFold(branch, r.DefaultBranch) {
		return r.DefaultBranch, false, core.Refused("%s is the default branch of %s; Kestiro never writes to it. Fixes go to a new branch", branch, r.FullName)
	}
	if ok, pat := MatchProtected(branch, protected); ok {
		return r.DefaultBranch, false, core.Refused("%s is a protected branch (matches %q in your project settings); Kestiro never writes to it", branch, pat)
	}
	b, err := c.Branch(ctx, owner, repo, branch)
	switch {
	case IsNotFound(err):
		return r.DefaultBranch, false, nil
	case err != nil:
		return r.DefaultBranch, false, err
	case b.Protected:
		return r.DefaultBranch, true, core.Refused("%s is protected on GitHub; Kestiro never writes to a protected branch", branch)
	}
	return r.DefaultBranch, true, nil
}

// PushBranch publishes commits as a new branch through the Git data API. It
// refuses default and protected branches and never moves an existing one.
func (c *Client) PushBranch(ctx context.Context, p PushRequest) (*PushResult, error) {
	if len(p.Commits) == 0 {
		return nil, core.Usage("nothing to publish")
	}
	def, exists, err := c.CheckBranch(ctx, p.Owner, p.Repo, p.Branch, p.Protected)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, fmt.Errorf("%s: %w; Kestiro never overwrites a branch. Delete it or choose another name", p.Branch, ErrBranchExists)
	}
	base, err := c.GitCommit(ctx, p.Owner, p.Repo, p.BaseSHA)
	if IsNotFound(err) {
		return nil, core.Usage("commit %s is not on GitHub yet. Push your current branch first, then try again", short(p.BaseSHA))
	}
	if err != nil {
		return nil, err
	}
	parent, tree := base.SHA, base.Tree.SHA
	res := &PushResult{Branch: p.Branch, DefaultBranch: def}
	for _, cs := range p.Commits {
		entries := make([]TreeEntry, 0, len(cs.Files))
		for _, f := range cs.Files {
			if err := checkPath(f.Path); err != nil {
				return nil, err
			}
			mode := "100644"
			if f.Executable {
				mode = "100755"
			}
			e := TreeEntry{Path: f.Path, Mode: mode, Type: "blob"}
			if !f.Delete {
				sha, err := c.CreateBlob(ctx, p.Owner, p.Repo, f.Content)
				if err != nil {
					return nil, err
				}
				e.SHA = &sha
			}
			entries = append(entries, e)
		}
		nt, err := c.CreateTree(ctx, p.Owner, p.Repo, tree, entries)
		if err != nil {
			return nil, err
		}
		sha, err := c.CreateCommit(ctx, p.Owner, p.Repo, NewCommit{Message: cs.Message, Tree: nt, Parents: []string{parent}, Author: cs.Author, Committer: cs.Author})
		if err != nil {
			return nil, err
		}
		res.Commits = append(res.Commits, sha)
		parent, tree = sha, nt
	}
	if err := c.createRef(ctx, p.Owner, p.Repo, p.Branch, parent); err != nil {
		var ge *Error
		if errors.As(err, &ge) && ge.Status == http.StatusUnprocessableEntity {
			return nil, fmt.Errorf("%s: %w", p.Branch, ErrBranchExists)
		}
		return nil, err
	}
	res.HeadSHA = parent
	return res, nil
}

func checkPath(p string) error {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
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

// Remote is a parsed Git remote that points at GitHub.
type Remote struct {
	Host  string `json:"host"`
	Owner string `json:"owner"`
	Repo  string `json:"repo"`
}

// OnGitHubCom reports whether the remote is on github.com itself (and not
// on GitHub Enterprise Server or another Git host). A token is only sent to
// api.github.com for such remotes.
func (r Remote) OnGitHubCom() bool {
	switch strings.ToLower(r.Host) {
	case "github.com", "www.github.com", "ssh.github.com":
		return true
	}
	return false
}

// APIBase is the REST base URL for the remote's host (GitHub Enterprise
// Server uses https://<host>/api/v3). Callers must not send a token to a
// host other than github.com unless the person named that host.
func (r Remote) APIBase() string {
	if r.OnGitHubCom() {
		return DefaultBaseURL
	}
	return "https://" + r.Host + "/api/v3"
}

var (
	scpRemote = regexp.MustCompile(`^(?:[\w.\-]+@)?([\w.\-]+):([\w.\-]+)/([\w.\-]+?)(?:\.git)?/?$`)
)

// ParseRemote reads https, ssh and scp-style GitHub remote URLs.
func ParseRemote(raw string) (Remote, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Remote{}, false
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return Remote{}, false
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) != 2 {
			return Remote{}, false
		}
		repo := strings.TrimSuffix(parts[1], ".git")
		if parts[0] == "" || repo == "" {
			return Remote{}, false
		}
		return Remote{Host: u.Hostname(), Owner: parts[0], Repo: repo}, true
	}
	if m := scpRemote.FindStringSubmatch(raw); m != nil {
		return Remote{Host: m[1], Owner: m[2], Repo: m[3]}, true
	}
	return Remote{}, false
}

// MatchProtected reports whether branch matches one of the patterns
// (path.Match syntax, e.g. "release/*").
func MatchProtected(branch string, patterns []string) (bool, string) {
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.EqualFold(p, branch) {
			return true, p
		}
		if ok, err := path.Match(p, branch); err == nil && ok {
			return true, p
		}
	}
	return false, ""
}
