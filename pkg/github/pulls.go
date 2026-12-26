// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package github

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// PullDetail is one pull request with everything Kestiro checks before a
// merge.
type PullDetail struct {
	Number         int    `json:"number"`
	NodeID         string `json:"node_id"`
	HTMLURL        string `json:"html_url"`
	State          string `json:"state"`
	Draft          bool   `json:"draft"`
	Merged         bool   `json:"merged"`
	Title          string `json:"title"`
	MergeCommitSHA string `json:"merge_commit_sha"`
	// Mergeable is null while GitHub still works it out.
	Mergeable      *bool  `json:"mergeable"`
	MergeableState string `json:"mergeable_state"`
	Head           struct {
		Ref  string `json:"ref"`
		SHA  string `json:"sha"`
		Repo *struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

func (c *Client) pullPath(owner, repo string, number int) string {
	return fmt.Sprintf("/repos/%s/%s/pulls/%d", esc(owner), esc(repo), number)
}

// Pull reads one pull request.
func (c *Client) Pull(ctx context.Context, owner, repo string, number int) (*PullDetail, error) {
	var p PullDetail
	if err := c.do(ctx, fmt.Sprintf("read pull request #%d", number), http.MethodGet, c.pullPath(owner, repo, number), nil, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// ClosePull closes a pull request without merging it.
func (c *Client) ClosePull(ctx context.Context, owner, repo string, number int) error {
	return c.do(ctx, fmt.Sprintf("close pull request #%d", number), http.MethodPatch, c.pullPath(owner, repo, number), map[string]string{"state": "closed"}, nil)
}

// CommentPull writes a comment on a pull request.
func (c *Client) CommentPull(ctx context.Context, owner, repo string, number int, body string) error {
	return c.do(ctx, fmt.Sprintf("comment on pull request #%d", number), http.MethodPost,
		fmt.Sprintf("/repos/%s/%s/issues/%d/comments", esc(owner), esc(repo), number), map[string]string{"body": body}, nil)
}

// MarkReady takes a pull request out of draft state. GitHub offers this only
// through GraphQL.
func (c *Client) MarkReady(ctx context.Context, owner, repo string, number int) error {
	p, err := c.Pull(ctx, owner, repo, number)
	if err != nil || !p.Draft {
		return err
	}
	gc := *c
	// GitHub Enterprise Server has GraphQL at /api/graphql next to /api/v3.
	gc.BaseURL = strings.TrimSuffix(c.BaseURL, "/v3")
	in := map[string]any{"query": `mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { isDraft } } }`,
		"variables": map[string]string{"id": p.NodeID}}
	var out struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	op := fmt.Sprintf("mark pull request #%d ready", number)
	if err := gc.do(ctx, op, http.MethodPost, "/graphql", in, &out); err != nil {
		return err
	}
	if len(out.Errors) > 0 {
		return &Error{Status: http.StatusUnprocessableEntity, Op: op, Message: c.scrub(clip(out.Errors[0].Message, 300))}
	}
	return nil
}

// Merge merges a pull request when its newest commit is still headSHA. The
// way of merging is the first one the repository allows.
func (c *Client) Merge(ctx context.Context, owner, repo string, number int, headSHA, message string) error {
	var r struct {
		Merge  *bool `json:"allow_merge_commit"`
		Squash *bool `json:"allow_squash_merge"`
		Rebase *bool `json:"allow_rebase_merge"`
	}
	if err := c.do(ctx, "read the repository", http.MethodGet, "/repos/"+esc(owner)+"/"+esc(repo), nil, &r); err != nil {
		return err
	}
	method := "merge"
	no := func(b *bool) bool { return b != nil && !*b }
	if no(r.Merge) {
		if method = "squash"; no(r.Squash) {
			method = "rebase"
		}
	}
	in := map[string]string{"sha": headSHA, "merge_method": method}
	if message != "" && method != "rebase" {
		title, body, _ := strings.Cut(message, "\n")
		in["commit_title"], in["commit_message"] = title, strings.TrimSpace(body)
	}
	var out struct {
		Merged  bool   `json:"merged"`
		Message string `json:"message"`
	}
	op := fmt.Sprintf("merge pull request #%d", number)
	if err := c.do(ctx, op, http.MethodPut, c.pullPath(owner, repo, number)+"/merge", in, &out); err != nil {
		return err
	}
	if !out.Merged {
		return &Error{Status: http.StatusConflict, Op: op, Message: c.scrub(clip(out.Message, 300))}
	}
	return nil
}

// File reads one file at a commit or branch.
func (c *Client) File(ctx context.Context, owner, repo, ref, name string) ([]byte, error) {
	var out struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
		SHA      string `json:"sha"`
		Size     int64  `json:"size"`
	}
	p := "/repos/" + esc(owner) + "/" + esc(repo)
	if err := c.do(ctx, "read "+name, http.MethodGet, p+"/contents/"+refPath(name)+"?ref="+url.QueryEscape(ref), nil, &out); err != nil {
		return nil, err
	}
	if out.Type != "file" {
		return nil, core.Usage("%s is not a file on GitHub", name)
	}
	if out.Encoding != "base64" { // files over 1 MB come without their content
		if err := c.do(ctx, "read "+name, http.MethodGet, p+"/git/blobs/"+esc(out.SHA), nil, &out); err != nil {
			return nil, err
		}
	}
	b, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(out.Content, "\n", ""))
	if err != nil {
		return nil, fmt.Errorf("read %s from GitHub: %w", name, err)
	}
	return b, nil
}

// CommitStatus is one status on a commit, in GitHub's words.
type CommitStatus struct {
	State       string `json:"state"` // error, failure, pending, success
	Context     string `json:"context"`
	Description string `json:"description,omitempty"`
	TargetURL   string `json:"target_url,omitempty"`
}

// CreateStatus sets a commit status.
func (c *Client) CreateStatus(ctx context.Context, owner, repo, sha string, s CommitStatus) error {
	return c.do(ctx, "set a status on "+short(sha), http.MethodPost, "/repos/"+esc(owner)+"/"+esc(repo)+"/statuses/"+esc(sha), s, nil)
}

// CheckRun is one check run on a commit.
type CheckRun struct {
	Name       string `json:"name"`
	Status     string `json:"status"`     // queued, in_progress, completed, waiting, requested, pending
	Conclusion string `json:"conclusion"` // success, failure, neutral, cancelled, skipped, timed_out, action_required, stale
	HTMLURL    string `json:"html_url"`
}

// CommitChecks reads the newest status of every context and every check run
// on a commit.
func (c *Client) CommitChecks(ctx context.Context, owner, repo, sha string) ([]CommitStatus, []CheckRun, error) {
	base := "/repos/" + esc(owner) + "/" + esc(repo) + "/commits/" + esc(sha)
	var statuses []CommitStatus
	var runs []CheckRun
	for page := 1; page <= 10; page++ {
		var st struct {
			Statuses []CommitStatus `json:"statuses"`
		}
		if err := c.do(ctx, "read the statuses of "+short(sha), http.MethodGet, fmt.Sprintf("%s/status?per_page=100&page=%d", base, page), nil, &st); err != nil {
			return nil, nil, err
		}
		statuses = append(statuses, st.Statuses...)
		if len(st.Statuses) < 100 {
			break
		}
	}
	for page := 1; page <= 10; page++ {
		var cr struct {
			Runs []CheckRun `json:"check_runs"`
		}
		if err := c.do(ctx, "read the checks of "+short(sha), http.MethodGet, fmt.Sprintf("%s/check-runs?per_page=100&page=%d", base, page), nil, &cr); err != nil {
			return nil, nil, err
		}
		runs = append(runs, cr.Runs...)
		if len(cr.Runs) < 100 {
			break
		}
	}
	return statuses, runs, nil
}
