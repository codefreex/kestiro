// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package githubapi is a small GitHub REST client for pull-request reviews:
// read a pull request and its changed files, list open pull requests (for
// scheduled polling), and post one Kestiro review while replacing the
// earlier one.
//
// The token is sent only in the Authorization header. It is never logged and
// is scrubbed (with anything else secret-looking) from every error. The base
// URL is configurable for GitHub Enterprise Server and for tests.
//
// Posting is an outward action. This package does not decide whether it is
// allowed; callers check the automation level and the explicit opt-in first.
package githubapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost/review"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// DefaultBaseURL is the public GitHub API.
const DefaultBaseURL = "https://api.github.com"

const (
	perPage  = 100
	maxPages = 30 // GitHub lists at most 3000 files of a pull request
)

// Client talks to one GitHub API endpoint.
type Client struct {
	BaseURL   string
	token     string
	HTTP      *http.Client
	UserAgent string
}

// New returns a client for baseURL ("" means api.github.com). The URL must
// use https, or http to a loopback address (tests).
func New(baseURL, token string, hc *http.Client) (*Client, error) {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("the GitHub API address %q is not a valid URL", redact.String(baseURL))
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return nil, fmt.Errorf("the GitHub API address must use https (got %s://%s)", u.Scheme, u.Host)
	}
	if u.User != nil {
		return nil, errors.New("the GitHub API address must not contain a user name or password")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	// Never follow a redirect to another host with the token attached.
	c := *hc
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Host != via[0].URL.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), token: token, HTTP: &c, UserAgent: "kestiro/" + core.Version}, nil
}

func isLoopback(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// Error is a failed API call. Its text is safe to show to people.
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

// StatusOf returns the HTTP status of an API error, or 0.
func StatusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// scrub removes the token and anything secret-looking from text.
func (c *Client) scrub(s string) string {
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "[token]")
	}
	return redact.String(s)
}

func (c *Client) do(ctx context.Context, op, method, path string, q url.Values, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request to %s: %w", op, err)
		}
		body = bytes.NewReader(b)
	}
	u := c.BaseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return fmt.Errorf("build request to %s: %s", op, c.scrub(err.Error()))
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
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var ge struct {
			Message string `json:"message"`
			Errors  []any  `json:"errors"`
		}
		_ = json.Unmarshal(raw, &ge)
		msg := ge.Message
		for _, x := range ge.Errors {
			switch v := x.(type) {
			case string:
				msg += "; " + v
			case map[string]any:
				if m, _ := v["message"].(string); m != "" {
					msg += "; " + m
				} else if code, _ := v["code"].(string); code != "" {
					msg += "; " + code
				}
			}
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			msg = "the token was not accepted; check GH_TOKEN or GITHUB_TOKEN"
		case http.StatusForbidden:
			if msg == "" {
				msg = "the token lacks permission"
			}
		}
		if len(msg) > 300 {
			msg = msg[:300] + "..."
		}
		return &Error{Status: resp.StatusCode, Op: op, Message: c.scrub(msg)}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("read GitHub answer to %s: %w", op, err)
		}
	}
	return nil
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

// repoPath checks owner and repo and returns "/repos/{owner}/{repo}".
func repoPath(owner, repo string) (string, error) {
	if !nameRE.MatchString(owner) || !nameRE.MatchString(repo) || owner == "." || owner == ".." || repo == "." || repo == ".." {
		return "", core.Usage("%q is not a GitHub repository name (use owner/name)", owner+"/"+repo)
	}
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo), nil
}

// User is the author of a review or pull request.
type User struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

// Ref is a pull request's head or base.
type Ref struct {
	Ref string `json:"ref"`
	SHA string `json:"sha"`
}

// Pull is the part of a pull request Kestiro reads.
type Pull struct {
	Number    int       `json:"number"`
	State     string    `json:"state"`
	Title     string    `json:"title"`
	Draft     bool      `json:"draft"`
	HTMLURL   string    `json:"html_url"`
	Head      Ref       `json:"head"`
	Base      Ref       `json:"base"`
	User      User      `json:"user"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Review is a pull request review.
type Review struct {
	ID       int64  `json:"id"`
	Body     string `json:"body"`
	State    string `json:"state"`
	CommitID string `json:"commit_id"`
	HTMLURL  string `json:"html_url"`
	User     User   `json:"user"`
}

// GetPull reads one pull request (head and base commits).
func (c *Client) GetPull(ctx context.Context, owner, repo string, number int) (*Pull, error) {
	rp, err := repoPath(owner, repo)
	if err != nil {
		return nil, err
	}
	var p Pull
	if err := c.do(ctx, "read the pull request", http.MethodGet, rp+"/pulls/"+strconv.Itoa(number), nil, nil, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// pages fetches a paginated list. fetch is called with 1, 2, ... and returns
// the number of entries it got; paging stops at a short page.
func pages(fetch func(page int) (int, error)) error {
	for page := 1; page <= maxPages; page++ {
		n, err := fetch(page)
		if err != nil {
			return err
		}
		if n < perPage {
			return nil
		}
	}
	return nil
}

func pageQuery(page int, extra url.Values) url.Values {
	q := url.Values{}
	for k, v := range extra {
		q[k] = v
	}
	q.Set("per_page", strconv.Itoa(perPage))
	q.Set("page", strconv.Itoa(page))
	return q
}

// ListPullFiles lists every changed file of a pull request with its patch.
func (c *Client) ListPullFiles(ctx context.Context, owner, repo string, number int) ([]review.PRFile, error) {
	rp, err := repoPath(owner, repo)
	if err != nil {
		return nil, err
	}
	var all []review.PRFile
	err = pages(func(page int) (int, error) {
		var got []review.PRFile
		if err := c.do(ctx, "list the pull request's files", http.MethodGet, rp+"/pulls/"+strconv.Itoa(number)+"/files", pageQuery(page, nil), nil, &got); err != nil {
			return 0, err
		}
		all = append(all, got...)
		return len(got), nil
	})
	return all, err
}

// ListReviews lists the reviews of a pull request.
func (c *Client) ListReviews(ctx context.Context, owner, repo string, number int) ([]Review, error) {
	rp, err := repoPath(owner, repo)
	if err != nil {
		return nil, err
	}
	var all []Review
	err = pages(func(page int) (int, error) {
		var got []Review
		if err := c.do(ctx, "list the pull request's reviews", http.MethodGet, rp+"/pulls/"+strconv.Itoa(number)+"/reviews", pageQuery(page, nil), nil, &got); err != nil {
			return 0, err
		}
		all = append(all, got...)
		return len(got), nil
	})
	return all, err
}

// IsKestiroReview reports whether a review body starts with Kestiro's
// marker (replaced reviews carry a different marker and do not match).
func IsKestiroReview(body string) bool {
	return strings.HasPrefix(strings.TrimSpace(body), review.Marker)
}

// FindKestiroReviews returns the reviews that carry Kestiro's marker, in
// the order given. When login is not empty only that author's reviews count,
// so a marker copied into someone else's review is never acted on.
func FindKestiroReviews(rs []Review, login string) []Review {
	var out []Review
	for _, r := range rs {
		if !IsKestiroReview(r.Body) {
			continue
		}
		if login != "" && !strings.EqualFold(r.User.Login, login) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// CreateReview posts a review.
func (c *Client) CreateReview(ctx context.Context, owner, repo string, number int, p *review.Payload) (*Review, error) {
	rp, err := repoPath(owner, repo)
	if err != nil {
		return nil, err
	}
	var r Review
	if err := c.do(ctx, "create the review", http.MethodPost, rp+"/pulls/"+strconv.Itoa(number)+"/reviews", nil, p, &r); err != nil {
		if StatusOf(err) == http.StatusUnprocessableEntity {
			return nil, fmt.Errorf("%w (a comment may point at a line that is not part of the pull request's diff; fetch the changes from GitHub instead of --diff)", err)
		}
		return nil, err
	}
	return &r, nil
}

// UpdateReviewBody replaces a review's body.
func (c *Client) UpdateReviewBody(ctx context.Context, owner, repo string, number int, id int64, body string) error {
	rp, err := repoPath(owner, repo)
	if err != nil {
		return err
	}
	path := rp + "/pulls/" + strconv.Itoa(number) + "/reviews/" + strconv.FormatInt(id, 10)
	return c.do(ctx, "update the earlier review", http.MethodPut, path, nil, map[string]string{"body": body}, nil)
}

// reviewComment is the part of a review comment Kestiro reads.
type reviewComment struct {
	ID int64 `json:"id"`
}

// ListReviewCommentIDs lists the inline comments of one review.
func (c *Client) ListReviewCommentIDs(ctx context.Context, owner, repo string, number int, id int64) ([]int64, error) {
	rp, err := repoPath(owner, repo)
	if err != nil {
		return nil, err
	}
	var ids []int64
	path := rp + "/pulls/" + strconv.Itoa(number) + "/reviews/" + strconv.FormatInt(id, 10) + "/comments"
	err = pages(func(page int) (int, error) {
		var got []reviewComment
		if err := c.do(ctx, "list the earlier review's comments", http.MethodGet, path, pageQuery(page, nil), nil, &got); err != nil {
			return 0, err
		}
		for _, g := range got {
			ids = append(ids, g.ID)
		}
		return len(got), nil
	})
	return ids, err
}

// DeleteReviewComment deletes one inline review comment.
func (c *Client) DeleteReviewComment(ctx context.Context, owner, repo string, commentID int64) error {
	rp, err := repoPath(owner, repo)
	if err != nil {
		return err
	}
	return c.do(ctx, "delete an earlier review comment", http.MethodDelete, rp+"/pulls/comments/"+strconv.FormatInt(commentID, 10), nil, nil, nil)
}

// PostResult says what PostReview did.
type PostResult struct {
	ReviewID        int64    `json:"review_id"`
	HTMLURL         string   `json:"html_url,omitempty"`
	Author          string   `json:"author,omitempty"`
	Comments        int      `json:"comments"`
	Replaced        []int64  `json:"replaced,omitempty"`
	DeletedComments int      `json:"deleted_comments"`
	Notes           []string `json:"notes,omitempty"`
}

// PostReview creates the review, then replaces Kestiro's earlier reviews on
// the same pull request.
//
// GitHub cannot dismiss a COMMENT review, so an earlier review is replaced:
// its body becomes ReplacedBody and its inline comments are deleted. Only
// reviews written by the same account as the new review (read from GitHub's
// answer) are touched, so a marker copied into someone else's review is
// ignored. The new review is created first: if that fails nothing changes.
// Problems while tidying earlier reviews do not fail the call; they are
// listed in Notes.
func (c *Client) PostReview(ctx context.Context, owner, repo string, number int, p *review.Payload) (*PostResult, error) {
	earlier, err := c.ListReviews(ctx, owner, repo, number)
	if err != nil {
		return nil, err
	}
	created, err := c.CreateReview(ctx, owner, repo, number, p)
	if err != nil {
		return nil, err
	}
	res := &PostResult{ReviewID: created.ID, HTMLURL: created.HTMLURL, Author: created.User.Login, Comments: len(p.Comments)}
	if created.User.Login == "" {
		res.Notes = append(res.Notes, "GitHub did not say who wrote the new review, so earlier Kestiro reviews were left as they are.")
		return res, nil
	}
	for _, old := range FindKestiroReviews(earlier, created.User.Login) {
		if old.ID == created.ID {
			continue
		}
		if err := c.UpdateReviewBody(ctx, owner, repo, number, old.ID, review.ReplacedBody); err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("could not mark review %d as replaced: %v", old.ID, err))
			continue
		}
		res.Replaced = append(res.Replaced, old.ID)
		ids, err := c.ListReviewCommentIDs(ctx, owner, repo, number, old.ID)
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("could not list the comments of review %d: %v", old.ID, err))
			continue
		}
		for _, id := range ids {
			if err := c.DeleteReviewComment(ctx, owner, repo, id); err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("could not delete comment %d: %v", id, err))
				continue
			}
			res.DeletedComments++
		}
	}
	return res, nil
}

// ListOpenPulls lists open pull requests updated at or after since (all
// open pull requests when since is zero), most recently updated first.
// Scheduled jobs use it to poll for pull requests to review.
func (c *Client) ListOpenPulls(ctx context.Context, owner, repo string, since time.Time) ([]Pull, error) {
	rp, err := repoPath(owner, repo)
	if err != nil {
		return nil, err
	}
	var all []Pull
	extra := url.Values{"state": {"open"}, "sort": {"updated"}, "direction": {"desc"}}
	for page := 1; page <= maxPages; page++ {
		var got []Pull
		if err := c.do(ctx, "list open pull requests", http.MethodGet, rp+"/pulls", pageQuery(page, extra), nil, &got); err != nil {
			return nil, err
		}
		for _, p := range got {
			if !since.IsZero() && p.UpdatedAt.Before(since) {
				return all, nil // sorted by update time: the rest are older
			}
			all = append(all, p)
		}
		if len(got) < perPage {
			break
		}
	}
	return all, nil
}
