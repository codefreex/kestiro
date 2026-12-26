// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// GitLabURL is the public service.
const GitLabURL = "https://gitlab.com"

// gitLabHost speaks the GitLab REST API v4 (GitLab.com, Self-Managed and
// Dedicated).
type gitLabHost struct {
	r    rest
	repo string
}

func newGitLab(base, token, repo string, hc *http.Client) (Host, error) {
	if base == "" {
		base = GitLabURL
	}
	if !strings.Contains(repo, "/") {
		return nil, core.Usage("%q is not a GitLab project (group/name)", repo)
	}
	h := &gitLabHost{repo: repo, r: rest{name: "GitLab", base: strings.TrimSuffix(base, "/api/v4") + "/api/v4", token: token, hc: hc,
		message: gitLabMessage, tokenHelp: "check that it is a token with the api scope and at least the Developer role"}}
	if token != "" {
		h.r.auth = "Bearer " + token
	}
	return h, nil
}

// gitLabMessage reads "message" and "error", which hold a text, a list or a
// map of lists.
func gitLabMessage(raw []byte) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	var flat func(v any) string
	flat = func(v any) string {
		switch x := v.(type) {
		case string:
			return x
		case []any:
			var out []string
			for _, y := range x {
				out = append(out, flat(y))
			}
			return strings.Join(out, "; ")
		case map[string]any:
			var out []string
			for k, y := range x {
				out = append(out, k+" "+flat(y))
			}
			return strings.Join(out, "; ")
		}
		return ""
	}
	if s := flat(m["message"]); s != "" {
		return s
	}
	return flat(m["error"])
}

func (h *gitLabHost) Kind() Kind   { return GitLab }
func (h *gitLabHost) Repo() string { return h.repo }

// p is a path under the project.
func (h *gitLabHost) p(rest string) string { return "/projects/" + url.PathEscape(h.repo) + rest }

func (h *gitLabHost) Info(ctx context.Context) (*RepoInfo, error) {
	var v struct {
		Path     string `json:"path_with_namespace"`
		Default  string `json:"default_branch"`
		WebURL   string `json:"web_url"`
		Archived bool   `json:"archived"`
	}
	if err := h.r.get(ctx, "read the project", h.p(""), &v); err != nil {
		return nil, err
	}
	return &RepoInfo{FullName: v.Path, DefaultBranch: v.Default, WebURL: v.WebURL, Archived: v.Archived}, nil
}

func (h *gitLabHost) Branch(ctx context.Context, name string) (*Branch, error) {
	var v struct {
		Name      string `json:"name"`
		Protected bool   `json:"protected"`
		Commit    struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := h.r.get(ctx, "read branch "+name, h.p("/repository/branches/"+url.PathEscape(name)), &v); err != nil {
		return nil, err
	}
	return &Branch{Name: v.Name, SHA: v.Commit.ID, Protected: v.Protected}, nil
}

func (h *gitLabHost) HasCommit(ctx context.Context, sha string) (bool, error) {
	err := h.r.get(ctx, "read commit "+short(sha), h.p("/repository/commits/"+esc(sha)), nil)
	if IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func (h *gitLabHost) ReadFile(ctx context.Context, ref, name string) ([]byte, error) {
	return h.r.file(ctx, name, h.p("/repository/files/"+url.PathEscape(name)+"/raw?ref="+url.QueryEscape(ref)))
}

// CheckBranch also refuses names that a wildcard rule of the project
// protects, before the branch exists.
func (h *gitLabHost) CheckBranch(ctx context.Context, branch string, protected []string) (string, bool, error) {
	def, exists, err := guard(ctx, h, branch, protected)
	if err != nil {
		return def, exists, err
	}
	type rule struct {
		Name string `json:"name"`
	}
	var rules []rule
	err = eachPage("read the protected branches", func(page int) (bool, error) {
		var some []rule
		err := h.r.get(ctx, "read the protected branches", h.p(fmt.Sprintf("/protected_branches?per_page=%d&page=%d", pageSize, page)), &some)
		rules = append(rules, some...)
		return len(some) == pageSize, err
	})
	if s := statusOf(err); s == http.StatusForbidden || s == http.StatusNotFound {
		return def, exists, nil // the token may not see the rules; GitLab itself still applies them
	}
	if err != nil {
		return def, exists, err
	}
	for _, r := range rules {
		if wildcard(r.Name, branch) {
			return def, exists, core.Refused("%s is protected on GitLab (rule %q); Kestiro never writes to a protected branch", branch, r.Name)
		}
	}
	return def, exists, nil
}

func (h *gitLabHost) PushBranch(ctx context.Context, p PushRequest) (*PushResult, error) {
	def, err := prepush(ctx, h, p)
	if err != nil {
		return nil, err
	}
	res := &PushResult{Branch: p.Branch, DefaultBranch: def}
	at := p.BaseSHA
	for i, c := range p.Commits {
		in := map[string]any{"branch": p.Branch, "commit_message": c.Message}
		if i == 0 {
			in["start_sha"] = p.BaseSHA // makes the branch
		}
		if c.Author != nil {
			in["author_name"], in["author_email"] = c.Author.Name, c.Author.Email
		}
		var actions []map[string]any
		for _, f := range c.Files {
			there, err := h.fileThere(ctx, at, f.Path)
			if err != nil {
				return nil, h.undoBranch(ctx, p.Branch, i, err)
			}
			switch {
			case f.Delete && !there:
				continue
			case f.Delete:
				actions = append(actions, map[string]any{"action": "delete", "file_path": f.Path})
				continue
			}
			do := "create"
			if there {
				do = "update"
			}
			actions = append(actions, map[string]any{"action": do, "file_path": f.Path, "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString(f.Content), "execute_filemode": f.Executable})
		}
		in["actions"] = actions
		var out struct {
			ID string `json:"id"`
		}
		if err := h.r.send(ctx, "create a commit on "+p.Branch, http.MethodPost, h.p("/repository/commits"), in, &out); err != nil {
			if i == 0 && statusOf(err) == http.StatusBadRequest && strings.Contains(err.Error(), "already exists") {
				return nil, existsError(p.Branch)
			}
			return nil, h.undoBranch(ctx, p.Branch, i, err)
		}
		at = out.ID
		res.Commits = append(res.Commits, out.ID)
	}
	res.HeadSHA = at
	return res, nil
}

// fileThere asks whether a file exists at a commit.
func (h *gitLabHost) fileThere(ctx context.Context, ref, name string) (bool, error) {
	_, _, err := h.r.do(ctx, call{op: "look for " + name, method: http.MethodHead, path: h.p("/repository/files/" + url.PathEscape(name) + "?ref=" + url.QueryEscape(ref))})
	if IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// undoBranch removes the branch this push made when a later step failed.
func (h *gitLabHost) undoBranch(ctx context.Context, branch string, made int, why error) error {
	if made > 0 {
		_ = h.r.send(context.WithoutCancel(ctx), "remove the unfinished branch", http.MethodDelete, h.p("/repository/branches/"+url.PathEscape(branch)), nil, nil)
	}
	return why
}

const gitLabDraft = "Draft: "

type gitLabMR struct {
	IID       int    `json:"iid"`
	Title     string `json:"title"`
	WebURL    string `json:"web_url"`
	State     string `json:"state"`
	Draft     bool   `json:"draft"`
	Source    string `json:"source_branch"`
	Target    string `json:"target_branch"`
	SourceID  int    `json:"source_project_id"`
	TargetID  int    `json:"target_project_id"`
	SHA       string `json:"sha"`
	MergeSHA  string `json:"merge_commit_sha"`
	SquashSHA string `json:"squash_commit_sha"`
	Detailed  string `json:"detailed_merge_status"`
	Old       string `json:"merge_status"` // before GitLab 15.6
	Pipeline  *struct {
		ID     int    `json:"id"`
		SHA    string `json:"sha"`
		Status string `json:"status"`
		WebURL string `json:"web_url"`
	} `json:"head_pipeline"`
}

func (m *gitLabMR) pull() *Pull {
	p := &Pull{Number: m.IID, URL: m.WebURL, Title: m.Title, State: PullOpen, Draft: m.Draft, Branch: m.Source, Base: m.Target, HeadSHA: m.SHA}
	if m.SourceID != m.TargetID {
		p.from = "another project"
	}
	switch m.State {
	case "merged":
		p.State, p.MergeSHA = PullMerged, m.MergeSHA
		if p.MergeSHA == "" {
			p.MergeSHA = m.SquashSHA
		}
		if p.MergeSHA == "" {
			p.MergeSHA = m.SHA // fast-forward
		}
		return p
	case "closed", "locked":
		p.State = PullClosed
		return p
	}
	st := m.Detailed
	if st == "" {
		st = map[string]string{"can_be_merged": "mergeable", "cannot_be_merged": "conflict"}[m.Old]
	}
	switch st {
	case "mergeable", "draft_status":
	case "", "checking", "unchecked", "preparing", "approvals_syncing":
		p.Unknown = true
	case "ci_still_running", "ci_must_pass":
		p.Blocked = "GitLab waits for the pipeline to pass"
	case "conflict", "need_rebase":
		p.Blocked = "it conflicts with " + m.Target + " or has to be rebased"
	case "not_approved", "requested_changes":
		p.Blocked = "it still needs an approval"
	case "discussions_not_resolved":
		p.Blocked = "there are open threads on it"
	default:
		p.Blocked = "GitLab does not allow it yet (" + strings.ReplaceAll(st, "_", " ") + ")"
	}
	return p
}

func (h *gitLabHost) OpenPull(ctx context.Context, p NewPull) (*Pull, error) {
	p, err := titled(p)
	if err != nil {
		return nil, err
	}
	if p.Draft {
		p.Title = gitLabDraft + p.Title
	}
	var m gitLabMR
	if err := h.r.send(ctx, "open the merge request", http.MethodPost, h.p("/merge_requests"),
		map[string]any{"source_branch": p.Head, "target_branch": p.Base, "title": p.Title, "description": p.Body}, &m); err != nil {
		return nil, err
	}
	return m.pull(), nil
}

func (h *gitLabHost) mr(ctx context.Context, number int) (*gitLabMR, error) {
	var m gitLabMR
	if err := h.r.get(ctx, fmt.Sprintf("read merge request !%d", number), h.p(fmt.Sprintf("/merge_requests/%d", number)), &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (h *gitLabHost) Pull(ctx context.Context, number int) (*Pull, error) {
	m, err := h.mr(ctx, number)
	if err != nil {
		return nil, err
	}
	return m.pull(), nil
}

func (h *gitLabHost) edit(ctx context.Context, op string, number int, in map[string]any) error {
	return h.r.send(ctx, fmt.Sprintf("%s merge request !%d", op, number), http.MethodPut, h.p(fmt.Sprintf("/merge_requests/%d", number)), in, nil)
}

func (h *gitLabHost) Ready(ctx context.Context, number int) error {
	m, err := h.mr(ctx, number)
	if err != nil || !m.Draft {
		return err
	}
	title := m.Title
	for _, pre := range []string{"draft:", "[draft]", "(draft)"} {
		if len(title) > len(pre) && strings.EqualFold(title[:len(pre)], pre) {
			title = strings.TrimSpace(title[len(pre):])
		}
	}
	return h.edit(ctx, "mark ready", number, map[string]any{"title": title})
}

func (h *gitLabHost) ClosePull(ctx context.Context, number int) error {
	return h.edit(ctx, "close", number, map[string]any{"state_event": "close"})
}

func (h *gitLabHost) Comment(ctx context.Context, number int, body string) error {
	return h.r.send(ctx, fmt.Sprintf("comment on merge request !%d", number), http.MethodPost, h.p(fmt.Sprintf("/merge_requests/%d/notes", number)), map[string]string{"body": body}, nil)
}

func (h *gitLabHost) SetStatus(ctx context.Context, sha string, s Status) error {
	state := map[string]string{CheckPassed: "success", CheckFailed: "failed"}[s.State]
	if state == "" {
		state = "running"
	}
	in := map[string]string{"state": state, "name": StatusContext, "description": clip(s.Description, 250)}
	if s.URL != "" {
		in["target_url"] = s.URL
	}
	return h.r.send(ctx, "set a status on "+short(sha), http.MethodPost, h.p("/statuses/"+esc(sha)), in, nil)
}

func (h *gitLabHost) Checks(ctx context.Context, p *Pull) (*Checks, error) {
	var items []Check
	m, err := h.mr(ctx, p.Number)
	if err != nil {
		return nil, err
	}
	// Kestiro's own status makes a pipeline of its own ("external") that
	// must not count, so jobs are read one by one as commit statuses.
	type status struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		URL    string `json:"target_url"`
		Allow  bool   `json:"allow_failure"`
	}
	var st []status
	op := "read the checks of " + short(p.HeadSHA)
	if err := eachPage(op, func(page int) (bool, error) {
		var some []status
		err := h.r.get(ctx, op, h.p(fmt.Sprintf("/repository/commits/%s/statuses?per_page=%d&page=%d", esc(p.HeadSHA), pageSize, page)), &some)
		st = append(st, some...)
		return len(some) == pageSize, err
	}); err != nil {
		return nil, err
	}
	for _, s := range st {
		if s.Name == StatusContext {
			continue
		}
		c := Check{Name: s.Name, URL: s.URL, State: gitLabState(s.Status)}
		if s.Allow && (c.State == CheckFailed || s.Status == "manual") {
			c.State = CheckNone // the project says it does not matter
		}
		items = append(items, c)
	}
	// A pipeline that has not made its jobs yet, or runs on a merged result.
	if pl := m.Pipeline; pl != nil && m.SHA == p.HeadSHA {
		if s := gitLabState(pl.Status); s == CheckRunning || s == CheckFailed || pl.SHA != p.HeadSHA {
			if !(len(items) == 0 && len(st) > 0) { // only Kestiro's own status is on it
				items = append(items, Check{Name: "pipeline", State: s, URL: pl.WebURL})
			}
		}
	}
	return sumChecks(items), nil
}

func gitLabState(s string) string {
	return word(s, "success", "skipped", "created", "waiting_for_resource", "preparing", "pending", "running", "scheduled", "canceling", "manual")
}

func (h *gitLabHost) Merge(ctx context.Context, number int, m MergeRequest) (*Pull, error) {
	p, err := settled(ctx, h, number)
	if err != nil {
		return nil, err
	}
	if err := mergeable(p, m); err != nil {
		return nil, err
	}
	in := map[string]any{"sha": m.HeadSHA}
	if m.Message != "" {
		in["merge_commit_message"] = m.Message
	}
	var out gitLabMR
	if err := h.r.send(ctx, fmt.Sprintf("merge !%d", number), http.MethodPut, h.p(fmt.Sprintf("/merge_requests/%d/merge", number)), in, &out); err != nil {
		return nil, err
	}
	return out.pull(), nil
}
