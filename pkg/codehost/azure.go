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
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
)

// AzureURL is the public service (Azure DevOps Services).
const AzureURL = "https://dev.azure.com"

const (
	azureAPI      = "api-version=7.0"
	azurePolicies = "api-version=7.0-preview.1"
	// azureText is the longest description a pull request may have.
	azureText = 4000
)

// azureHost speaks the Azure DevOps REST API (Services, and Server 2022 or
// later). The repository path is organization/project/name; on a server of
// your own the first part is the collection, with everything before it.
type azureHost struct {
	r             rest
	org           string
	project, name string
	// ids, read once
	repoID, projectID string
}

func newAzure(base, token, repo string, hc *http.Client) (Host, error) {
	if base == "" {
		base = AzureURL
	}
	parts := strings.Split(repo, "/")
	if len(parts) < 3 {
		return nil, core.Usage("%q is not an Azure DevOps repository (organization/project/name)", repo)
	}
	n := len(parts)
	h := &azureHost{org: strings.Join(parts[:n-2], "/"), project: parts[n-2], name: parts[n-1]}
	h.r = rest{name: "Azure DevOps", base: base, token: token, hc: hc, message: azureMessage,
		tokenHelp: "check that it is a personal access token for this organization with Code: Read and write, and Code: Status"}
	h.r.auth = AzureAuth(token)
	return h, nil
}

// AzureAuth is the Authorization header for an Azure DevOps token: a
// personal access token, or the job token of a pipeline.
func AzureAuth(token string) string {
	switch {
	case token == "":
		return ""
	case strings.HasPrefix(token, "eyJ"):
		return "Bearer " + token
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+token))
}

func azureMessage(raw []byte) string {
	var v struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.Message
}

func (h *azureHost) Kind() Kind   { return Azure }
func (h *azureHost) Repo() string { return h.org + "/" + h.project + "/" + h.name }

// p is a path in the project; q a path in the repository.
func (h *azureHost) p(rest, version string) string {
	sep := "?"
	if strings.Contains(rest, "?") {
		sep = "&"
	}
	return "/" + escPath(h.org) + "/" + esc(h.project) + "/_apis" + rest + sep + version
}

func (h *azureHost) q(rest string) string {
	return h.p("/git/repositories/"+esc(h.name)+rest, azureAPI)
}

// ask is rest.do, and knows that Azure DevOps answers a bad token with its
// sign-in page: HTTP 203, or a redirect to it.
func (h *azureHost) ask(ctx context.Context, c call) error {
	_, hd, err := h.r.do(ctx, c)
	if statusOf(err) == http.StatusFound || hd != nil && strings.HasPrefix(hd.Get("Content-Type"), "text/html") && statusOf(err) < 500 {
		return h.r.failed(c.op, http.StatusUnauthorized, nil)
	}
	return err
}

func (h *azureHost) get(ctx context.Context, op, path string, out any) error {
	return h.ask(ctx, call{op: op, method: http.MethodGet, path: path, out: out})
}

func (h *azureHost) send(ctx context.Context, op, method, path string, in, out any) error {
	return h.ask(ctx, call{op: op, method: method, path: path, in: in, out: out})
}

func (h *azureHost) Info(ctx context.Context) (*RepoInfo, error) {
	var v struct {
		ID      string `json:"id"`
		Default string `json:"defaultBranch"`
		WebURL  string `json:"webUrl"`
		Off     bool   `json:"isDisabled"`
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	if err := h.get(ctx, "read the repository", h.q(""), &v); err != nil {
		return nil, err
	}
	h.repoID, h.projectID = v.ID, v.Project.ID
	return &RepoInfo{FullName: h.Repo(), DefaultBranch: strings.TrimPrefix(v.Default, "refs/heads/"), WebURL: v.WebURL, Archived: v.Off}, nil
}

func (h *azureHost) ids(ctx context.Context) error {
	if h.repoID != "" {
		return nil
	}
	_, err := h.Info(ctx)
	return err
}

func (h *azureHost) Branch(ctx context.Context, name string) (*Branch, error) {
	var v struct {
		Value []struct {
			Name     string `json:"name"`
			ObjectID string `json:"objectId"`
			Locked   bool   `json:"isLocked"`
		} `json:"value"`
	}
	op := "read branch " + name
	if err := h.get(ctx, op, h.q("/refs?filter="+url.QueryEscape("heads/"+name)), &v); err != nil {
		return nil, err
	}
	for _, r := range v.Value { // the filter also returns longer names
		if r.Name != "refs/heads/"+name {
			continue
		}
		b := &Branch{Name: name, SHA: r.ObjectID, Protected: r.Locked}
		if !b.Protected {
			rule, err := h.policed(ctx, name)
			if err != nil {
				return nil, err
			}
			b.Protected = rule != ""
		}
		return b, nil
	}
	return nil, &Error{Host: "Azure DevOps", Status: http.StatusNotFound, Op: op, Message: "there is no such branch"}
}

type azurePolicy struct {
	Enabled  bool `json:"isEnabled"`
	Blocking bool `json:"isBlocking"`
	Deleted  bool `json:"isDeleted"`
	Type     struct {
		ID   string `json:"id"`
		Name string `json:"displayName"`
	} `json:"type"`
	Settings struct {
		DisplayName string `json:"displayName"`
		NoFF        bool   `json:"allowNoFastForward"`
		Squash      bool   `json:"allowSquash"`
		Rebase      bool   `json:"allowRebase"`
		RebaseMerge bool   `json:"allowRebaseMerge"`
		Scope       []struct {
			RefName   string `json:"refName"`
			MatchKind string `json:"matchKind"`
		} `json:"scope"`
	} `json:"settings"`
}

func (p azurePolicy) name() string {
	if p.Settings.DisplayName != "" {
		return p.Settings.DisplayName
	}
	return p.Type.Name
}

// Policy types with a fixed id on every Azure DevOps.
const (
	azureBuildPolicy = "0609b952-1397-4640-95ec-e00a01b2c241"
	azureMergePolicy = "fa4e907d-c16b-4a4c-9dfa-4916e5d171ab"
)

// policed returns the branch policy that covers a branch name.
func (h *azureHost) policed(ctx context.Context, branch string) (string, error) {
	if err := h.ids(ctx); err != nil {
		return "", err
	}
	var v struct {
		Value []azurePolicy `json:"value"`
	}
	ref := "refs/heads/" + branch
	err := h.get(ctx, "read the branch policies", h.p("/git/policy/configurations?repositoryId="+url.QueryEscape(h.repoID)+"&refName="+url.QueryEscape(ref), azureAPI), &v)
	if s := statusOf(err); s == http.StatusForbidden || s == http.StatusNotFound {
		return "", nil // the token may not see them; Azure DevOps itself still applies them
	}
	if err != nil {
		return "", err
	}
	for _, p := range v.Value {
		if !p.Enabled || !p.Blocking || p.Deleted {
			continue
		}
		for _, s := range p.Settings.Scope {
			if s.RefName == "" {
				continue // a rule for the whole repository, such as a size limit
			}
			if s.RefName == ref || strings.EqualFold(s.MatchKind, "prefix") && strings.HasPrefix(ref, strings.TrimSuffix(s.RefName, "/")+"/") {
				return p.name(), nil
			}
		}
	}
	return "", nil
}

func (h *azureHost) HasCommit(ctx context.Context, sha string) (bool, error) {
	err := h.get(ctx, "read commit "+short(sha), h.q("/commits/"+esc(sha)), nil)
	if IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func (h *azureHost) item(ref, name, format string) string {
	kind := "branch"
	if isSHA(ref) {
		kind = "commit"
	}
	return h.q("/items?path=" + url.QueryEscape("/"+name) + "&versionDescriptor.versionType=" + kind + "&versionDescriptor.version=" + url.QueryEscape(ref) + "&%24format=" + format)
}

func (h *azureHost) ReadFile(ctx context.Context, ref, name string) ([]byte, error) {
	raw, _, err := h.r.do(ctx, call{op: "read " + name, method: http.MethodGet, path: h.item(ref, name, "octetStream"), accept: "application/octet-stream"})
	return raw, err
}

func (h *azureHost) CheckBranch(ctx context.Context, branch string, protected []string) (string, bool, error) {
	def, exists, err := guard(ctx, h, branch, protected)
	if err != nil || exists {
		return def, exists, err
	}
	rule, err := h.policed(ctx, branch)
	if err != nil {
		return def, false, err
	}
	if rule != "" {
		return def, false, core.Refused("%s is protected on Azure DevOps (policy %q); Kestiro never writes to a protected branch", branch, rule)
	}
	return def, false, nil
}

// PushBranch publishes one push for each commit; the first makes the branch
// at the base commit. Azure DevOps keeps the mode of a file that is there and
// has no way to mark a new one executable.
func (h *azureHost) PushBranch(ctx context.Context, p PushRequest) (*PushResult, error) {
	def, err := prepush(ctx, h, p)
	if err != nil {
		return nil, err
	}
	res := &PushResult{Branch: p.Branch, DefaultBranch: def}
	at := p.BaseSHA
	for i, c := range p.Commits {
		changes, err := h.changes(ctx, at, c.Files)
		if err != nil {
			return nil, h.undoBranch(ctx, p.Branch, at, i, err)
		}
		commit := map[string]any{"comment": c.Message, "changes": changes}
		if c.Author != nil {
			commit["author"] = map[string]any{"name": c.Author.Name, "email": c.Author.Email, "date": c.Author.Date}
		}
		var out struct {
			Updates []struct {
				New string `json:"newObjectId"`
			} `json:"refUpdates"`
		}
		in := map[string]any{"refUpdates": []map[string]string{{"name": "refs/heads/" + p.Branch, "oldObjectId": at}}, "commits": []any{commit}}
		if err := h.send(ctx, "create a commit on "+p.Branch, http.MethodPost, h.q("/pushes"), in, &out); err != nil {
			return nil, h.undoBranch(ctx, p.Branch, at, i, err)
		}
		if len(out.Updates) != 1 || !isSHA(out.Updates[0].New) {
			return nil, &Error{Host: "Azure DevOps", Status: http.StatusOK, Op: "create a commit on " + p.Branch, Message: "it did not say which commit it made"}
		}
		at = out.Updates[0].New
		res.Commits = append(res.Commits, at)
	}
	res.HeadSHA = at
	return res, nil
}

func (h *azureHost) changes(ctx context.Context, at string, files []FileChange) ([]map[string]any, error) {
	var out []map[string]any
	for _, f := range files {
		item := map[string]string{"path": "/" + f.Path}
		there := true
		if err := h.get(ctx, "look for "+f.Path, h.item(at, f.Path, "json"), nil); IsNotFound(err) {
			there = false
		} else if err != nil {
			return nil, err
		}
		if f.Delete {
			if there {
				out = append(out, map[string]any{"changeType": "delete", "item": item})
			}
			continue
		}
		do := "add"
		if there {
			do = "edit"
		}
		out = append(out, map[string]any{"changeType": do, "item": item,
			"newContent": map[string]string{"content": base64.StdEncoding.EncodeToString(f.Content), "contentType": "base64encoded"}})
	}
	return out, nil
}

func (h *azureHost) undoBranch(ctx context.Context, branch, at string, made int, why error) error {
	if made > 0 {
		_ = h.send(context.WithoutCancel(ctx), "remove the unfinished branch", http.MethodPost, h.q("/refs"),
			[]map[string]string{{"name": "refs/heads/" + branch, "oldObjectId": at, "newObjectId": strings.Repeat("0", 40)}}, nil)
	}
	return why
}

type azPull struct {
	ID     int    `json:"pullRequestId"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Merge  string `json:"mergeStatus"`
	Reason string `json:"mergeFailureMessage"`
	Draft  bool   `json:"isDraft"`
	Source string `json:"sourceRefName"`
	Target string `json:"targetRefName"`
	Head   *struct {
		ID string `json:"commitId"`
	} `json:"lastMergeSourceCommit"`
	Result *struct {
		ID string `json:"commitId"`
	} `json:"lastMergeCommit"`
	Fork *struct {
		Name string `json:"name"`
	} `json:"forkSource"`
	Repository struct {
		WebURL string `json:"webUrl"`
	} `json:"repository"`
}

func (h *azureHost) pull(v *azPull) *Pull {
	web := v.Repository.WebURL
	if web == "" {
		web = h.r.base + "/" + escPath(h.org) + "/" + esc(h.project) + "/_git/" + esc(h.name)
	}
	p := &Pull{Number: v.ID, URL: fmt.Sprintf("%s/pullrequest/%d", web, v.ID), Title: v.Title, State: PullOpen, Draft: v.Draft,
		Branch: strings.TrimPrefix(v.Source, "refs/heads/"), Base: strings.TrimPrefix(v.Target, "refs/heads/")}
	if v.Head != nil {
		p.HeadSHA = v.Head.ID
	}
	if v.Fork != nil {
		p.from = "a fork"
	}
	switch v.Status {
	case "completed":
		p.State = PullMerged
		if v.Result != nil {
			p.MergeSHA = v.Result.ID
		}
		return p
	case "abandoned":
		p.State = PullClosed
		return p
	}
	switch v.Merge {
	case "succeeded":
	case "conflicts":
		p.Blocked = "it conflicts with " + p.Base
	case "rejectedByPolicy":
		p.Blocked = "the policies of " + p.Base + " are not met yet"
	case "failure":
		p.Blocked = "Azure DevOps could not merge it"
		if v.Reason != "" {
			p.Blocked += " (" + h.r.scrub(clip(v.Reason, 200)) + ")"
		}
	default:
		p.Unknown = true
	}
	return p
}

func (h *azureHost) one(number int) string { return h.q(fmt.Sprintf("/pullrequests/%d", number)) }

// OpenPull puts the text into a comment when it is too long for the
// description.
func (h *azureHost) OpenPull(ctx context.Context, p NewPull) (*Pull, error) {
	p, err := titled(p)
	if err != nil {
		return nil, err
	}
	body, whole := splitText(p.Body, azureText)
	var v azPull
	if err := h.send(ctx, "open the pull request", http.MethodPost, h.q("/pullrequests"), map[string]any{"title": clip(p.Title, 380), "description": body,
		"sourceRefName": "refs/heads/" + p.Head, "targetRefName": "refs/heads/" + p.Base, "isDraft": p.Draft}, &v); err != nil {
		return nil, err
	}
	out := h.pull(&v)
	out.Blocked = "" // nothing is known yet
	if whole != "" {
		// The proposal is there; without the comment only the long text is missing.
		_ = h.Comment(ctx, v.ID, whole)
	}
	return out, nil
}

// splitText cuts a text at a line so that the first part fits.
func splitText(s string, limit int) (first, whole string) {
	if utf8.RuneCountInString(s) <= limit {
		return s, ""
	}
	const tail = "\n\nThe full text is in the first comment.\n\n---\n" + BodyFooter + "\n"
	room := limit - utf8.RuneCountInString(tail)
	cut, n := 0, 0
	for i, r := range s {
		if n == room {
			break
		}
		if r == '\n' {
			cut = i
		}
		n++
	}
	return strings.TrimRight(s[:cut], "\n") + tail, s
}

type azEvaluation struct {
	Status        string      `json:"status"` // queued, running, approved, rejected, notApplicable, broken
	Configuration azurePolicy `json:"configuration"`
}

func (h *azureHost) evaluations(ctx context.Context, number int) ([]azEvaluation, error) {
	if err := h.ids(ctx); err != nil {
		return nil, err
	}
	var v struct {
		Value []azEvaluation `json:"value"`
	}
	art := fmt.Sprintf("vstfs:///CodeReview/CodeReviewId/%s/%d", h.projectID, number)
	if err := h.get(ctx, fmt.Sprintf("read the policies of #%d", number), h.p("/policy/evaluations?artifactId="+url.QueryEscape(art), azurePolicies), &v); err != nil {
		return nil, err
	}
	return v.Value, nil
}

func (h *azureHost) Pull(ctx context.Context, number int) (*Pull, error) {
	var v azPull
	if err := h.get(ctx, fmt.Sprintf("read pull request #%d", number), h.one(number), &v); err != nil {
		return nil, err
	}
	p := h.pull(&v)
	if p.State != PullOpen || p.Blocked != "" {
		return p, nil
	}
	ev, err := h.evaluations(ctx, number)
	if err != nil {
		return nil, err
	}
	for _, e := range ev {
		if e.Configuration.Enabled && e.Configuration.Blocking && e.Status != "approved" && e.Status != "notApplicable" {
			p.Blocked = "the policy \"" + e.Configuration.name() + "\" of " + p.Base + " is not met yet"
		}
	}
	return p, nil
}

func (h *azureHost) patch(ctx context.Context, op string, number int, in any) error {
	return h.send(ctx, fmt.Sprintf("%s pull request #%d", op, number), http.MethodPatch, h.one(number), in, nil)
}

func (h *azureHost) Ready(ctx context.Context, number int) error {
	return h.patch(ctx, "mark ready", number, map[string]any{"isDraft": false})
}

func (h *azureHost) ClosePull(ctx context.Context, number int) error {
	return h.patch(ctx, "close", number, map[string]any{"status": "abandoned"})
}

// Comment opens a closed thread, so a rule that asks for all comments to be
// resolved is not held up by it.
func (h *azureHost) Comment(ctx context.Context, number int, body string) error {
	return h.send(ctx, fmt.Sprintf("comment on pull request #%d", number), http.MethodPost, h.q(fmt.Sprintf("/pullRequests/%d/threads", number)),
		map[string]any{"comments": []map[string]any{{"parentCommentId": 0, "content": body, "commentType": "text"}}, "status": "closed"}, nil)
}

func (h *azureHost) SetStatus(ctx context.Context, sha string, s Status) error {
	state := map[string]string{CheckPassed: "succeeded", CheckFailed: "failed"}[s.State]
	if state == "" {
		state = "pending"
	}
	genre, name, _ := strings.Cut(StatusContext, "/")
	return h.send(ctx, "set a status on "+short(sha), http.MethodPost, h.q("/commits/"+esc(sha)+"/statuses"),
		map[string]any{"state": state, "description": clip(s.Description, 250), "targetUrl": s.URL, "context": map[string]string{"genre": genre, "name": name}}, nil)
}

func (h *azureHost) Checks(ctx context.Context, p *Pull) (*Checks, error) {
	type status struct {
		ID      int    `json:"id"`
		State   string `json:"state"`
		URL     string `json:"targetUrl"`
		Context struct {
			Genre string `json:"genre"`
			Name  string `json:"name"`
		} `json:"context"`
	}
	var items []Check
	op := "read the checks of " + short(p.HeadSHA)
	for _, paged := range []bool{true, false} { // those of the commit, then those of the pull request
		var v struct {
			Value []status `json:"value"`
		}
		if err := eachPage(op, func(page int) (bool, error) {
			at := fmt.Sprintf("/pullRequests/%d/statuses", p.Number)
			if paged {
				at = fmt.Sprintf("/commits/%s/statuses?latestOnly=true&top=%d&skip=%d", esc(p.HeadSHA), pageSize, (page-1)*pageSize)
			}
			var some struct {
				Value []status `json:"value"`
			}
			err := h.get(ctx, op, h.q(at), &some)
			v.Value = append(v.Value, some.Value...)
			return paged && len(some.Value) == pageSize, err
		}); err != nil {
			return nil, err
		}
		newest := map[string]int{} // name -> index of the newest status
		for i, s := range v.Value {
			name := strings.Trim(s.Context.Genre+"/"+s.Context.Name, "/")
			if j, ok := newest[name]; !ok || v.Value[j].ID < s.ID {
				newest[name] = i
			}
		}
		for i, s := range v.Value {
			name := strings.Trim(s.Context.Genre+"/"+s.Context.Name, "/")
			if newest[name] != i || name == StatusContext || s.State == "notSet" {
				continue
			}
			items = append(items, Check{Name: name, URL: s.URL, State: word(s.State, "succeeded", "notApplicable", "pending")})
		}
	}
	ev, err := h.evaluations(ctx, p.Number)
	if err != nil {
		return nil, err
	}
	for _, e := range ev {
		if e.Configuration.Enabled && strings.EqualFold(e.Configuration.Type.ID, azureBuildPolicy) {
			items = append(items, Check{Name: e.Configuration.name(), State: word(e.Status, "approved", "notApplicable", "queued", "running")})
		}
	}
	return sumChecks(items), nil
}

func (h *azureHost) Merge(ctx context.Context, number int, m MergeRequest) (*Pull, error) {
	p, err := settled(ctx, h, number)
	if err != nil {
		return nil, err
	}
	if err := mergeable(p, m); err != nil {
		return nil, err
	}
	ev, err := h.evaluations(ctx, number)
	if err != nil {
		return nil, err
	}
	how := "noFastForward"
	for _, e := range ev {
		s := e.Configuration.Settings
		if !e.Configuration.Enabled || !strings.EqualFold(e.Configuration.Type.ID, azureMergePolicy) || s.NoFF {
			continue
		}
		switch {
		case s.Squash:
			how = "squash"
		case s.RebaseMerge:
			how = "rebaseMerge"
		case s.Rebase:
			how = "rebase"
		}
	}
	opts := map[string]any{"mergeStrategy": how, "deleteSourceBranch": false, "bypassPolicy": false}
	if m.Message != "" {
		opts["mergeCommitMessage"] = m.Message
	}
	if err := h.patch(ctx, "merge", number, map[string]any{"status": "completed", "lastMergeSourceCommit": map[string]string{"commitId": m.HeadSHA}, "completionOptions": opts}); err != nil {
		return nil, err
	}
	for i := 0; i < 60; i++ {
		var v azPull
		if err := h.get(ctx, fmt.Sprintf("read pull request #%d", number), h.one(number), &v); err != nil {
			return nil, err
		}
		switch p := h.pull(&v); {
		case p.State == PullMerged:
			return p, nil
		case p.State == PullClosed || p.Blocked != "":
			return p, core.Refused("#%d was not merged: %s", number, p.Blocked)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(settleWait):
		}
	}
	return nil, &Error{Host: "Azure DevOps", Status: http.StatusAccepted, Op: "merge", Message: "it took the request but has not merged yet; look at it there"}
}
