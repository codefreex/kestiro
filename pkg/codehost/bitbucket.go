// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// BitbucketURL is the public service's API.
const BitbucketURL = "https://api.bitbucket.org"

// bitbucketHost speaks the Bitbucket Cloud REST API 2.0.
type bitbucketHost struct {
	r    rest
	repo string
}

func newBitbucket(base, token, repo string, hc *http.Client) (Host, error) {
	if base == "" {
		base = BitbucketURL
	}
	ws, name, ok := strings.Cut(repo, "/")
	if !ok || ws == "" || name == "" || strings.Contains(name, "/") {
		return nil, core.Usage("%q is not a Bitbucket repository (workspace/name)", repo)
	}
	h := &bitbucketHost{repo: repo, r: rest{name: "Bitbucket", base: strings.TrimSuffix(base, "/2.0") + "/2.0", token: token, hc: hc,
		message: bitbucketMessage, tokenHelp: "check that it may write to repositories and pull requests"}}
	h.r.auth = BasicOrBearer(token)
	return h, nil
}

// BasicOrBearer is the Authorization header for a Bitbucket token: an
// Atlassian API token is written as email:token, an access token alone.
func BasicOrBearer(token string) string {
	switch {
	case token == "":
		return ""
	case strings.Contains(token, ":"):
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(token))
	}
	return "Bearer " + token
}

func bitbucketMessage(raw []byte) string {
	var v struct {
		Error struct {
			Message string              `json:"message"`
			Detail  any                 `json:"detail"`
			Fields  map[string][]string `json:"fields"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	msg := v.Error.Message
	if d, ok := v.Error.Detail.(string); ok && d != "" {
		msg += "; " + d
	}
	for _, f := range v.Error.Fields {
		msg += "; " + strings.Join(f, "; ")
	}
	return msg
}

func (h *bitbucketHost) Kind() Kind   { return Bitbucket }
func (h *bitbucketHost) Repo() string { return h.repo }

func (h *bitbucketHost) p(rest string) string { return "/repositories/" + escPath(h.repo) + rest }

type bbLinks struct {
	HTML struct {
		Href string `json:"href"`
	} `json:"html"`
}

func (h *bitbucketHost) Info(ctx context.Context) (*RepoInfo, error) {
	var v struct {
		FullName string `json:"full_name"`
		Main     *struct {
			Name string `json:"name"`
		} `json:"mainbranch"`
		Links bbLinks `json:"links"`
	}
	if err := h.r.get(ctx, "read the repository", h.p(""), &v); err != nil {
		return nil, err
	}
	out := &RepoInfo{FullName: v.FullName, WebURL: v.Links.HTML.Href}
	if v.Main != nil {
		out.DefaultBranch = v.Main.Name
	}
	return out, nil
}

func (h *bitbucketHost) Branch(ctx context.Context, name string) (*Branch, error) {
	var v struct {
		Name   string `json:"name"`
		Target struct {
			Hash string `json:"hash"`
		} `json:"target"`
	}
	if err := h.r.get(ctx, "read branch "+name, h.p("/refs/branches/"+escPath(name)), &v); err != nil {
		return nil, err
	}
	b := &Branch{Name: v.Name, SHA: v.Target.Hash}
	rule, err := h.restricted(ctx, name)
	b.Protected = rule != ""
	return b, err
}

// restricted returns the write rule that covers a branch name.
func (h *bitbucketHost) restricted(ctx context.Context, branch string) (string, error) {
	next := h.p("/branch-restrictions?pagelen=100")
	for page := 0; next != "" && page < 10; page++ {
		var v struct {
			Values []struct {
				Kind    string `json:"kind"`
				Pattern string `json:"pattern"`
			} `json:"values"`
			Next string `json:"next"`
		}
		err := h.r.get(ctx, "read the branch rules", next, &v)
		if s := statusOf(err); s == http.StatusForbidden || s == http.StatusNotFound {
			return "", nil // the token may not see the rules; Bitbucket itself still applies them
		}
		if err != nil {
			return "", err
		}
		for _, r := range v.Values {
			if (r.Kind == "push" || r.Kind == "restrict_merges") && r.Pattern != "" && wildcard(r.Pattern, branch) {
				return r.Pattern, nil
			}
		}
		next = ""
		if u, err := url.Parse(v.Next); err == nil && u.RawQuery != "" {
			next = h.p("/branch-restrictions?" + u.RawQuery)
		}
	}
	return "", nil
}

func (h *bitbucketHost) HasCommit(ctx context.Context, sha string) (bool, error) {
	err := h.r.get(ctx, "read commit "+short(sha), h.p("/commit/"+esc(sha)), nil)
	if IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func (h *bitbucketHost) ReadFile(ctx context.Context, ref, name string) ([]byte, error) {
	if !isSHA(ref) { // a branch name with a slash cannot stand in the address
		b, err := h.Branch(ctx, ref)
		if err != nil {
			return nil, err
		}
		ref = b.SHA
	}
	return h.r.file(ctx, name, h.p("/src/"+esc(ref)+"/"+escPath(name)))
}

func (h *bitbucketHost) CheckBranch(ctx context.Context, branch string, protected []string) (string, bool, error) {
	def, exists, err := guard(ctx, h, branch, protected)
	if err != nil || exists {
		return def, exists, err
	}
	rule, err := h.restricted(ctx, branch)
	if err != nil {
		return def, false, err
	}
	if rule != "" {
		return def, false, core.Refused("%s is protected on Bitbucket (rule %q); Kestiro never writes to a protected branch", branch, rule)
	}
	return def, false, nil
}

func (h *bitbucketHost) PushBranch(ctx context.Context, p PushRequest) (*PushResult, error) {
	def, err := prepush(ctx, h, p)
	if err != nil {
		return nil, err
	}
	res := &PushResult{Branch: p.Branch, DefaultBranch: def}
	at := p.BaseSHA
	for i, c := range p.Commits {
		body, ctype, err := bitbucketCommit(p.Branch, at, c)
		if err != nil {
			return nil, h.undoBranch(ctx, p.Branch, i, err)
		}
		_, hd, err := h.r.do(ctx, call{op: "create a commit on " + p.Branch, method: http.MethodPost, path: h.p("/src"), body: body, contentType: ctype})
		if err != nil {
			return nil, h.undoBranch(ctx, p.Branch, i, err)
		}
		sha := path.Base(hd.Get("Location")) // .../commit/<sha>
		if !isSHA(sha) {
			b, err := h.Branch(ctx, p.Branch)
			if err != nil {
				return nil, h.undoBranch(ctx, p.Branch, i+1, err)
			}
			sha = b.SHA
		}
		at = sha
		res.Commits = append(res.Commits, sha)
	}
	res.HeadSHA = at
	return res, nil
}

func (h *bitbucketHost) undoBranch(ctx context.Context, branch string, made int, why error) error {
	if made > 0 {
		_ = h.r.send(context.WithoutCancel(ctx), "remove the unfinished branch", http.MethodDelete, h.p("/refs/branches/"+escPath(branch)), nil, nil)
	}
	return why
}

// bitbucketCommit is the form that makes one commit. File fields start with
// a slash, so a file called "message" is not taken for the message.
func bitbucketCommit(branch, parent string, c CommitSpec) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fields := [][2]string{{"message", c.Message}, {"branch", branch}, {"parents", parent}}
	if c.Author != nil {
		fields = append(fields, [2]string{"author", c.Author.Name + " <" + c.Author.Email + ">"})
	}
	for _, f := range c.Files {
		if f.Delete {
			fields = append(fields, [2]string{"files", "/" + f.Path})
		}
	}
	for _, f := range fields {
		if err := w.WriteField(f[0], f[1]); err != nil {
			return nil, "", err
		}
	}
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	for _, f := range c.Files {
		if f.Delete {
			continue
		}
		disp := fmt.Sprintf(`form-data; name="%s"; filename="%s"`, quote.Replace("/"+f.Path), quote.Replace(path.Base(f.Path)))
		if f.Executable {
			disp += `; x-attributes="executable"`
		}
		part, err := w.CreatePart(textproto.MIMEHeader{"Content-Disposition": {disp}, "Content-Type": {"application/octet-stream"}})
		if err != nil {
			return nil, "", err
		}
		if _, err := part.Write(f.Content); err != nil {
			return nil, "", err
		}
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), mime.FormatMediaType("multipart/form-data", map[string]string{"boundary": w.Boundary()}), nil
}

type bbEnd struct {
	Branch struct {
		Name string `json:"name"`
	} `json:"branch"`
	Commit *struct {
		Hash string `json:"hash"`
	} `json:"commit"`
	Repository *struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

type bbPull struct {
	ID          int     `json:"id"`
	Title       string  `json:"title"`
	State       string  `json:"state"`
	Draft       bool    `json:"draft"`
	Source      bbEnd   `json:"source"`
	Destination bbEnd   `json:"destination"`
	Links       bbLinks `json:"links"`
	MergeCommit *struct {
		Hash string `json:"hash"`
	} `json:"merge_commit"`
}

func (h *bitbucketHost) pull(v *bbPull) *Pull {
	p := &Pull{Number: v.ID, URL: v.Links.HTML.Href, Title: v.Title, State: PullOpen, Draft: v.Draft, Branch: v.Source.Branch.Name, Base: v.Destination.Branch.Name}
	if v.Source.Commit != nil {
		p.HeadSHA = v.Source.Commit.Hash
	}
	if v.Source.Repository == nil {
		p.from = "a repository that is gone"
	} else if !strings.EqualFold(v.Source.Repository.FullName, h.repo) {
		p.from = v.Source.Repository.FullName
	}
	switch v.State {
	case "MERGED":
		p.State = PullMerged
		if v.MergeCommit != nil {
			p.MergeSHA = v.MergeCommit.Hash
		}
	case "DECLINED", "SUPERSEDED":
		p.State = PullClosed
	}
	return p
}

func (h *bitbucketHost) OpenPull(ctx context.Context, p NewPull) (*Pull, error) {
	p, err := titled(p)
	if err != nil {
		return nil, err
	}
	end := func(b string) map[string]any { return map[string]any{"branch": map[string]string{"name": b}} }
	var v bbPull
	if err := h.r.send(ctx, "open the pull request", http.MethodPost, h.p("/pullrequests"),
		map[string]any{"title": p.Title, "description": p.Body, "source": end(p.Head), "destination": end(p.Base), "draft": p.Draft}, &v); err != nil {
		return nil, err
	}
	return h.pull(&v), nil
}

func (h *bitbucketHost) one(number int, rest string) string {
	return h.p(fmt.Sprintf("/pullrequests/%d%s", number, rest))
}

// full reads a short commit id's full one; pull requests carry short ones.
func (h *bitbucketHost) full(ctx context.Context, sha string) (string, error) {
	if sha == "" || isSHA(sha) {
		return sha, nil
	}
	var c struct {
		Hash string `json:"hash"`
	}
	err := h.r.get(ctx, "read commit "+sha, h.p("/commit/"+esc(sha)), &c)
	return c.Hash, err
}

func (h *bitbucketHost) read(ctx context.Context, number int) (*Pull, error) {
	var v bbPull
	if err := h.r.get(ctx, fmt.Sprintf("read pull request #%d", number), h.one(number, ""), &v); err != nil {
		return nil, err
	}
	p := h.pull(&v)
	var err error
	if p.HeadSHA, err = h.full(ctx, p.HeadSHA); err == nil {
		p.MergeSHA, err = h.full(ctx, p.MergeSHA)
	}
	return p, err
}

func (h *bitbucketHost) Pull(ctx context.Context, number int) (*Pull, error) {
	p, err := h.read(ctx, number)
	if err != nil || p.State != PullOpen {
		return p, err
	}
	var checks struct {
		Values []struct {
			Type     string `json:"type"`
			Status   string `json:"status"`
			Blocking bool   `json:"blocking"`
			Check    struct {
				Kind string `json:"kind"`
			} `json:"check"`
		} `json:"values"`
	}
	if err := h.r.get(ctx, fmt.Sprintf("read the merge checks of #%d", number), h.one(number, "/mergeability/checks"), &checks); err != nil {
		return nil, err
	}
	for _, c := range checks.Values {
		if !c.Blocking || p.Draft && c.Type == "pullrequest_state_check" {
			continue
		}
		switch {
		case c.Status == "PENDING":
			p.Unknown = true
		case c.Type == "git_mergeability_check":
			p.Blocked = "it conflicts with " + p.Base
		case c.Type == "current_user_permission_check":
			p.Blocked = "the connected account may not merge into " + p.Base
		case c.Check.Kind != "":
			p.Blocked = "the rules of " + p.Base + " are not met yet (" + strings.ReplaceAll(c.Check.Kind, "_", " ") + ")"
		default:
			p.Blocked = "the rules of " + p.Base + " are not met yet"
		}
	}
	return p, nil
}

func (h *bitbucketHost) Ready(ctx context.Context, number int) error {
	p, err := h.read(ctx, number)
	if err != nil || !p.Draft {
		return err
	}
	return h.r.send(ctx, fmt.Sprintf("mark pull request #%d ready", number), http.MethodPut, h.one(number, ""), map[string]any{"title": p.Title, "draft": false}, nil)
}

func (h *bitbucketHost) ClosePull(ctx context.Context, number int) error {
	return h.r.send(ctx, fmt.Sprintf("close pull request #%d", number), http.MethodPost, h.one(number, "/decline"), nil, nil)
}

func (h *bitbucketHost) Comment(ctx context.Context, number int, body string) error {
	return h.r.send(ctx, fmt.Sprintf("comment on pull request #%d", number), http.MethodPost, h.one(number, "/comments"), map[string]any{"content": map[string]string{"raw": body}}, nil)
}

func (h *bitbucketHost) SetStatus(ctx context.Context, sha string, s Status) error {
	state := map[string]string{CheckPassed: "SUCCESSFUL", CheckFailed: "FAILED"}[s.State]
	if state == "" {
		state = "INPROGRESS"
	}
	link := s.URL
	if link == "" {
		link = "https://kestiro.io" // Bitbucket asks for an address
	}
	return h.r.send(ctx, "set a status on "+short(sha), http.MethodPost, h.p("/commit/"+esc(sha)+"/statuses/build"),
		map[string]string{"key": StatusContext, "name": StatusContext, "state": state, "description": clip(s.Description, 250), "url": link}, nil)
}

func (h *bitbucketHost) Checks(ctx context.Context, p *Pull) (*Checks, error) {
	var items []Check
	op := "read the checks of " + short(p.HeadSHA)
	err := eachPage(op, func(page int) (bool, error) {
		var v struct {
			Values []struct {
				Key   string `json:"key"`
				Name  string `json:"name"`
				State string `json:"state"`
				URL   string `json:"url"`
			} `json:"values"`
			Next string `json:"next"`
		}
		if err := h.r.get(ctx, op, h.p(fmt.Sprintf("/commit/%s/statuses?pagelen=%d&page=%d", esc(p.HeadSHA), pageSize, page)), &v); err != nil {
			return false, err
		}
		for _, s := range v.Values {
			if s.Key == StatusContext {
				continue
			}
			name := s.Name
			if name == "" {
				name = s.Key
			}
			items = append(items, Check{Name: name, URL: s.URL, State: word(s.State, "SUCCESSFUL", "", "INPROGRESS")})
		}
		return v.Next != "", nil
	})
	if err != nil {
		return nil, err
	}
	return sumChecks(items), nil
}

// Merge merges in the way the base branch asks for. Bitbucket takes no
// commit to compare with, so the newest commit is read right before.
func (h *bitbucketHost) Merge(ctx context.Context, number int, m MergeRequest) (*Pull, error) {
	p, err := settled(ctx, h, number)
	if err != nil {
		return nil, err
	}
	if err := mergeable(p, m); err != nil {
		return nil, err
	}
	var b struct {
		Default string `json:"default_merge_strategy"`
	}
	if err := h.r.get(ctx, "read branch "+p.Base, h.p("/refs/branches/"+escPath(p.Base)), &b); err != nil {
		return nil, err
	}
	in := map[string]any{"type": "pullrequest", "close_source_branch": false}
	if b.Default != "" {
		in["merge_strategy"] = b.Default
	}
	if m.Message != "" {
		in["message"] = m.Message
	}
	op := fmt.Sprintf("merge pull request #%d", number)
	_, hd, err := h.r.do(ctx, call{op: op, method: http.MethodPost, path: h.one(number, "/merge"), in: in})
	if err != nil {
		return nil, err
	}
	task := ""
	if loc := hd.Get("Location"); strings.Contains(loc, "/merge/task-status/") {
		task = path.Base(loc)
	}
	for i := 0; task != "" && i < 60; i++ {
		var t struct {
			Status string `json:"task_status"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := h.r.get(ctx, op, h.one(number, "/merge/task-status/"+esc(task)), &t); err != nil {
			return nil, err
		}
		if t.Error != nil {
			return nil, &Error{Host: "Bitbucket", Status: http.StatusConflict, Op: op, Message: h.r.scrub(clip(t.Error.Message, 300))}
		}
		if t.Status == "SUCCESS" {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(settleWait):
		}
	}
	return h.read(ctx, number)
}
