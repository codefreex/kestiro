// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hosttest

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/codehost"
)

// github answers like the GitHub REST API (2022-11-28) and the one GraphQL
// mutation Kestiro uses.
func (s *Server) github(q *request) {
	fail := func(status int, msg string) { q.json(status, map[string]string{"message": msg}) }
	if q.r.Header.Get("Authorization") != "Bearer "+s.Token {
		fail(401, "Bad credentials")
		return
	}
	if q.path == "/user" {
		q.json(200, map[string]any{"login": "dana", "id": 7})
		return
	}
	if q.path == "/graphql" {
		var in struct {
			Query     string            `json:"query"`
			Variables map[string]string `json:"variables"`
		}
		if !q.read(&in) || !strings.Contains(in.Query, "markPullRequestReadyForReview") {
			q.json(200, map[string]any{"errors": []map[string]string{{"message": "Unknown mutation"}}})
			return
		}
		p, _ := s.num(strings.TrimPrefix(in.Variables["id"], "PR_"))
		if p == nil {
			q.json(200, map[string]any{"errors": []map[string]string{{"message": "Could not resolve to a node"}}})
			return
		}
		p.Draft = false
		q.json(200, map[string]any{"data": map[string]any{"markPullRequestReadyForReview": map[string]any{"pullRequest": map[string]bool{"isDraft": false}}}})
		return
	}
	base := "/repos/" + s.Path
	if !strings.HasPrefix(q.path, base) {
		fail(404, "Not Found")
		return
	}
	if q.path == base {
		q.json(200, map[string]any{"full_name": s.Path, "default_branch": s.DefaultBranch, "html_url": s.URL + "/" + s.Path, "archived": s.Archived,
			"allow_merge_commit": true, "allow_squash_merge": true, "allow_rebase_merge": true, "permissions": map[string]bool{"push": true}})
		return
	}
	if rest, ok := q.is("GET", base+"/branches/"); ok {
		name, _ := url.PathUnescape(rest)
		sha := s.refs[name]
		if sha == "" {
			fail(404, "Branch not found")
			return
		}
		q.json(200, map[string]any{"name": name, "protected": s.protected(name), "commit": map[string]string{"sha": sha}})
		return
	}
	if rest, ok := q.is("GET", base+"/git/commits/"); ok {
		c := s.commits[rest]
		if c == nil {
			fail(404, "Not Found")
			return
		}
		q.json(200, map[string]any{"sha": rest, "tree": map[string]string{"sha": "tree-" + rest}, "message": c.message})
		return
	}
	if rest, ok := q.is("GET", base+"/contents/"); ok {
		name, _ := url.PathUnescape(rest)
		f, found := s.at(q.r.URL.Query().Get("ref"), name)
		if !found {
			fail(404, "Not Found")
			return
		}
		q.json(200, map[string]any{"type": "file", "encoding": "base64", "content": wrap(base64.StdEncoding.EncodeToString(f.data)), "sha": hash("blob", string(f.data)), "size": len(f.data)})
		return
	}
	switch q.r.Method + " " + strings.TrimPrefix(q.path, base) {
	case "POST /git/blobs":
		var in struct{ Content, Encoding string }
		if !q.read(&in) || in.Encoding != "base64" {
			fail(422, "Invalid request")
			return
		}
		b, ok := b64(in.Content)
		if !ok {
			fail(422, "content is not valid Base64")
			return
		}
		q.json(201, map[string]string{"sha": s.stash(file{data: b})})
		return
	case "POST /git/trees":
		var in struct {
			BaseTree string `json:"base_tree"`
			Tree     []struct {
				Path, Mode, Type string
				SHA              *string `json:"sha"`
			} `json:"tree"`
		}
		from := ""
		if q.read(&in) {
			from = strings.TrimPrefix(in.BaseTree, "tree-")
		}
		if s.commits[from] == nil {
			fail(422, "base_tree is not a valid tree oid")
			return
		}
		change := map[string]*file{}
		for _, e := range in.Tree {
			if e.SHA == nil {
				if _, ok := s.commits[from].files[e.Path]; !ok {
					fail(422, "GitRPC::BadObjectState")
					return
				}
				change[e.Path] = nil
				continue
			}
			blob := s.commits["stash-"+*e.SHA]
			if blob == nil || e.Type != "blob" {
				fail(422, "tree.sha "+*e.SHA+" is not a valid blob")
				return
			}
			f := blob.files[""]
			f.exec = e.Mode == "100755"
			change[e.Path] = &f
		}
		q.json(201, map[string]string{"sha": "tree-" + s.commit(from, change, "tree", "")})
		return
	case "POST /git/commits":
		var in struct {
			Message, Tree string
			Parents       []string
			Author        *struct{ Name, Email string }
		}
		if !q.read(&in) || len(in.Parents) != 1 || s.commits[in.Parents[0]] == nil || s.commits[strings.TrimPrefix(in.Tree, "tree-")] == nil {
			fail(422, "Tree or parent SHA does not exist")
			return
		}
		c := &commit{files: s.commits[strings.TrimPrefix(in.Tree, "tree-")].files, parents: in.Parents, message: in.Message}
		if in.Author != nil {
			c.author = in.Author.Name + " <" + in.Author.Email + ">"
		}
		q.json(201, map[string]string{"sha": s.put(c)})
		return
	case "POST /git/refs":
		var in struct{ Ref, SHA string }
		if !q.read(&in) || !strings.HasPrefix(in.Ref, "refs/heads/") || s.commits[in.SHA] == nil {
			fail(422, "Object does not exist")
			return
		}
		name := strings.TrimPrefix(in.Ref, "refs/heads/")
		if s.refs[name] != "" {
			fail(422, "Reference already exists")
			return
		}
		s.refs[name] = in.SHA
		q.json(201, map[string]string{"ref": in.Ref})
		return
	case "POST /pulls":
		var in struct {
			Title, Head, Base, Body string
			Draft                   bool
		}
		if !q.read(&in) || in.Title == "" {
			fail(422, "Validation Failed")
			return
		}
		p, bad := s.open(Pull{Title: in.Title, Body: in.Body, Head: in.Head, Base: in.Base, Draft: in.Draft})
		switch bad {
		case "":
			q.json(201, s.githubPull(p))
		case "exists":
			q.json(422, map[string]any{"message": "Validation Failed", "errors": []map[string]string{{"message": "A pull request already exists for " + in.Head + "."}}})
		default:
			q.json(422, map[string]any{"message": "Validation Failed", "errors": []map[string]string{{"resource": "PullRequest", "field": bad, "code": "invalid"}}})
		}
		return
	}
	if rest, ok := q.is("POST", base+"/statuses/"); ok {
		var in struct{ State, Context, Description string }
		if !q.read(&in) || s.commits[rest] == nil {
			fail(422, "No commit found for SHA: "+rest)
			return
		}
		state := map[string]string{"success": codehost.CheckPassed, "failure": codehost.CheckFailed, "error": codehost.CheckFailed, "pending": codehost.CheckRunning}[in.State]
		if state == "" {
			fail(422, "Validation Failed")
			return
		}
		s.setStatus(rest, Status{Name: in.Context, State: state, Description: in.Description})
		q.json(201, map[string]string{"state": in.State})
		return
	}
	if rest, ok := q.is("GET", base+"/commits/"); ok {
		// Kestiro's own status and names with a slash are commit statuses,
		// the others check runs, as GitHub Actions makes them.
		sha, what, _ := strings.Cut(rest, "/")
		var sts, runs []map[string]any
		for _, st := range s.statuses[sha] {
			if strings.Contains(st.Name, "/") {
				sts = append(sts, map[string]any{"context": st.Name, "state": pick(map[string]string{codehost.CheckPassed: "success", codehost.CheckRunning: "pending"}, st.State, "failure")})
				continue
			}
			run := map[string]any{"name": st.Name, "status": "completed", "conclusion": pick(map[string]string{codehost.CheckPassed: "success", "skipped": "skipped"}, st.State, "failure")}
			if st.State == codehost.CheckRunning {
				run["status"], run["conclusion"] = "in_progress", nil
			}
			runs = append(runs, run)
		}
		switch what {
		case "status":
			sts, _ = q.part(sts, 30, "per_page", "page", "")
			q.json(200, map[string]any{"state": "x", "statuses": sts})
		case "check-runs":
			some, _ := q.part(runs, 30, "per_page", "page", "")
			q.json(200, map[string]any{"total_count": len(runs), "check_runs": some})
		default:
			fail(404, "Not Found")
		}
		return
	}
	if rest, ok := q.is("POST", base+"/issues/"); ok {
		p, what := s.num(rest)
		var in struct{ Body string }
		if p == nil || what != "/comments" || !q.read(&in) || in.Body == "" {
			fail(404, "Not Found")
			return
		}
		p.Comments = append(p.Comments, in.Body)
		q.json(201, map[string]int{"id": len(p.Comments)})
		return
	}
	if rest, ok := strings.CutPrefix(q.path, base+"/pulls/"); ok {
		p, what := s.num(rest)
		switch {
		case p == nil:
			fail(404, "Not Found")
		case q.r.Method == "GET" && what == "":
			q.json(200, s.githubPull(p))
		case q.r.Method == "PATCH" && what == "":
			var in struct{ State string }
			if !q.read(&in) || in.State != "closed" || p.State != codehost.PullOpen {
				fail(422, "Validation Failed")
				return
			}
			p.State = codehost.PullClosed
			q.json(200, s.githubPull(p))
		case q.r.Method == "PUT" && what == "/merge":
			var in struct {
				SHA     string `json:"sha"`
				Method  string `json:"merge_method"`
				Title   string `json:"commit_title"`
				Message string `json:"commit_message"`
			}
			q.read(&in)
			switch {
			case p.State != codehost.PullOpen || p.Draft || p.Rule != "" || s.conflicts(p):
				fail(405, "Pull Request is not mergeable")
			case in.SHA != "" && in.SHA != s.refs[p.Head]:
				fail(409, "Head branch was modified. Review and try the merge again.")
			default:
				if in.Title == "" {
					in.Title = fmt.Sprintf("Merge pull request #%d", p.Number)
				}
				s.merge(p, in.Title+"\n\n"+in.Message)
				q.json(200, map[string]any{"sha": p.MergeSHA, "merged": true, "message": "Pull Request successfully merged"})
			}
		default:
			fail(404, "Not Found")
		}
		return
	}
	fail(404, "Not Found")
}

func (s *Server) githubPull(p *Pull) map[string]any {
	repo := s.Path
	if p.Fork {
		repo = "someone/" + s.Path[strings.Index(s.Path, "/")+1:]
	}
	out := map[string]any{"number": p.Number, "node_id": fmt.Sprintf("PR_%d", p.Number), "html_url": fmt.Sprintf("%s/%s/pull/%d", s.URL, s.Path, p.Number), "title": p.Title,
		"draft": p.Draft, "state": "open", "merged": p.State == codehost.PullMerged, "merge_commit_sha": p.MergeSHA, "mergeable": nil, "mergeable_state": "unknown",
		"head": map[string]any{"ref": p.Head, "sha": s.head(p), "repo": map[string]string{"full_name": repo}}, "base": map[string]any{"ref": p.Base}}
	if p.State != codehost.PullOpen {
		out["state"] = "closed"
		return out
	}
	if !s.settled(p) {
		return out
	}
	state := "clean"
	for _, st := range s.statuses[s.head(p)] {
		if st.State == codehost.CheckFailed || st.State == codehost.CheckRunning {
			state = "unstable"
		}
	}
	switch {
	case s.conflicts(p):
		state = "dirty"
	case p.Draft:
		state = "draft"
	case p.Rule != "":
		state = "blocked"
	}
	out["mergeable"], out["mergeable_state"] = state != "dirty", state
	return out
}

// at finds a file at a branch or commit.
func (s *Server) at(ref, name string) (file, bool) {
	sha := s.refs[ref]
	if sha == "" {
		sha = ref
	}
	c := s.commits[sha]
	if c == nil {
		return file{}, false
	}
	f, ok := c.files[name]
	return f, ok
}

// stash keeps an uploaded blob until a tree uses it.
func (s *Server) stash(f file) string {
	sha := hash("blob", string(f.data))
	s.commits["stash-"+sha] = &commit{files: map[string]file{"": f}}
	return sha
}

// wrap breaks base64 into lines, as GitHub does.
func wrap(s string) string {
	var b strings.Builder
	for len(s) > 60 {
		b.WriteString(s[:60] + "\n")
		s = s[60:]
	}
	return b.String() + s + "\n"
}
