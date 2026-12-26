// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hosttest

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/codehost"
)

// gitlab answers like the GitLab REST API v4.
func (s *Server) gitlab(q *request) {
	fail := func(status int, msg any) { q.json(status, map[string]any{"message": msg}) }
	if q.r.Header.Get("Authorization") != "Bearer "+s.Token && q.r.Header.Get("PRIVATE-TOKEN") != s.Token {
		fail(401, "401 Unauthorized")
		return
	}
	if q.path == "/api/v4/user" {
		q.json(200, map[string]any{"username": "dana", "id": 7})
		return
	}
	base := "/api/v4/projects/" + url.PathEscape(s.Path)
	if q.path != base && !strings.HasPrefix(q.path, base+"/") {
		fail(404, "404 Project Not Found")
		return
	}
	query := q.r.URL.Query()
	if q.path == base && q.r.Method == "GET" {
		q.json(200, map[string]any{"id": 7, "path_with_namespace": s.Path, "default_branch": s.DefaultBranch, "web_url": s.URL + "/" + s.Path, "archived": s.Archived})
		return
	}
	if rest, ok := strings.CutPrefix(q.path, base+"/repository/branches/"); ok && !strings.Contains(rest, "/") {
		name, _ := url.PathUnescape(rest)
		sha := s.refs[name]
		switch {
		case sha == "":
			fail(404, "404 Branch Not Found")
		case q.r.Method == "GET":
			q.json(200, map[string]any{"name": name, "protected": s.protected(name), "default": name == s.DefaultBranch, "commit": map[string]string{"id": sha}})
		case q.r.Method == "DELETE" && !s.protected(name) && name != s.DefaultBranch:
			delete(s.refs, name)
			q.w.WriteHeader(204)
		default:
			fail(403, "403 Forbidden")
		}
		return
	}
	if _, ok := q.is("GET", base+"/protected_branches"); ok {
		out := []map[string]any{}
		for i, r := range s.rules {
			out = append(out, map[string]any{"id": i + 1, "name": r})
		}
		out, _ = q.part(out, 20, "per_page", "page", "")
		q.json(200, out)
		return
	}
	if rest, ok := strings.CutPrefix(q.path, base+"/repository/files/"); ok {
		esc, raw := strings.CutSuffix(rest, "/raw")
		name, _ := url.PathUnescape(esc)
		if strings.Contains(esc, "/") || query.Get("ref") == "" {
			fail(400, "ref is missing")
			return
		}
		f, found := s.at(query.Get("ref"), name)
		switch {
		case !found:
			fail(404, "404 File Not Found")
		case q.r.Method == "HEAD":
			q.w.Header().Set("X-Gitlab-File-Path", name)
			q.w.WriteHeader(200)
		case raw:
			_, _ = q.w.Write(f.data)
		default:
			fail(404, "404 Not Found")
		}
		return
	}
	if rest, ok := strings.CutPrefix(q.path, base+"/repository/commits"); ok {
		if rest == "" && q.r.Method == "POST" {
			s.gitlabCommit(q, fail)
			return
		}
		sha, what, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
		switch {
		case s.commits[sha] == nil:
			fail(404, "404 Commit Not Found")
		case what == "":
			q.json(200, map[string]any{"id": sha, "message": s.commits[sha].message, "parent_ids": s.commits[sha].parents})
		case what == "statuses":
			out := []map[string]any{}
			for i, st := range s.statuses[sha] {
				out = append(out, map[string]any{"id": i + 1, "name": st.Name, "status": gitlabStatus(st.State), "allow_failure": false})
			}
			out, _ = q.part(out, 20, "per_page", "page", "")
			q.json(200, out)
		default:
			fail(404, "404 Not Found")
		}
		return
	}
	if rest, ok := q.is("POST", base+"/statuses/"); ok {
		var in struct{ State, Name, Description string }
		if !q.read(&in) || s.commits[rest] == nil {
			fail(404, "404 Commit Not Found")
			return
		}
		state := map[string]string{"success": codehost.CheckPassed, "failed": codehost.CheckFailed, "running": codehost.CheckRunning, "pending": codehost.CheckRunning}[in.State]
		if state == "" {
			q.json(400, map[string]string{"error": "state does not have a valid value"})
			return
		}
		s.setStatus(rest, Status{Name: in.Name, State: state, Description: in.Description})
		q.json(201, map[string]string{"status": in.State})
		return
	}
	if q.path == base+"/merge_requests" && q.r.Method == "POST" {
		var in struct {
			Source string `json:"source_branch"`
			Target string `json:"target_branch"`
			Title  string `json:"title"`
			Text   string `json:"description"`
		}
		if !q.read(&in) || in.Title == "" {
			q.json(400, map[string]string{"error": "title is missing"})
			return
		}
		p, bad := s.open(Pull{Title: in.Title, Body: in.Text, Head: in.Source, Base: in.Target})
		switch bad {
		case "":
			q.json(201, s.gitlabMR(p))
		case "exists":
			fail(409, []string{"Another open merge request already exists for this source branch: !1"})
		default:
			fail(400, map[string][]string{"validate_branches": {bad + " branch does not exist"}})
		}
		return
	}
	if rest, ok := strings.CutPrefix(q.path, base+"/merge_requests/"); ok {
		p, what := s.num(rest)
		switch {
		case p == nil:
			fail(404, "404 Not found")
		case q.r.Method == "GET" && what == "":
			q.json(200, s.gitlabMR(p))
		case q.r.Method == "PUT" && what == "":
			var in struct {
				Title *string `json:"title"`
				Event string  `json:"state_event"`
			}
			q.read(&in)
			if in.Title != nil {
				p.Title = *in.Title
			}
			if in.Event == "close" && p.State == codehost.PullOpen {
				p.State = codehost.PullClosed
			}
			q.json(200, s.gitlabMR(p))
		case q.r.Method == "POST" && what == "/notes":
			var in struct{ Body string }
			if !q.read(&in) || in.Body == "" {
				q.json(400, map[string]string{"error": "body is missing"})
				return
			}
			p.Comments = append(p.Comments, in.Body)
			q.json(201, map[string]int{"id": len(p.Comments)})
		case q.r.Method == "PUT" && what == "/merge":
			var in struct {
				SHA     string `json:"sha"`
				Message string `json:"merge_commit_message"`
			}
			q.read(&in)
			switch {
			case p.State != codehost.PullOpen || strings.HasPrefix(p.Title, "Draft:") || p.Rule != "" || s.conflicts(p):
				fail(405, "405 Method Not Allowed")
			case in.SHA != "" && in.SHA != s.refs[p.Head]:
				fail(409, "SHA does not match HEAD of source branch: "+s.refs[p.Head])
			default:
				if in.Message == "" {
					in.Message = "Merge branch '" + p.Head + "' into '" + p.Base + "'"
				}
				s.merge(p, in.Message)
				q.json(200, s.gitlabMR(p))
			}
		default:
			fail(404, "404 Not Found")
		}
		return
	}
	fail(404, "404 Not Found")
}

func gitlabStatus(s string) string {
	return pick(map[string]string{codehost.CheckPassed: "success", codehost.CheckRunning: "running", "skipped": "skipped"}, s, "failed")
}

func (s *Server) gitlabCommit(q *request, fail func(int, any)) {
	var in struct {
		Branch  string `json:"branch"`
		Start   string `json:"start_sha"`
		Message string `json:"commit_message"`
		Name    string `json:"author_name"`
		Email   string `json:"author_email"`
		Actions []struct {
			Action   string `json:"action"`
			Path     string `json:"file_path"`
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
			Exec     bool   `json:"execute_filemode"`
		} `json:"actions"`
	}
	if !q.read(&in) || in.Branch == "" || in.Message == "" {
		q.json(400, map[string]string{"error": "branch is missing, commit_message is missing"})
		return
	}
	from := s.refs[in.Branch]
	switch {
	case in.Start != "" && from != "":
		fail(400, "A branch called '"+in.Branch+"' already exists. Switch to that branch in order to make changes")
		return
	case in.Start != "":
		if s.commits[in.Start] == nil {
			fail(400, "Cannot find start_sha")
			return
		}
		from = in.Start
	case from == "":
		fail(400, "You can only create or edit files when you are on a branch")
		return
	case s.protected(in.Branch):
		fail(403, "You are not allowed to push into this branch")
		return
	}
	change := map[string]*file{}
	for _, a := range in.Actions {
		_, there := s.commits[from].files[a.Path]
		if a.Action != "create" && !there {
			fail(400, "A file with this name doesn't exist")
			return
		}
		switch a.Action {
		case "create", "update":
			if a.Action == "create" && there {
				fail(400, "A file with this name already exists")
				return
			}
			data := []byte(a.Content)
			if a.Encoding == "base64" {
				var ok bool
				if data, ok = b64(a.Content); !ok {
					fail(400, "content is not base64")
					return
				}
			}
			change[a.Path] = &file{data: data, exec: a.Exec}
		case "delete":
			change[a.Path] = nil
		default:
			q.json(400, map[string]string{"error": "actions[0][action] does not have a valid value"})
			return
		}
	}
	sha := s.commit(from, change, in.Message, in.Name+" <"+in.Email+">")
	s.refs[in.Branch] = sha
	q.json(201, map[string]any{"id": sha, "message": in.Message})
}

func (s *Server) gitlabMR(p *Pull) map[string]any {
	draft := strings.HasPrefix(p.Title, "Draft:")
	p.Draft = draft
	from := 7
	if p.Fork {
		from = 8
	}
	out := map[string]any{"iid": p.Number, "title": p.Title, "web_url": fmt.Sprintf("%s/%s/-/merge_requests/%d", s.URL, s.Path, p.Number), "state": "opened", "draft": draft,
		"source_branch": p.Head, "target_branch": p.Base, "source_project_id": from, "target_project_id": 7, "sha": s.head(p), "merge_commit_sha": nil, "squash_commit_sha": nil}
	switch p.State {
	case codehost.PullMerged:
		out["state"], out["merge_commit_sha"] = "merged", p.MergeSHA
		return out
	case codehost.PullClosed:
		out["state"] = "closed"
		return out
	}
	// The pipeline of the newest commit, made of its checks.
	pipeline := ""
	for _, st := range s.statuses[s.head(p)] {
		switch g := gitlabStatus(st.State); {
		case g == "failed" || pipeline == "failed":
			pipeline = "failed"
		case g == "running" || pipeline == "running":
			pipeline = "running"
		default:
			pipeline = g
		}
	}
	if pipeline != "" {
		out["head_pipeline"] = map[string]any{"id": 1, "sha": s.head(p), "status": pipeline, "web_url": s.URL + "/" + s.Path + "/-/pipelines/1"}
	}
	switch {
	case !s.settled(p):
		out["detailed_merge_status"] = "checking"
	case s.conflicts(p):
		out["detailed_merge_status"] = "conflict"
	case draft:
		out["detailed_merge_status"] = "draft_status"
	case p.Rule != "":
		out["detailed_merge_status"] = "not_approved"
	default:
		out["detailed_merge_status"] = "mergeable"
	}
	return out
}
