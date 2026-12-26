// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hosttest

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/codehost"
)

// bitbucket answers like the Bitbucket Cloud REST API 2.0.
func (s *Server) bitbucket(q *request) {
	fail := func(status int, msg string) {
		q.json(status, map[string]any{"type": "error", "error": map[string]string{"message": msg}})
	}
	if q.r.Header.Get("Authorization") != "Bearer "+s.Token && q.basic() != s.Token {
		fail(401, "Token is invalid, expired, or not supported for this endpoint.")
		return
	}
	if q.path == "/2.0/user" {
		q.json(200, map[string]any{"display_name": "Dana", "type": "user"})
		return
	}
	base := "/2.0/repositories/" + s.Path
	if q.path != base && !strings.HasPrefix(q.path, base+"/") {
		fail(404, "Repository "+s.Path+" not found")
		return
	}
	page := func(values any) { q.json(200, map[string]any{"pagelen": 100, "page": 1, "values": values}) }
	switch rest := strings.TrimPrefix(q.path, base); {
	case rest == "" && q.r.Method == "GET":
		q.json(200, map[string]any{"full_name": s.Path, "mainbranch": map[string]string{"name": s.DefaultBranch, "type": "branch"},
			"links": map[string]any{"html": map[string]string{"href": s.URL + "/" + s.Path}}})
	case strings.HasPrefix(rest, "/refs/branches/"):
		name, _ := url.PathUnescape(strings.TrimPrefix(rest, "/refs/branches/"))
		sha := s.refs[name]
		switch {
		case sha == "":
			fail(404, "No such branch")
		case q.r.Method == "DELETE":
			delete(s.refs, name)
			q.w.WriteHeader(204)
		default:
			q.json(200, map[string]any{"name": name, "target": map[string]string{"hash": sha}, "default_merge_strategy": "merge_commit", "merge_strategies": []string{"merge_commit", "squash"}})
		}
	case rest == "/branch-restrictions":
		out := []map[string]any{}
		for i, r := range s.rules {
			out = append(out, map[string]any{"id": i + 1, "kind": "push", "branch_match_kind": "glob", "pattern": r})
		}
		page(out)
	case rest == "/src" && q.r.Method == "POST":
		s.bitbucketCommit(q, fail)
	case strings.HasPrefix(rest, "/src/"):
		sha, esc, _ := strings.Cut(strings.TrimPrefix(rest, "/src/"), "/")
		name, _ := url.PathUnescape(esc)
		f, ok := s.at(sha, name)
		if !ok {
			fail(404, "No such file or directory: "+name)
			return
		}
		_, _ = q.w.Write(f.data)
	case strings.HasPrefix(rest, "/commit/"):
		sha, what, _ := strings.Cut(strings.TrimPrefix(rest, "/commit/"), "/")
		full := ""
		for k := range s.commits {
			if len(sha) >= 7 && strings.HasPrefix(k, sha) {
				full = k
			}
		}
		switch {
		case full == "":
			fail(404, "Commit not found")
		case what == "":
			q.json(200, map[string]any{"hash": full, "message": s.commits[full].message})
		case what == "statuses":
			out := []map[string]any{}
			for _, st := range s.statuses[full] {
				out = append(out, map[string]any{"key": st.Name, "name": st.Name, "state": pick(map[string]string{codehost.CheckPassed: "SUCCESSFUL", codehost.CheckRunning: "INPROGRESS"}, st.State, "FAILED")})
			}
			some, more := q.part(out, 10, "pagelen", "page", "")
			v := map[string]any{"pagelen": len(some), "values": some}
			if more {
				v["next"] = s.URL + q.path + "?page=next"
			}
			q.json(200, v)
		case what == "statuses/build" && q.r.Method == "POST":
			var in struct{ Key, State, URL, Description string }
			state := ""
			if q.read(&in) {
				state = map[string]string{"SUCCESSFUL": codehost.CheckPassed, "FAILED": codehost.CheckFailed, "INPROGRESS": codehost.CheckRunning}[in.State]
			}
			if state == "" || in.Key == "" || in.URL == "" {
				fail(400, "Bad request: key, state and url are required")
				return
			}
			s.setStatus(full, Status{Name: in.Key, State: state, Description: in.Description})
			q.json(201, map[string]string{"key": in.Key, "state": in.State})
		default:
			fail(404, "Not found")
		}
	case rest == "/pullrequests" && q.r.Method == "POST":
		type end struct {
			Branch struct{ Name string } `json:"branch"`
		}
		var in struct {
			Title, Description  string
			Draft               bool
			Source, Destination end
		}
		if !q.read(&in) || in.Title == "" {
			fail(400, "title: This field is required")
			return
		}
		p, bad := s.open(Pull{Title: in.Title, Body: in.Description, Head: in.Source.Branch.Name, Base: in.Destination.Branch.Name, Draft: in.Draft})
		if bad != "" {
			fail(400, "There are no changes to be pulled, or the "+bad+" branch does not exist")
			return
		}
		q.json(201, s.bitbucketPull(p))
	case strings.HasPrefix(rest, "/pullrequests/"):
		p, what := s.num(strings.TrimPrefix(rest, "/pullrequests/"))
		if p == nil {
			fail(404, "Pull request not found")
			return
		}
		s.bitbucketOne(q, p, what, fail)
	default:
		fail(404, "Not found")
	}
}

func (s *Server) bitbucketOne(q *request, p *Pull, what string, fail func(int, string)) {
	switch q.r.Method + " " + what {
	case "GET ":
		q.json(200, s.bitbucketPull(p))
	case "PUT ":
		var in struct {
			Title string
			Draft *bool
		}
		if !q.read(&in) || p.State != codehost.PullOpen {
			fail(400, "This pull request is already closed")
			return
		}
		if in.Title != "" {
			p.Title = in.Title
		}
		if in.Draft != nil {
			p.Draft = *in.Draft
		}
		q.json(200, s.bitbucketPull(p))
	case "POST /decline":
		if p.State != codehost.PullOpen {
			fail(400, "This pull request is already closed")
			return
		}
		p.State = codehost.PullClosed
		q.json(200, s.bitbucketPull(p))
	case "POST /comments":
		var in struct{ Content struct{ Raw string } }
		if !q.read(&in) || in.Content.Raw == "" {
			fail(400, "content: This field is required")
			return
		}
		p.Comments = append(p.Comments, in.Content.Raw)
		q.json(201, map[string]int{"id": len(p.Comments)})
	case "GET /mergeability/checks":
		status := "PASSED"
		if !s.settled(p) {
			status = "PENDING"
		}
		out := []map[string]any{
			{"type": "pullrequest_state_check", "status": "PASSED", "required": true, "blocking": p.Draft || p.State != codehost.PullOpen},
			{"type": "git_mergeability_check", "status": status, "required": true, "blocking": status == "PENDING" || s.conflicts(p)}}
		if p.Rule != "" {
			out = append(out, map[string]any{"type": "standard_merge_check", "status": "FAILED", "required": true, "blocking": true, "check": map[string]string{"type": "standard_merge_check_definition", "kind": p.Rule}})
		}
		q.json(200, map[string]any{"size": len(out), "values": out})
	case "POST /merge":
		var in struct {
			Type, Message string
			Strategy      string `json:"merge_strategy"`
		}
		q.read(&in)
		if p.State != codehost.PullOpen || p.Draft || p.Rule != "" || s.conflicts(p) {
			fail(400, "This pull request can't be merged")
			return
		}
		if in.Message == "" {
			in.Message = fmt.Sprintf("Merged in %s (pull request #%d)", p.Head, p.Number)
		}
		s.merge(p, in.Message)
		if s.SlowMerge {
			p.looks = 0
			q.w.Header().Set("Location", s.URL+q.path+"/task-status/a1b2")
			q.w.WriteHeader(202)
			return
		}
		q.json(200, s.bitbucketPull(p))
	case "GET /merge/task-status/a1b2":
		if p.looks++; p.looks < 2 {
			q.json(200, map[string]string{"task_status": "PENDING"})
			return
		}
		q.json(200, map[string]any{"task_status": "SUCCESS", "merge_result": s.bitbucketPull(p)})
	default:
		fail(404, "Not found")
	}
}

func (s *Server) bitbucketPull(p *Pull) map[string]any {
	short := func(sha string) string {
		if len(sha) > 12 {
			return sha[:12]
		}
		return sha
	}
	from := s.Path
	if p.Fork {
		from = "someone/shop"
	}
	out := map[string]any{"id": p.Number, "title": p.Title, "draft": p.Draft, "state": map[string]string{codehost.PullOpen: "OPEN", codehost.PullMerged: "MERGED", codehost.PullClosed: "DECLINED"}[p.State],
		"source":      map[string]any{"branch": map[string]string{"name": p.Head}, "commit": map[string]string{"hash": short(s.head(p))}, "repository": map[string]string{"full_name": from}},
		"destination": map[string]any{"branch": map[string]string{"name": p.Base}}, "merge_commit": nil,
		"links": map[string]any{"html": map[string]string{"href": fmt.Sprintf("%s/%s/pull-requests/%d", s.URL, s.Path, p.Number)}}}
	if p.MergeSHA != "" {
		out["merge_commit"] = map[string]string{"hash": short(p.MergeSHA)}
	}
	return out
}

func (s *Server) bitbucketCommit(q *request, fail func(int, string)) {
	ct, params, err := mime.ParseMediaType(q.r.Header.Get("Content-Type"))
	if err != nil || ct != "multipart/form-data" {
		fail(400, "multipart/form-data expected")
		return
	}
	form := map[string]string{}
	change := map[string]*file{}
	mr := multipart.NewReader(bytes.NewReader(q.body), params["boundary"])
	for {
		part, err := mr.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			fail(400, "bad form")
			return
		}
		data, _ := io.ReadAll(part)
		_, disp, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		if err != nil {
			fail(400, "bad Content-Disposition")
			return
		}
		name := disp["name"]
		if _, isFile := disp["filename"]; isFile {
			change[strings.TrimPrefix(name, "/")] = &file{data: data, exec: disp["x-attributes"] == "executable"}
		} else if name == "files" {
			if p := strings.TrimPrefix(string(data), "/"); change[p] == nil {
				change[p] = nil
			}
		} else {
			form[name] = string(data)
		}
	}
	branch, parent := form["branch"], form["parents"]
	if branch == "" {
		branch = s.DefaultBranch
	}
	at := s.refs[branch]
	switch {
	case s.protected(branch):
		fail(403, "Permission denied to update branch "+branch)
		return
	case at != "" && parent != "" && parent != at:
		fail(409, "The parent is not the tip of the branch")
		return
	case at == "" && s.commits[parent] == nil:
		fail(404, "Commit not found")
		return
	case at == "":
		at = parent
	}
	sha := s.commit(at, change, form["message"], form["author"])
	s.refs[branch] = sha
	q.w.Header().Set("Location", s.URL+"/2.0/repositories/"+s.Path+"/commit/"+sha)
	q.w.WriteHeader(201)
}
