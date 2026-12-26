// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hosttest

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/codehost"
)

const zeros = "0000000000000000000000000000000000000000"

// azure answers like the Azure DevOps REST API 7.0.
func (s *Server) azure(q *request) {
	fail := func(status int, code, msg string) {
		q.json(status, map[string]any{"$id": "1", "message": code + ": " + msg, "typeKey": "GitException"})
	}
	if q.basic() != ":"+s.Token {
		// The service answers a bad token with its sign-in page.
		q.w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q.w.WriteHeader(203)
		_, _ = q.w.Write([]byte("<html><head><title>Azure DevOps Services | Sign In</title></head></html>"))
		return
	}
	query := q.r.URL.Query()
	if query.Get("api-version") == "" {
		fail(400, "VssVersionNotSpecifiedException", "No api-version was supplied")
		return
	}
	i := strings.LastIndex(s.Path, "/")
	project, name := s.Path[:i], s.Path[i+1:]
	at, _ := url.PathUnescape(q.path)
	if org, _, _ := strings.Cut(s.Path, "/"); at == "/"+org+"/_apis/projects" {
		q.json(200, map[string]any{"count": 1, "value": []map[string]string{{"name": project[len(org)+1:]}}})
		return
	}
	if rest, ok := strings.CutPrefix(at, "/"+project+"/_apis/policy/evaluations"); ok && rest == "" {
		p, _ := s.num(strings.TrimPrefix(query.Get("artifactId"), "vstfs:///CodeReview/CodeReviewId/project-1/"))
		if p == nil || !strings.Contains(query.Get("api-version"), "preview") {
			fail(404, "TF401180", "The requested pull request was not found")
			return
		}
		out := []map[string]any{}
		if p.Rule != "" {
			out = append(out, map[string]any{"status": "queued", "configuration": map[string]any{"isEnabled": true, "isBlocking": true, "type": map[string]string{"id": "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd", "displayName": p.Rule}}})
		}
		q.json(200, map[string]any{"count": len(out), "value": out})
		return
	}
	if at == "/"+project+"/_apis/git/policy/configurations" {
		if query.Get("repositoryId") != "repo-1" {
			fail(400, "TF", "repositoryId")
			return
		}
		out := []map[string]any{{"isEnabled": true, "isBlocking": true, "type": map[string]string{"displayName": "File size restriction"}, "settings": map[string]any{"scope": []map[string]any{{"repositoryId": nil}}}}}
		for _, r := range s.rules {
			scope := map[string]any{"repositoryId": "repo-1", "refName": "refs/heads/" + r, "matchKind": "Exact"}
			if strings.HasSuffix(r, "/*") {
				scope["refName"], scope["matchKind"] = "refs/heads/"+strings.TrimSuffix(r, "/*"), "Prefix"
			}
			out = append(out, map[string]any{"isEnabled": true, "isBlocking": true, "type": map[string]string{"displayName": "Minimum number of reviewers"}, "settings": map[string]any{"scope": []any{scope}}})
		}
		q.json(200, map[string]any{"value": out})
		return
	}
	base := "/" + project + "/_apis/git/repositories/" + name
	rest, ok := strings.CutPrefix(at, base)
	if !ok {
		fail(404, "TF401019", "The Git repository with name or identifier "+name+" does not exist")
		return
	}
	list := func(v []map[string]any) { q.json(200, map[string]any{"count": len(v), "value": v}) }
	switch {
	case rest == "":
		q.json(200, map[string]any{"id": "repo-1", "name": name, "defaultBranch": "refs/heads/" + s.DefaultBranch, "webUrl": s.URL + "/" + project + "/_git/" + name, "isDisabled": s.Archived, "project": map[string]string{"id": "project-1"}})
	case rest == "/refs" && q.r.Method == "GET":
		out := []map[string]any{}
		for b, sha := range s.refs {
			if strings.HasPrefix("heads/"+b, query.Get("filter")) {
				out = append(out, map[string]any{"name": "refs/heads/" + b, "objectId": sha})
			}
		}
		list(out)
	case rest == "/refs" && q.r.Method == "POST":
		var in []struct{ Name, OldObjectID, NewObjectID string }
		if !q.read(&in) || len(in) != 1 || in[0].NewObjectID != zeros || s.refs[strings.TrimPrefix(in[0].Name, "refs/heads/")] != in[0].OldObjectID {
			fail(400, "TF401028", "bad ref update")
			return
		}
		delete(s.refs, strings.TrimPrefix(in[0].Name, "refs/heads/"))
		list([]map[string]any{{"name": in[0].Name, "success": true}})
	case strings.HasPrefix(rest, "/commits/"):
		sha, what, _ := strings.Cut(strings.TrimPrefix(rest, "/commits/"), "/")
		switch {
		case s.commits[sha] == nil:
			fail(404, "TF401175", "The version descriptor <Commit: "+sha+"> could not be resolved")
		case what == "":
			q.json(200, map[string]any{"commitId": sha, "comment": s.commits[sha].message, "parents": s.commits[sha].parents})
		case what == "statuses" && q.r.Method == "GET":
			out := []map[string]any{}
			for i, st := range s.statuses[sha] {
				genre, n, ok := strings.Cut(st.Name, "/")
				if !ok {
					genre, n = "", st.Name
				}
				out = append(out, map[string]any{"id": i + 1, "state": pick(map[string]string{codehost.CheckPassed: "succeeded", codehost.CheckRunning: "pending", "skipped": "notApplicable"}, st.State, "failed"),
					"context": map[string]string{"genre": genre, "name": n}})
			}
			out, _ = q.part(out, 100, "top", "", "skip")
			list(out)
		case what == "statuses":
			var in struct {
				State, Description string
				Context            struct{ Name, Genre string }
			}
			state := ""
			if q.read(&in) {
				state = map[string]string{"succeeded": codehost.CheckPassed, "failed": codehost.CheckFailed, "error": codehost.CheckFailed, "pending": codehost.CheckRunning}[in.State]
			}
			if state == "" || in.Context.Name == "" {
				fail(400, "TF", "The status context name is required")
				return
			}
			s.setStatus(sha, Status{Name: strings.Trim(in.Context.Genre+"/"+in.Context.Name, "/"), State: state, Description: in.Description})
			q.json(201, map[string]string{"state": in.State})
		default:
			fail(404, "TF", "not found")
		}
	case rest == "/items":
		ref := query.Get("versionDescriptor.version")
		f, ok := s.at(ref, strings.TrimPrefix(query.Get("path"), "/"))
		if _, isBranch := s.refs[ref]; isBranch != (query.Get("versionDescriptor.versionType") == "branch") {
			ok = false
		}
		if !ok {
			fail(404, "TF401174", "The item '"+query.Get("path")+"' could not be found in the repository '"+name+"' at the version specified")
			return
		}
		if query.Get("$format") == "octetStream" {
			q.w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = q.w.Write(f.data)
			return
		}
		q.json(200, map[string]any{"objectId": hash(string(f.data)), "gitObjectType": "blob", "path": query.Get("path")})
	case rest == "/pushes" && q.r.Method == "POST":
		s.azurePush(q, fail)
	case rest == "/pullrequests" && q.r.Method == "POST":
		var in struct {
			SourceRefName, TargetRefName, Title, Description string
			IsDraft                                          bool
		}
		if !q.read(&in) || in.Title == "" || !strings.HasPrefix(in.SourceRefName, "refs/heads/") || !strings.HasPrefix(in.TargetRefName, "refs/heads/") {
			fail(400, "TF401398", "The pull request cannot be activated because the source and/or the target branch no longer exists")
			return
		}
		if utf8.RuneCountInString(in.Description) > 4000 {
			fail(400, "TF401198", "Invalid argument value. Parameter name: A maximum of 4000 characters is allowed in the description")
			return
		}
		p, bad := s.open(Pull{Title: in.Title, Body: in.Description, Head: strings.TrimPrefix(in.SourceRefName, "refs/heads/"), Base: strings.TrimPrefix(in.TargetRefName, "refs/heads/"), Draft: in.IsDraft})
		if bad == "exists" {
			fail(409, "TF401179", "An active pull request for the source and target branch already exists")
			return
		}
		if bad != "" {
			fail(400, "TF401398", "The pull request cannot be activated because the source and/or the target branch no longer exists")
			return
		}
		q.json(201, s.azurePull(p))
	case strings.HasPrefix(strings.ToLower(rest), "/pullrequests/"):
		p, what := s.num(rest[len("/pullrequests/"):])
		if p == nil {
			fail(404, "TF401180", "The requested pull request was not found")
			return
		}
		s.azureOne(q, p, what, fail)
	default:
		fail(404, "TF", "not found")
	}
}

func (s *Server) azureOne(q *request, p *Pull, what string, fail func(int, string, string)) {
	switch q.r.Method + " " + what {
	case "GET ":
		q.json(200, s.azurePull(p))
	case "GET /statuses":
		q.json(200, map[string]any{"count": 0, "value": []any{}})
	case "POST /threads":
		var in struct {
			Comments []struct{ Content string }
			Status   string
		}
		if !q.read(&in) || len(in.Comments) != 1 || in.Comments[0].Content == "" {
			fail(400, "TF", "a comment is required")
			return
		}
		p.Comments = append(p.Comments, in.Comments[0].Content)
		q.json(200, map[string]int{"id": len(p.Comments)})
	case "PATCH ":
		var in struct {
			Status                string
			IsDraft               *bool
			LastMergeSourceCommit struct{ CommitID string }
			CompletionOptions     struct {
				MergeCommitMessage, MergeStrategy string
				BypassPolicy                      bool
			}
		}
		q.read(&in)
		if p.State != codehost.PullOpen {
			fail(400, "TF401181", "The pull request cannot be edited due to its state")
			return
		}
		if in.IsDraft != nil {
			p.Draft = *in.IsDraft
		}
		switch in.Status {
		case "":
		case "abandoned":
			p.State = codehost.PullClosed
		case "completed":
			switch {
			case in.LastMergeSourceCommit.CommitID != s.refs[p.Head]:
				fail(409, "TF401192", "The source branch has been modified since the last merge attempt")
				return
			case p.Draft:
				fail(400, "TF401181", "A draft pull request cannot be completed")
				return
			case p.Rule != "" || s.conflicts(p):
				if in.CompletionOptions.BypassPolicy {
					fail(403, "TF401027", "You need the bypass permission")
					return
				}
				q.json(200, s.azurePull(p))
				return
			}
			before := s.azurePull(p) // the merge runs in the background
			s.merge(p, in.CompletionOptions.MergeCommitMessage)
			q.json(200, before)
			return
		default:
			fail(400, "TF", "bad status")
			return
		}
		q.json(200, s.azurePull(p))
	default:
		fail(404, "TF", "not found")
	}
}

func (s *Server) azurePull(p *Pull) map[string]any {
	i := strings.LastIndex(s.Path, "/")
	out := map[string]any{"pullRequestId": p.Number, "title": p.Title, "status": map[string]string{codehost.PullOpen: "active", codehost.PullMerged: "completed", codehost.PullClosed: "abandoned"}[p.State],
		"isDraft": p.Draft, "sourceRefName": "refs/heads/" + p.Head, "targetRefName": "refs/heads/" + p.Base, "lastMergeSourceCommit": map[string]string{"commitId": s.head(p)},
		"repository": map[string]string{"webUrl": fmt.Sprintf("%s/%s/_git/%s", s.URL, strings.ReplaceAll(s.Path[:i], " ", "%20"), s.Path[i+1:])}}
	if p.Fork {
		out["forkSource"] = map[string]string{"name": "refs/heads/" + p.Head}
	}
	switch {
	case p.State == codehost.PullMerged:
		out["mergeStatus"], out["lastMergeCommit"] = "succeeded", map[string]string{"commitId": p.MergeSHA}
	case !s.settled(p):
		out["mergeStatus"] = "queued"
	case s.conflicts(p):
		out["mergeStatus"] = "conflicts"
	default:
		out["mergeStatus"] = "succeeded"
	}
	return out
}

func (s *Server) azurePush(q *request, fail func(int, string, string)) {
	var in struct {
		RefUpdates []struct{ Name, OldObjectID string }
		Commits    []struct {
			Comment string
			Author  struct{ Name, Email string }
			Changes []struct {
				ChangeType string
				Item       struct{ Path string }
				NewContent struct{ Content, ContentType string }
			}
		}
	}
	if !q.read(&in) || len(in.RefUpdates) != 1 || len(in.Commits) != 1 || len(in.Commits[0].Changes) == 0 {
		fail(400, "TF402462", "The push request must contain one ref update and one commit")
		return
	}
	branch := strings.TrimPrefix(in.RefUpdates[0].Name, "refs/heads/")
	from := in.RefUpdates[0].OldObjectID
	if at := s.refs[branch]; at != "" && at != from {
		fail(409, "TF401028", "The reference '"+in.RefUpdates[0].Name+"' has already been updated by another client")
		return
	}
	if s.commits[from] == nil {
		fail(404, "TF401035", "The object '"+from+"' does not exist")
		return
	}
	if s.protected(branch) {
		fail(403, "TF402455", "Pushes to this branch are not permitted; you must use a pull request to update this branch")
		return
	}
	change := map[string]*file{}
	for _, c := range in.Commits[0].Changes {
		p := strings.TrimPrefix(c.Item.Path, "/")
		old, there := s.commits[from].files[p]
		switch c.ChangeType {
		case "add":
			if there {
				fail(400, "TF401021", "The path '"+c.Item.Path+"' specified in the add operation already exists")
				return
			}
		case "edit", "delete":
			if !there {
				fail(400, "TF401022", "The path '"+c.Item.Path+"' does not exist at the specified version")
				return
			}
		default:
			fail(400, "TF", "bad changeType")
			return
		}
		if c.ChangeType == "delete" {
			change[p] = nil
			continue
		}
		data := []byte(c.NewContent.Content)
		if c.NewContent.ContentType == "base64encoded" {
			data, _ = b64(c.NewContent.Content)
		}
		change[p] = &file{data: data, exec: old.exec}
	}
	a := in.Commits[0].Author
	sha := s.commit(from, change, in.Commits[0].Comment, a.Name+" <"+a.Email+">")
	old := s.refs[branch]
	if old == "" {
		old = zeros
	}
	s.refs[branch] = sha
	q.json(201, map[string]any{"commits": []map[string]string{{"commitId": sha}}, "refUpdates": []map[string]string{{"name": in.RefUpdates[0].Name, "oldObjectId": old, "newObjectId": sha}}})
}
