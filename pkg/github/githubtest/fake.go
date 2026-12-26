// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package githubtest is an in-memory GitHub REST API for tests. It speaks
// the subset package github uses: repositories, branches, the Git data API
// (blobs, trees, commits, refs) and pull requests.
package githubtest

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
)

// Pull is a pull request opened on the fake.
type Pull struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	Head   string `json:"head"`
	Base   string `json:"base"`
	Body   string `json:"body"`
	Draft  bool   `json:"draft"`
}

type commit struct {
	tree    string
	parents []string
	message string
}

// Server is a fake GitHub for one repository.
type Server struct {
	*httptest.Server
	Owner, Repo   string
	DefaultBranch string
	Token         string

	mu        sync.Mutex
	blobs     map[string][]byte
	trees     map[string]map[string]string // tree sha -> path -> blob sha
	commits   map[string]commit
	refs      map[string]string // branch -> sha
	protected map[string]bool
	pulls     []Pull
	requests  []string
}

// New starts a fake for owner/repo with the given default branch. Requests
// must carry "Authorization: Bearer <token>" when token is not empty.
func New(owner, repo, defaultBranch, token string) *Server {
	s := &Server{Owner: owner, Repo: repo, DefaultBranch: defaultBranch, Token: token,
		blobs: map[string][]byte{}, trees: map[string]map[string]string{}, commits: map[string]commit{},
		refs: map[string]string{}, protected: map[string]bool{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// AddCommit registers an existing commit (for example the local HEAD) with
// its files, and points branch at it when branch is not empty.
func (s *Server) AddCommit(sha, branch string, files map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tree := map[string]string{}
	for p, c := range files {
		tree[p] = s.putBlob([]byte(c))
	}
	tsha := s.putTree(tree)
	s.commits[sha] = commit{tree: tsha}
	if branch != "" {
		s.refs[branch] = sha
	}
}

// Protect marks a branch as protected (creating it at sha when missing).
func (s *Server) Protect(branch, sha string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.protected[branch] = true
	if _, ok := s.refs[branch]; !ok {
		s.refs[branch] = sha
	}
}

// Pulls returns the pull requests opened so far.
func (s *Server) Pulls() []Pull {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Pull(nil), s.pulls...)
}

// Ref returns the commit a branch points at.
func (s *Server) Ref(branch string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.refs[branch]
	return v, ok
}

// Requests lists "METHOD /path" for every request received.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// Files returns the files of the tree at commit sha.
func (s *Server) Files(sha string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.commits[sha]
	if !ok {
		return nil
	}
	out := map[string]string{}
	for p, b := range s.trees[c.tree] {
		out[p] = string(s.blobs[b])
	}
	return out
}

// Parents returns a commit's parents and message.
func (s *Server) Parents(sha string) ([]string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.commits[sha]
	return append([]string(nil), c.parents...), c.message
}

func hash(parts ...string) string {
	h := sha1.New()
	for _, p := range parts {
		io.WriteString(h, p)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) putBlob(b []byte) string {
	sha := hash("blob", string(b))
	s.blobs[sha] = append([]byte(nil), b...)
	return sha
}

func (s *Server) putTree(t map[string]string) string {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := []string{"tree"}
	for _, k := range keys {
		parts = append(parts, k, t[k])
	}
	sha := hash(parts...)
	s.trees[sha] = t
	return sha
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	if s.Token != "" && r.Header.Get("Authorization") != "Bearer "+s.Token {
		fail(w, http.StatusUnauthorized, "Bad credentials")
		return
	}
	prefix := "/repos/" + s.Owner + "/" + s.Repo
	if !strings.HasPrefix(r.URL.Path, prefix) {
		fail(w, http.StatusNotFound, "Not Found")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	body, _ := io.ReadAll(r.Body)
	switch {
	case rest == "" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"full_name": s.Owner + "/" + s.Repo, "default_branch": s.DefaultBranch,
			"html_url": s.URL + "/" + s.Owner + "/" + s.Repo, "permissions": map[string]bool{"push": true}})
	case strings.HasPrefix(rest, "/branches/") && r.Method == http.MethodGet:
		name := strings.TrimPrefix(rest, "/branches/")
		sha, ok := s.refs[name]
		if !ok {
			fail(w, http.StatusNotFound, "Branch not found")
			return
		}
		writeJSON(w, 200, map[string]any{"name": name, "protected": s.protected[name], "commit": map[string]string{"sha": sha}})
	case strings.HasPrefix(rest, "/git/commits/") && r.Method == http.MethodGet:
		sha := strings.TrimPrefix(rest, "/git/commits/")
		c, ok := s.commits[sha]
		if !ok {
			fail(w, http.StatusNotFound, "Not Found")
			return
		}
		writeJSON(w, 200, map[string]any{"sha": sha, "tree": map[string]string{"sha": c.tree}, "message": c.message})
	case rest == "/git/blobs" && r.Method == http.MethodPost:
		var in struct{ Content, Encoding string }
		if json.Unmarshal(body, &in) != nil || in.Encoding != "base64" {
			fail(w, 422, "Invalid blob")
			return
		}
		b, err := base64.StdEncoding.DecodeString(in.Content)
		if err != nil {
			fail(w, 422, "Invalid base64")
			return
		}
		writeJSON(w, 201, map[string]string{"sha": s.putBlob(b)})
	case rest == "/git/trees" && r.Method == http.MethodPost:
		var in struct {
			BaseTree string `json:"base_tree"`
			Tree     []struct {
				Path string  `json:"path"`
				Mode string  `json:"mode"`
				Type string  `json:"type"`
				SHA  *string `json:"sha"`
			} `json:"tree"`
		}
		if json.Unmarshal(body, &in) != nil {
			fail(w, 422, "Invalid tree")
			return
		}
		base, ok := s.trees[in.BaseTree]
		if in.BaseTree != "" && !ok {
			fail(w, 422, "base_tree not found")
			return
		}
		nt := map[string]string{}
		for k, v := range base {
			nt[k] = v
		}
		for _, e := range in.Tree {
			if e.SHA == nil {
				delete(nt, e.Path)
				continue
			}
			if _, ok := s.blobs[*e.SHA]; !ok {
				fail(w, 422, "blob not found")
				return
			}
			nt[e.Path] = *e.SHA
		}
		writeJSON(w, 201, map[string]string{"sha": s.putTree(nt)})
	case rest == "/git/commits" && r.Method == http.MethodPost:
		var in struct {
			Message string   `json:"message"`
			Tree    string   `json:"tree"`
			Parents []string `json:"parents"`
		}
		if json.Unmarshal(body, &in) != nil {
			fail(w, 422, "Invalid commit")
			return
		}
		if _, ok := s.trees[in.Tree]; !ok {
			fail(w, 422, "tree not found")
			return
		}
		for _, p := range in.Parents {
			if _, ok := s.commits[p]; !ok {
				fail(w, 422, "parent not found")
				return
			}
		}
		sha := hash(append([]string{"commit", in.Tree, in.Message}, in.Parents...)...)
		s.commits[sha] = commit{tree: in.Tree, parents: in.Parents, message: in.Message}
		writeJSON(w, 201, map[string]string{"sha": sha})
	case rest == "/git/refs" && r.Method == http.MethodPost:
		var in struct{ Ref, SHA string }
		if json.Unmarshal(body, &in) != nil || !strings.HasPrefix(in.Ref, "refs/heads/") {
			fail(w, 422, "Invalid ref")
			return
		}
		name := strings.TrimPrefix(in.Ref, "refs/heads/")
		if _, ok := s.refs[name]; ok {
			fail(w, 422, "Reference already exists")
			return
		}
		if _, ok := s.commits[in.SHA]; !ok {
			fail(w, 422, "Object does not exist")
			return
		}
		s.refs[name] = in.SHA
		writeJSON(w, 201, map[string]string{"ref": in.Ref})
	case rest == "/pulls" && r.Method == http.MethodPost:
		var in Pull
		if json.Unmarshal(body, &in) != nil {
			fail(w, 422, "Invalid pull request")
			return
		}
		if _, ok := s.refs[in.Head]; !ok {
			fail(w, 422, "head branch not found")
			return
		}
		if _, ok := s.refs[in.Base]; !ok {
			fail(w, 422, "base branch not found")
			return
		}
		in.Number = len(s.pulls) + 1
		s.pulls = append(s.pulls, in)
		writeJSON(w, 201, map[string]any{"number": in.Number, "html_url": fmt.Sprintf("%s/%s/%s/pull/%d", s.URL, s.Owner, s.Repo, in.Number),
			"state": "open", "draft": in.Draft, "title": in.Title})
	default:
		fail(w, http.StatusNotFound, "Not Found")
	}
}
