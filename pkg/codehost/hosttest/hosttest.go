// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package hosttest is a code host in memory for tests: one repository that
// answers like GitHub, GitLab, Bitbucket Cloud or Azure DevOps. Each kind
// follows the published REST API of the product for the calls package codehost
// makes, with its checks and its error answers.
package hosttest

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/codefreex/kestiro/pkg/codehost"
)

type file struct {
	data []byte
	exec bool
}

type commit struct {
	files   map[string]file
	parents []string
	message string
	author  string
}

// Pull is a proposed change on the server.
type Pull struct {
	Number     int
	Title      string
	Body       string
	Head, Base string
	Draft      bool
	State      string // open, merged, closed
	MergeSHA   string
	MergedHead string
	Comments   []string
	// Rule, when set, is a rule of the base branch that is not met.
	Rule string
	// Fork is true when the change comes from another repository.
	Fork bool
	// looks counts how often the state was read; the first answers say
	// that the server is still working it out.
	looks int
}

// TooBig is content every server here refuses in a commit, for tests of a
// push that fails half way.
const TooBig = "a file over the size limit of this server"

// Status is one commit status or check.
type Status struct {
	Name, State, Description string
}

// Server is one repository on a code host.
type Server struct {
	*httptest.Server
	Kind          codehost.Kind
	Path          string
	DefaultBranch string
	Token         string
	// Archived repositories take no changes.
	Archived bool
	// SlowMerge makes the host work out whether a change can be merged, and
	// the merge itself, in the background.
	SlowMerge bool

	mu       sync.Mutex
	commits  map[string]*commit
	refs     map[string]string
	rules    []string // protected branch names or patterns
	pulls    []*Pull
	statuses map[string][]Status
	requests []string
	fail     map[string]int // "METHOD suffix" -> status to answer once
}

// New starts a server for the repository at path ("acme/shop", or
// "acme/web/shop" for Azure DevOps).
func New(kind codehost.Kind, repo, defaultBranch, token string) *Server {
	s := &Server{Kind: kind, Path: repo, DefaultBranch: defaultBranch, Token: token,
		commits: map[string]*commit{}, refs: map[string]string{}, statuses: map[string][]Status{}, fail: map[string]int{}}
	h := map[codehost.Kind]func(*request){codehost.GitHub: s.github, codehost.GitLab: s.gitlab, codehost.Bitbucket: s.bitbucket, codehost.Azure: s.azure}[kind]
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		for k, status := range s.fail {
			m, suffix, _ := strings.Cut(k, " ")
			if r.Method == m && strings.HasSuffix(r.URL.Path, suffix) {
				delete(s.fail, k)
				w.WriteHeader(status)
				return
			}
		}
		if r.Method == http.MethodPost && (bytes.Contains(body, []byte(TooBig)) || bytes.Contains(body, []byte(base64.StdEncoding.EncodeToString([]byte(TooBig))))) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		h(&request{w: w, r: r, body: body, path: r.URL.EscapedPath()})
	}))
	return s
}

// Host opens the repository as package codehost does.
func (s *Server) Host() codehost.Host {
	h, err := codehost.New(s.Kind, s.URL, s.Token, s.Path, nil)
	if err != nil {
		panic(err)
	}
	return h
}

// Remote is an address for the repository on the public service.
func (s *Server) Remote() string {
	switch s.Kind {
	case codehost.GitLab:
		return "https://gitlab.com/" + s.Path + ".git"
	case codehost.Bitbucket:
		return "https://bitbucket.org/" + s.Path + ".git"
	case codehost.Azure:
		i := strings.LastIndex(s.Path, "/")
		return "https://dev.azure.com/" + s.Path[:i] + "/_git" + s.Path[i:]
	}
	return "https://github.com/" + s.Path + ".git"
}

func (s *Server) locked(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// AddCommit registers an existing commit (for example the local HEAD) with
// its files, and points branch at it when branch is not empty.
func (s *Server) AddCommit(sha, branch string, files map[string]string, parents ...string) {
	s.locked(func() {
		c := &commit{files: map[string]file{}, parents: parents}
		for p, d := range files {
			c.files[p] = file{data: []byte(d)}
		}
		s.commits[sha] = c
		if branch != "" {
			s.refs[branch] = sha
		}
	})
}

// Commit makes a new commit on a branch, as a colleague would.
func (s *Server) Commit(branch, message string, files map[string]string) string {
	sha := ""
	s.locked(func() {
		ch := map[string]*file{}
		for p, d := range files {
			ch[p] = &file{data: []byte(d)}
		}
		sha = s.commit(s.refs[branch], ch, message, "Dana <dana@acme.example>")
		s.refs[branch] = sha
	})
	return sha
}

// Protect adds a protected branch name or pattern.
func (s *Server) Protect(rule string) { s.locked(func() { s.rules = append(s.rules, rule) }) }

// FailOnce answers the next matching request with an empty error.
func (s *Server) FailOnce(method, suffix string, status int) {
	s.locked(func() { s.fail[method+" "+suffix] = status })
}

// SetCheck sets a check of the project on a commit: passed, failed, running
// or skipped.
func (s *Server) SetCheck(sha, name, state string) {
	s.locked(func() { s.setStatus(sha, Status{Name: name, State: state}) })
}

func (s *Server) setStatus(sha string, st Status) {
	for i, old := range s.statuses[sha] {
		if old.Name == st.Name {
			s.statuses[sha][i] = st
			return
		}
	}
	s.statuses[sha] = append(s.statuses[sha], st)
}

// Statuses returns the statuses on a commit.
func (s *Server) Statuses(sha string) (out []Status) {
	s.locked(func() { out = append(out, s.statuses[sha]...) })
	return out
}

// SetRule marks a rule of the base branch as not met ("" clears it).
func (s *Server) SetRule(number int, rule string) {
	s.locked(func() { s.pulls[number-1].Rule = rule })
}

// SetFork marks a proposed change as one from another repository.
func (s *Server) SetFork(number int) { s.locked(func() { s.pulls[number-1].Fork = true }) }

// Unfork undoes SetFork.
func (s *Server) Unfork(number int) { s.locked(func() { s.pulls[number-1].Fork = false }) }

// Pulls returns the proposed changes so far.
func (s *Server) Pulls() (out []Pull) {
	s.locked(func() {
		for _, p := range s.pulls {
			c := *p
			c.Comments = append([]string(nil), p.Comments...)
			out = append(out, c)
		}
	})
	return out
}

// Ref returns the commit a branch points at.
func (s *Server) Ref(branch string) (sha string, ok bool) {
	s.locked(func() { sha, ok = s.refs[branch] })
	return sha, ok
}

// Files returns the files at a commit.
func (s *Server) Files(sha string) map[string]string {
	out := map[string]string{}
	s.locked(func() {
		if c := s.commits[sha]; c != nil {
			for p, f := range c.files {
				out[p] = string(f.data)
			}
		}
	})
	return out
}

// Executable reports whether a file is executable at a commit.
func (s *Server) Executable(sha, name string) (x bool) {
	s.locked(func() {
		if c := s.commits[sha]; c != nil {
			x = c.files[name].exec
		}
	})
	return x
}

// Log returns the first line of every commit message from sha back to the
// first commit with no parent here.
func (s *Server) Log(sha string) (out []string) {
	s.locked(func() {
		for c := s.commits[sha]; c != nil; {
			line, _, _ := strings.Cut(c.message, "\n")
			out = append(out, line)
			if len(c.parents) == 0 {
				break
			}
			c = s.commits[c.parents[0]]
		}
	})
	return out
}

// Requests lists "METHOD /path" for every request.
func (s *Server) Requests() (out []string) {
	s.locked(func() { out = append(out, s.requests...) })
	return out
}

func hash(parts ...string) string {
	h := sha1.New()
	for _, p := range parts {
		io.WriteString(h, p)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// commit adds a commit on parent; a nil file is deleted.
func (s *Server) commit(parent string, change map[string]*file, message, author string) string {
	c := &commit{files: map[string]file{}, parents: []string{parent}, message: message, author: author}
	for p, f := range s.commits[parent].files {
		c.files[p] = f
	}
	for p, f := range change {
		if f == nil {
			delete(c.files, p)
		} else {
			c.files[p] = *f
		}
	}
	return s.put(c)
}

func (s *Server) put(c *commit) string {
	names := make([]string, 0, len(c.files))
	for p := range c.files {
		names = append(names, p)
	}
	sort.Strings(names)
	parts := append([]string{c.message, fmt.Sprint(len(s.commits))}, c.parents...)
	for _, p := range names {
		parts = append(parts, p, string(c.files[p].data))
	}
	sha := hash(parts...)
	s.commits[sha] = c
	return sha
}

func (s *Server) protected(branch string) bool {
	for _, r := range s.rules {
		if r == branch {
			return true
		}
		if ok, _ := path.Match(strings.ReplaceAll(r, "/", "\x01"), strings.ReplaceAll(branch, "/", "\x01")); ok {
			return true
		}
	}
	return false
}

func (s *Server) ancestors(sha string) map[string]bool {
	seen := map[string]bool{}
	todo := []string{sha}
	for len(todo) > 0 {
		at := todo[0]
		todo = todo[1:]
		if seen[at] || s.commits[at] == nil {
			continue
		}
		seen[at] = true
		todo = append(todo, s.commits[at].parents...)
	}
	return seen
}

// merged works out what a merge of head into base gives.
func (s *Server) merged(head, base string) (map[string]*file, bool) {
	on := s.ancestors(base)
	fork := head
	for !on[fork] {
		c := s.commits[fork]
		if c == nil || len(c.parents) == 0 {
			return nil, false
		}
		fork = c.parents[0]
	}
	h, b, f := s.commits[head].files, s.commits[base].files, s.commits[fork].files
	same := func(a, b file, okA, okB bool) bool {
		return okA == okB && bytes.Equal(a.data, b.data) && a.exec == b.exec
	}
	change := map[string]*file{}
	names := map[string]bool{}
	for p := range h {
		names[p] = true
	}
	for p := range f {
		names[p] = true
	}
	for p := range names {
		hf, okH := h[p]
		ff, okF := f[p]
		if same(hf, ff, okH, okF) {
			continue
		}
		bf, okB := b[p]
		if !same(bf, ff, okB, okF) && !same(bf, hf, okB, okH) {
			return nil, false
		}
		if okH {
			c := hf
			change[p] = &c
		} else {
			change[p] = nil
		}
	}
	return change, true
}

func (s *Server) head(p *Pull) string {
	if p.State == codehost.PullMerged {
		return p.MergedHead
	}
	return s.refs[p.Head]
}

func (s *Server) conflicts(p *Pull) bool {
	_, ok := s.merged(s.head(p), s.refs[p.Base])
	return !ok
}

// settled reports whether the server knows yet if p can be merged.
func (s *Server) settled(p *Pull) bool {
	p.looks++
	return !s.SlowMerge || p.looks > 2
}

func (s *Server) merge(p *Pull, message string) {
	head := s.refs[p.Head]
	change, _ := s.merged(head, s.refs[p.Base])
	base := s.refs[p.Base]
	sha := s.commit(base, change, message, "merge")
	s.commits[sha].parents = []string{base, head}
	s.refs[p.Base], p.State, p.MergeSHA, p.MergedHead = sha, codehost.PullMerged, sha, head
}

func (s *Server) open(p Pull) (*Pull, string) {
	if s.refs[p.Head] == "" {
		return nil, "head"
	}
	if s.refs[p.Base] == "" {
		return nil, "base"
	}
	for _, o := range s.pulls {
		if o.State == codehost.PullOpen && o.Head == p.Head && o.Base == p.Base {
			return nil, "exists"
		}
	}
	p.Number, p.State = len(s.pulls)+1, codehost.PullOpen
	s.pulls = append(s.pulls, &p)
	return &p, ""
}

// request is one call with its path still escaped.
type request struct {
	w    http.ResponseWriter
	r    *http.Request
	body []byte
	path string
}

func (q *request) json(status int, v any) {
	q.w.Header().Set("Content-Type", "application/json")
	q.w.WriteHeader(status)
	_ = json.NewEncoder(q.w).Encode(v)
}

// part is one page of a list, as the host cuts it: at most size entries, or
// what the caller asks for, after skip.
func (q *request) part(all []map[string]any, size int, ask, page, skip string) (some []map[string]any, more bool) {
	num := func(name string, other int) int {
		if n, err := strconv.Atoi(q.r.URL.Query().Get(name)); err == nil && n > 0 {
			return n
		}
		return other
	}
	size = min(num(ask, size), 100)
	from := num(skip, 0) + (num(page, 1)-1)*size
	from = min(from, len(all))
	to := min(from+size, len(all))
	return append([]map[string]any{}, all[from:to]...), to < len(all)
}

func (q *request) read(v any) bool {
	return strings.HasPrefix(q.r.Header.Get("Content-Type"), "application/json") && json.Unmarshal(q.body, v) == nil
}

func (q *request) is(method, prefix string) (rest string, ok bool) {
	if q.r.Method != method {
		return "", false
	}
	return strings.CutPrefix(q.path, prefix)
}

func (q *request) basic() string {
	raw, _ := strings.CutPrefix(q.r.Header.Get("Authorization"), "Basic ")
	b, _ := base64.StdEncoding.DecodeString(raw)
	return string(b)
}

func b64(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil
}

// num reads "12/rest" as 12 and "/rest", for a change that exists.
func (s *Server) num(rest string) (*Pull, string) {
	n := 0
	i := 0
	for ; i < len(rest) && rest[i] >= '0' && rest[i] <= '9'; i++ {
		n = n*10 + int(rest[i]-'0')
	}
	if n < 1 || n > len(s.pulls) {
		return nil, ""
	}
	return s.pulls[n-1], rest[i:]
}

func pick(m map[string]string, k, other string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return other
}
