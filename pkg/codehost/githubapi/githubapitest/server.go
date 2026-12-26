// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package githubapitest is an in-memory stand-in for the parts of the GitHub
// REST API that package githubapi uses, served with net/http/httptest. Tests
// use it so no test ever calls the real GitHub.
package githubapitest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost/review"
)

// Request is one call the server received.
type Request struct {
	Method string
	Path   string
	Query  string
	Auth   string // the Authorization header as sent
}

// Review is a stored review.
type Review struct {
	ID       int64  `json:"id"`
	Body     string `json:"body"`
	State    string `json:"state"`
	CommitID string `json:"commit_id"`
	HTMLURL  string `json:"html_url"`
	User     struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"user"`
	Comments []int64 `json:"-"`
}

// Pull is a stored pull request.
type Pull struct {
	Number    int
	Title     string
	HeadSHA   string
	BaseSHA   string
	UpdatedAt time.Time
	Files     []review.PRFile
}

// Server is the stand-in GitHub API.
type Server struct {
	*httptest.Server
	Token    string // the token the server accepts
	BotLogin string // author of reviews created through the API
	Owner    string
	Repo     string

	mu       sync.Mutex
	pulls    map[int]*Pull
	reviews  map[int][]*Review // by pull number
	comments map[int64]bool    // existing comment ids
	nextID   int64

	Requests []Request
	Created  []review.Payload // bodies of created reviews, in order
	Updated  map[int64]string // review id -> new body
	Deleted  []int64          // deleted comment ids
}

// New starts a server for owner/repo that accepts token.
func New(owner, repo, token string) *Server {
	s := &Server{
		Token: token, BotLogin: "github-actions[bot]", Owner: owner, Repo: repo,
		pulls: map[int]*Pull{}, reviews: map[int][]*Review{}, comments: map[int64]bool{},
		nextID: 1000, Updated: map[int64]string{},
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// AddPull stores a pull request.
func (s *Server) AddPull(p Pull) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	}
	cp := p
	s.pulls[p.Number] = &cp
}

// AddReview stores an existing review with nComments inline comments and
// returns its id.
func (s *Server) AddReview(pull int, login, body string, nComments int) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	r := &Review{ID: s.nextID, Body: body, State: "COMMENTED"}
	r.User.Login, r.User.Type = login, "Bot"
	for i := 0; i < nComments; i++ {
		s.nextID++
		r.Comments = append(r.Comments, s.nextID)
		s.comments[s.nextID] = true
	}
	s.reviews[pull] = append(s.reviews[pull], r)
	return r.ID
}

// Reviews returns a copy of a pull request's reviews.
func (s *Server) Reviews(pull int) []Review {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Review
	for _, r := range s.reviews[pull] {
		out = append(out, *r)
	}
	return out
}

// Count returns how many requests used method on a path matching re.
func (s *Server) Count(method, re string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	rx := regexp.MustCompile(re)
	n := 0
	for _, r := range s.Requests {
		if r.Method == method && rx.MatchString(r.Path) {
			n++
		}
	}
	return n
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}

func page(r *http.Request, n int) (lo, hi int) {
	pp, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	if pp <= 0 {
		pp = 30
	}
	pg, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if pg <= 0 {
		pg = 1
	}
	lo = (pg - 1) * pp
	if lo > n {
		lo = n
	}
	hi = lo + pp
	if hi > n {
		hi = n
	}
	return lo, hi
}

var (
	rePull          = regexp.MustCompile(`^/pulls/(\d+)$`)
	rePullFiles     = regexp.MustCompile(`^/pulls/(\d+)/files$`)
	reReviews       = regexp.MustCompile(`^/pulls/(\d+)/reviews$`)
	reReview        = regexp.MustCompile(`^/pulls/(\d+)/reviews/(\d+)$`)
	reReviewComment = regexp.MustCompile(`^/pulls/(\d+)/reviews/(\d+)/comments$`)
	reComment       = regexp.MustCompile(`^/pulls/comments/(\d+)$`)
)

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization")})
	if r.Header.Get("Authorization") != "Bearer "+s.Token {
		problem(w, http.StatusUnauthorized, "Bad credentials")
		return
	}
	prefix := "/repos/" + s.Owner + "/" + s.Repo
	if !strings.HasPrefix(r.URL.Path, prefix+"/") {
		problem(w, http.StatusNotFound, "Not Found")
		return
	}
	p := strings.TrimPrefix(r.URL.Path, prefix)
	num := func(m []string, i int) int { n, _ := strconv.Atoi(m[i]); return n }
	switch {
	case r.Method == http.MethodGet && p == "/pulls":
		var list []*Pull
		for _, pl := range s.pulls {
			list = append(list, pl)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].UpdatedAt.After(list[j].UpdatedAt) })
		lo, hi := page(r, len(list))
		out := []map[string]any{}
		for _, pl := range list[lo:hi] {
			out = append(out, s.pullJSON(pl))
		}
		writeJSON(w, 200, out)
	case r.Method == http.MethodGet && rePull.MatchString(p):
		pl := s.pulls[num(rePull.FindStringSubmatch(p), 1)]
		if pl == nil {
			problem(w, 404, "Not Found")
			return
		}
		writeJSON(w, 200, s.pullJSON(pl))
	case r.Method == http.MethodGet && rePullFiles.MatchString(p):
		pl := s.pulls[num(rePullFiles.FindStringSubmatch(p), 1)]
		if pl == nil {
			problem(w, 404, "Not Found")
			return
		}
		lo, hi := page(r, len(pl.Files))
		writeJSON(w, 200, append([]review.PRFile{}, pl.Files[lo:hi]...))
	case r.Method == http.MethodGet && reReviews.MatchString(p):
		rs := s.reviews[num(reReviews.FindStringSubmatch(p), 1)]
		lo, hi := page(r, len(rs))
		writeJSON(w, 200, append([]*Review{}, rs[lo:hi]...))
	case r.Method == http.MethodPost && reReviews.MatchString(p):
		n := num(reReviews.FindStringSubmatch(p), 1)
		pl := s.pulls[n]
		if pl == nil {
			problem(w, 404, "Not Found")
			return
		}
		var body review.Payload
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			problem(w, 400, "Problems parsing JSON")
			return
		}
		valid := review.FromPRFiles(pl.Files)
		for _, c := range body.Comments {
			if c.Side != "RIGHT" || !valid.OnRightSide(c.Path, c.Line) {
				problem(w, 422, fmt.Sprintf("Unprocessable Entity: pull request review thread line must be part of the diff (%s:%d)", c.Path, c.Line))
				return
			}
		}
		s.Created = append(s.Created, body)
		s.nextID++
		rv := &Review{ID: s.nextID, Body: body.Body, State: "COMMENTED", CommitID: body.CommitID,
			HTMLURL: fmt.Sprintf("%s/%s/%s/pull/%d#pullrequestreview-%d", s.URL, s.Owner, s.Repo, n, s.nextID)}
		rv.User.Login, rv.User.Type = s.BotLogin, "Bot"
		for range body.Comments {
			s.nextID++
			rv.Comments = append(rv.Comments, s.nextID)
			s.comments[s.nextID] = true
		}
		s.reviews[n] = append(s.reviews[n], rv)
		writeJSON(w, 200, rv)
	case r.Method == http.MethodPut && reReview.MatchString(p):
		m := reReview.FindStringSubmatch(p)
		id, _ := strconv.ParseInt(m[2], 10, 64)
		var body struct {
			Body string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, rv := range s.reviews[num(m, 1)] {
			if rv.ID == id {
				if rv.User.Login != s.BotLogin {
					problem(w, 403, "You can only edit your own reviews")
					return
				}
				rv.Body = body.Body
				s.Updated[id] = body.Body
				writeJSON(w, 200, rv)
				return
			}
		}
		problem(w, 404, "Not Found")
	case r.Method == http.MethodGet && reReviewComment.MatchString(p):
		m := reReviewComment.FindStringSubmatch(p)
		id, _ := strconv.ParseInt(m[2], 10, 64)
		out := []map[string]any{}
		for _, rv := range s.reviews[num(m, 1)] {
			if rv.ID == id {
				for _, c := range rv.Comments {
					if s.comments[c] {
						out = append(out, map[string]any{"id": c})
					}
				}
			}
		}
		lo, hi := page(r, len(out))
		writeJSON(w, 200, out[lo:hi])
	case r.Method == http.MethodDelete && reComment.MatchString(p):
		id, _ := strconv.ParseInt(reComment.FindStringSubmatch(p)[1], 10, 64)
		if !s.comments[id] {
			problem(w, 404, "Not Found")
			return
		}
		delete(s.comments, id)
		s.Deleted = append(s.Deleted, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		problem(w, 404, "Not Found")
	}
}

func (s *Server) pullJSON(p *Pull) map[string]any {
	return map[string]any{
		"number": p.Number, "state": "open", "title": p.Title,
		"html_url":   fmt.Sprintf("%s/%s/%s/pull/%d", s.URL, s.Owner, s.Repo, p.Number),
		"head":       map[string]any{"ref": "feature", "sha": p.HeadSHA},
		"base":       map[string]any{"ref": "main", "sha": p.BaseSHA},
		"user":       map[string]any{"login": "dev", "type": "User"},
		"updated_at": p.UpdatedAt.UTC().Format(time.RFC3339),
	}
}
