// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package githubapi_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/codehost/githubapi"
	"github.com/codefreex/kestiro/pkg/codehost/githubapi/githubapitest"
	"github.com/codefreex/kestiro/pkg/codehost/review"
)

const token = "ghp_TestTokenValue0123456789abcdefABCD"

func newServer(t *testing.T) (*githubapitest.Server, *githubapi.Client) {
	t.Helper()
	s := githubapitest.New("acme", "app", token)
	t.Cleanup(s.Close)
	c, err := githubapi.New(s.URL, token, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func TestReviewClientPaginatesPullFiles(t *testing.T) {
	s, c := newServer(t)
	var files []review.PRFile
	for i := 0; i < 230; i++ {
		files = append(files, review.PRFile{Filename: fmt.Sprintf("f%03d.go", i), Status: "added", Patch: "@@ -0,0 +1 @@\n+x"})
	}
	s.AddPull(githubapitest.Pull{Number: 7, HeadSHA: "head7", Files: files})
	got, err := c.ListPullFiles(context.Background(), "acme", "app", 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 230 || got[229].Filename != "f229.go" {
		t.Fatalf("got %d files", len(got))
	}
	if n := s.Count("GET", `/pulls/7/files$`); n != 3 {
		t.Fatalf("%d page requests, want 3", n)
	}
	p, err := c.GetPull(context.Background(), "acme", "app", 7)
	if err != nil || p.Head.SHA != "head7" {
		t.Fatalf("pull %+v %v", p, err)
	}
	for _, r := range s.Requests {
		if r.Auth != "Bearer "+token {
			t.Fatalf("request without the token: %+v", r)
		}
	}
}

func TestReviewClientPostReplacesOwnEarlierReview(t *testing.T) {
	s, c := newServer(t)
	s.AddPull(githubapitest.Pull{Number: 7, HeadSHA: "head7", Files: []review.PRFile{{Filename: "a.go", Patch: "@@ -0,0 +1,2 @@\n+x\n+y"}}})
	mine := s.AddReview(7, s.BotLogin, review.Marker+"\nold review", 3)
	human := s.AddReview(7, "mallory", review.Marker+"\ncopied marker", 1)
	other := s.AddReview(7, s.BotLogin, "an unrelated bot review", 1)
	replaced := s.AddReview(7, s.BotLogin, review.ReplacedBody, 0)

	p := &review.Payload{CommitID: "head7", Event: "COMMENT", Body: review.Marker + "\nnew",
		Comments: []review.Comment{{Path: "a.go", Line: 2, Side: "RIGHT", Body: "c"}}}
	res, err := c.PostReview(context.Background(), "acme", "app", 7, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Created) != 1 || res.Comments != 1 || res.Author != s.BotLogin {
		t.Fatalf("created %d, result %+v", len(s.Created), res)
	}
	if len(res.Replaced) != 1 || res.Replaced[0] != mine || res.DeletedComments != 3 || len(res.Notes) != 0 {
		t.Fatalf("result %+v", res)
	}
	if s.Updated[mine] != review.ReplacedBody {
		t.Fatalf("earlier review body %q", s.Updated[mine])
	}
	for _, id := range []int64{human, other, replaced} {
		if _, ok := s.Updated[id]; ok {
			t.Fatalf("review %d should not be touched", id)
		}
	}
	// Running again replaces the review just created, not the old one again.
	res2, err := c.PostReview(context.Background(), "acme", "app", 7, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Replaced) != 1 || res2.Replaced[0] != res.ReviewID || res2.DeletedComments != 1 {
		t.Fatalf("second run %+v", res2)
	}
}

func TestReviewClientCreateFailureChangesNothing(t *testing.T) {
	s, c := newServer(t)
	s.AddPull(githubapitest.Pull{Number: 7, Files: []review.PRFile{{Filename: "a.go", Patch: "@@ -0,0 +1 @@\n+x"}}})
	old := s.AddReview(7, s.BotLogin, review.Marker+"\nold", 1)
	p := &review.Payload{Event: "COMMENT", Body: review.Marker, Comments: []review.Comment{{Path: "a.go", Line: 99, Side: "RIGHT", Body: "x"}}}
	_, err := c.PostReview(context.Background(), "acme", "app", 7, p)
	if err == nil || githubapi.StatusOf(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "not part of the pull request's diff") {
		t.Fatalf("err = %v", err)
	}
	if _, ok := s.Updated[old]; ok || len(s.Deleted) != 0 {
		t.Fatal("earlier review changed although the new one failed")
	}
}

func TestReviewClientNeverLeaksToken(t *testing.T) {
	// A server that echoes the token back in an error message.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `{"message":"token %s is not allowed"}`, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	}))
	defer srv.Close()
	c, err := githubapi.New(srv.URL, token, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.GetPull(context.Background(), "acme", "app", 1)
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("error leaks the token: %v", err)
	}
	// Bad credentials.
	s, _ := newServer(t)
	bad, _ := githubapi.New(s.URL, "wrong", nil)
	if _, err := bad.GetPull(context.Background(), "acme", "app", 1); githubapi.StatusOf(err) != 401 {
		t.Fatalf("err = %v", err)
	}
}

func TestReviewClientRejectsUnsafeInput(t *testing.T) {
	for _, u := range []string{"http://example.com", "ftp://x", "https://user:pass@example.com", "::"} {
		if _, err := githubapi.New(u, token, nil); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
	_, c := newServer(t)
	for _, name := range [][2]string{{"..", "x"}, {"a/b", "c"}, {"a", "b?x=1"}, {"", "r"}} {
		if _, err := c.GetPull(context.Background(), name[0], name[1], 1); err == nil {
			t.Errorf("accepted repository %q/%q", name[0], name[1])
		}
	}
}

func TestReviewClientRedirectToOtherHostIsNotFollowed(t *testing.T) {
	var leaked string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization")
		w.WriteHeader(200)
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(evil.URL, "127.0.0.1", "localhost", 1)+"/steal", http.StatusFound)
	}))
	defer srv.Close()
	c, _ := githubapi.New(srv.URL, token, nil)
	_, _ = c.GetPull(context.Background(), "acme", "app", 1)
	if leaked != "" {
		t.Fatal("token sent to another host after a redirect")
	}
}

func TestReviewClientListOpenPullsSince(t *testing.T) {
	s, c := newServer(t)
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 120; i++ {
		s.AddPull(githubapitest.Pull{Number: i, UpdatedAt: base.Add(time.Duration(i) * time.Hour)})
	}
	all, err := c.ListOpenPulls(context.Background(), "acme", "app", time.Time{})
	if err != nil || len(all) != 120 || all[0].Number != 120 {
		t.Fatalf("all: %d %v", len(all), err)
	}
	recent, err := c.ListOpenPulls(context.Background(), "acme", "app", base.Add(111*time.Hour))
	if err != nil || len(recent) != 10 || recent[len(recent)-1].Number != 111 {
		t.Fatalf("recent: %d %v", len(recent), err)
	}
}

func TestReviewFindKestiroReviews(t *testing.T) {
	rs := []githubapi.Review{
		{ID: 1, Body: "  " + review.Marker + "\nx", User: githubapi.User{Login: "bot"}},
		{ID: 2, Body: "text then " + review.Marker, User: githubapi.User{Login: "bot"}},
		{ID: 3, Body: review.ReplacedBody, User: githubapi.User{Login: "bot"}},
		{ID: 4, Body: review.Marker, User: githubapi.User{Login: "someone"}},
	}
	got := githubapi.FindKestiroReviews(rs, "BOT")
	if len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("got %+v", got)
	}
	if n := len(githubapi.FindKestiroReviews(rs, "")); n != 2 {
		t.Fatalf("without login: %d", n)
	}
}
