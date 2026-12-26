// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/github"
	"github.com/codefreex/kestiro/pkg/github/githubtest"
)

const (
	forkName  = "leftish-ghsa-2222-3333-4444"
	forkBase  = "0123456789abcdef0123456789abcdef01234567"
	fixBranch = "kestiro/ghsa-2222-3333-4444"
)

// privateFork is the private fork of an advisory. It keeps what it is given,
// like GitHub does, and can lose or refuse an answer once.
type privateFork struct {
	*githubtest.Server
	front *httptest.Server
	mu    sync.Mutex
	// fail is what happens to the next request of a route: "refuse" answers
	// 502 without doing it, "lose" does it and drops the connection.
	fail map[string]string
}

func newPrivateFork(t *testing.T) *privateFork {
	f := &privateFork{Server: githubtest.New("acme", forkName, "main", ""), fail: map[string]string{}}
	f.AddCommit(forkBase, "main", map[string]string{"src/run.js": "old\n", "README.md": "leftish\n"})
	back, _ := url.Parse(f.URL)
	proxy := httputil.NewSingleHostReverseProxy(back)
	const at = "/repos/acme/" + forkName
	f.front = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := r.Method + " " + strings.TrimPrefix(r.URL.Path, at)
		f.mu.Lock()
		how := f.fail[route]
		delete(f.fail, route)
		f.mu.Unlock()
		switch {
		case how == "refuse":
			http.Error(w, `{"message":"Server Error"}`, http.StatusBadGateway)
		case how == "lose":
			proxy.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		case route == "GET /pulls":
			out := []any{}
			for _, p := range f.Pulls() {
				sha, _ := f.Ref(p.Head)
				if r.URL.Query().Get("head") == "acme:"+p.Head {
					out = append(out, map[string]any{"number": p.Number, "html_url": "https://github.com/acme/" + forkName + "/pull/1", "state": "open", "head": map[string]any{"ref": p.Head, "sha": sha}, "base": map[string]any{"ref": p.Base}})
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		case strings.HasPrefix(route, "GET /git/commits/"):
			// The published answer names the parents too.
			rec := httptest.NewRecorder()
			proxy.ServeHTTP(rec, r)
			var c map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &c)
			parents, _ := f.Parents(strings.TrimPrefix(route, "GET /git/commits/"))
			list := []any{}
			for _, p := range parents {
				list = append(list, map[string]any{"sha": p})
			}
			c["parents"] = list
			w.WriteHeader(rec.Code)
			_ = json.NewEncoder(w).Encode(c)
		default:
			proxy.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(func() { f.front.Close(); f.Close() })
	return f
}

func (f *privateFork) once(route, how string) { f.mu.Lock(); f.fail[route] = how; f.mu.Unlock() }

func (f *privateFork) count(route string) (n int) {
	for _, r := range f.Requests() {
		if r == strings.Replace(route, " ", " /repos/acme/"+forkName, 1) {
			n++
		}
	}
	return n
}

// offerDesk is a desk whose report was sent and whose private fork exists.
func offerDesk(t *testing.T) (*desk, *privateFork, string) {
	d := newDesk(t)
	d.advisoryAnswer()
	r := d.research(&engine{})
	d.read(r.ID)
	r, err := d.send(r.ID)
	d.must(err)
	if r.Sent.Fork != "acme/"+forkName {
		t.Fatalf("fork %q", r.Sent.Fork)
	}
	f := newPrivateFork(t)
	d.o.Endpoints.GitHub = f.front.URL
	return d, f, r.ID
}

func (d *desk) offerFix(id string) (*Report, error) {
	var out *Report
	err := d.click(func(c Click) error {
		r, err := d.ReleaseFix(d.ctx, id, c)
		out = r
		return err
	})
	return out, err
}

func (d *desk) logged(kind string) int {
	d.t.Helper()
	es, err := d.Log(d.ctx, "", 500)
	d.must(err)
	n := 0
	for _, e := range es {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// TestREQ_DSK011_ASecondTryGoesOnWhereTheFirstStopped: nobody has to clean up
// by hand after a fix that was only offered halfway, and nothing is offered
// twice.
func TestREQ_DSK011_ASecondTryGoesOnWhereTheFirstStopped(t *testing.T) {
	for _, x := range []struct{ name, route, how string }{
		{"the pull request failed", "POST /pulls", "refuse"},
		{"the answer to the pull request was lost", "POST /pulls", "lose"},
		{"the answer to the new branch was lost", "POST /git/refs", "lose"},
		{"the branch failed", "POST /git/refs", "refuse"},
	} {
		t.Run(x.name, func(t *testing.T) {
			d, f, id := offerDesk(t)
			f.once(x.route, x.how)
			_, err := d.offerFix(id)
			text, ok := OutsideError(err)
			if !ok || !strings.Contains(text, "try again") || strings.Contains(text, "test-token") {
				t.Fatalf("%q %v", text, err)
			}
			if r, _ := d.Report(d.ctx, id); r.Offered != nil || d.logged("fix_offer_failed") != 1 {
				t.Fatalf("%+v", r.Offered)
			}
			// The second try is a click of its own.
			before := len(f.Requests())
			if _, err = d.ReleaseFix(d.ctx, id, Click{By: alice}); !asDevice(err) || len(f.Requests()) != before {
				t.Fatalf("it went on without a click: %v", err)
			}
			r, err := d.offerFix(id)
			d.must(err)
			if r.Offered == nil || r.Offered.Reference != "#1" || len(f.Pulls()) != 1 {
				t.Fatalf("%+v, %d pull requests", r.Offered, len(f.Pulls()))
			}
			head, _ := f.Ref(fixBranch)
			if files := f.Files(head); files["src/run.js"] != "module.exports = 1\n" || files["README.md"] != "leftish\n" || f.Pulls()[0].Base != "main" {
				t.Fatalf("%v", files)
			}
			_, err = d.offerFix(id)
			d.refused(err, "offered already")
		})
	}
}

// TestREQ_DSK011_ABranchWithOtherContentIsNeverTouched: a maintainer may have
// changed the branch meanwhile, or somebody may have made one with its name.
func TestREQ_DSK011_ABranchWithOtherContentIsNeverTouched(t *testing.T) {
	right := []github.FileChange{{Path: "src/run.js", Content: []byte("module.exports = 1\n")}, {Path: "test/run.test.js", Content: []byte("test()\n")}}
	for name, commits := range map[string][]github.CommitSpec{
		"other files":    {{Message: "mine", Files: []github.FileChange{{Path: "src/run.js", Content: []byte("something else\n")}}}},
		"one file more":  {{Message: "mine", Files: append(slices.Clone(right), github.FileChange{Path: "extra.js", Content: []byte("x\n")})}},
		"a commit on it": {{Message: "fix", Files: right}, {Message: "more", Files: []github.FileChange{{Path: "extra.js", Content: []byte("x\n")}}}},
		// The files are right, but the branch does not start where the fix does.
		"another start": {{Message: "first", Files: right[:1]}, {Message: "second", Files: right}},
	} {
		t.Run(name, func(t *testing.T) {
			d, f, id := offerDesk(t)
			p, err := github.New(f.front.URL, "someone", nil).PushBranch(d.ctx, github.PushRequest{Owner: "acme", Repo: forkName, Branch: fixBranch, BaseSHA: forkBase, Commits: commits})
			d.must(err)
			_, err = d.offerFix(id)
			d.refused(err, "holds something else than this fix")
			if at, _ := f.Ref(fixBranch); at != p.HeadSHA || len(f.Pulls()) != 0 || f.count("POST /git/refs") != 1 {
				t.Fatalf("branch at %s, %d pull requests", at, len(f.Pulls()))
			}
			if r, _ := d.Report(d.ctx, id); r.Offered != nil {
				t.Fatalf("%+v", r.Offered)
			}
		})
	}
}

func asDevice(err error) bool { _, ok := err.(*approvals.NeedsDevice); return ok }

func (d *desk) kinds(id string) []string {
	es, err := d.Log(d.ctx, id, 100)
	d.must(err)
	var out []string
	for _, e := range es {
		out = append(out, e.Kind)
	}
	slices.Reverse(out)
	return out
}
