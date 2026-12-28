// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package lsp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// TestManyQuickChanges types faster than the server can check. The results
// that arrive are never of an older version than those before, the last ones
// are of the last text, requests are answered in order, and nothing is left
// running.
func TestManyQuickChanges(t *testing.T) {
	dir := t.TempDir()
	a, b := uriOf(put(t, dir, "a.py", goodPy)), uriOf(put(t, dir, "b.py", goodPy))
	before := runtime.NumGoroutine()
	var checks atomic.Int32
	srv := &Server{wait: 20 * time.Millisecond, Settings: func(context.Context, string, *scan.Options) error { checks.Add(1); return nil }}
	e := edit(t, srv.Serve, dir)
	e.open(a, "python", goodPy, 1)
	e.open(b, "python", goodPy, 1)
	const n = 300
	for v := 2; v <= n; v++ {
		text := goodPy
		if v%2 == 0 {
			text = badPy
		}
		e.change(a, text, v)
		switch {
		case v%50 == 0:
			time.Sleep(60 * time.Millisecond) // long enough for a check to start
		case v%35 == 0:
			e.send("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": a}})
		case v%20 == 0:
			e.raw(map[string]any{"id": 1000 + v, "method": "kestiro/none"})
		case v%77 == 0:
			e.send("textDocument/didClose", map[string]any{"textDocument": map[string]any{"uri": b}})
			e.open(b, "python", badPy, v)
		}
	}
	last, answer := 0, 0
	look := func(m message) (published, bool) {
		if m.ID != nil {
			if *m.ID <= answer {
				t.Errorf("answer %d came after %d", *m.ID, answer)
			}
			answer = *m.ID
		}
		p, ok := asResults(m)
		if !ok || p.URI != a {
			return p, false
		}
		if *p.Version < last {
			t.Errorf("results of version %d came after those of %d", *p.Version, last)
		}
		if (len(p.Diagnostics) > 0) != (*p.Version%2 == 0) {
			t.Errorf("version %d has %d findings", *p.Version, len(p.Diagnostics))
		}
		last = *p.Version
		return p, true
	}
	e.get("the last results", func(m message) bool { p, ok := look(m); return ok && *p.Version == n })
	if c := checks.Load(); c > n/2 {
		t.Errorf("%d checks for %d changes", c, n)
	}
	e.change(a, goodPy, n+1)
	e.quit()
	for end := time.Now().Add(10 * time.Second); runtime.NumGoroutine() > before+1; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			buf := make([]byte, 1<<16)
			t.Fatalf("%d goroutines before, %d after:\n%s", before, runtime.NumGoroutine(), buf[:runtime.Stack(buf, true)])
		}
	}
}

func TestCloseClears(t *testing.T) {
	dir := t.TempDir()
	uri := uriOf(put(t, dir, "a.py", badPy))
	started := make(chan struct{}, 10)
	srv := &Server{Settings: func(ctx context.Context, _ string, _ *scan.Options) error {
		started <- struct{}{}
		<-ctx.Done() // closing the file must stop this check
		return ctx.Err()
	}}
	e := edit(t, srv.Serve, dir)
	e.open(uri, "python", badPy, 1)
	<-started
	e.send("textDocument/didClose", map[string]any{"textDocument": map[string]any{"uri": uri}})
	e.get("cleared results", func(m message) bool {
		if strings.HasPrefix(m.Method, "window/") {
			t.Errorf("closing a file is not an error: %s", m.Params)
		}
		p, ok := asResults(m)
		return ok && len(p.Diagnostics) == 0
	})
	e.quit()
	for m := range e.msgs {
		if m.Method != "" {
			t.Errorf("%s after the file was closed: %s", m.Method, m.Params)
		}
	}
}

// TestFailedCheckKeepsResults: a check that fails says so once and does not
// publish an empty list, which would look clean.
func TestFailedCheckKeepsResults(t *testing.T) {
	dir := t.TempDir()
	uri := uriOf(put(t, dir, "a.py", badPy))
	var broken atomic.Bool
	srv := &Server{wait: time.Millisecond, Settings: func(context.Context, string, *scan.Options) error {
		if broken.Load() {
			return errors.New("the scope file is broken")
		}
		return nil
	}}
	e := edit(t, srv.Serve, dir)
	e.open(uri, "python", badPy, 1)
	e.results(uri, 1, some)
	time.Sleep(time.Second) // for the second look at the project
	warnings := func() (n int) {
		for {
			select {
			case m := <-e.msgs:
				if m.Method == "window/showMessage" {
					if n++; !strings.Contains(string(m.Params), "could not check a.py: the scope file is broken. The findings you see are from the last check") {
						t.Errorf("message %s", m.Params)
					}
				}
				if p, ok := asResults(m); ok && broken.Load() {
					t.Errorf("results were published for a check that failed: %+v", p)
				}
			case <-time.After(1500 * time.Millisecond):
				return n
			}
		}
	}
	warnings()
	for round := range 2 {
		broken.Store(true)
		for i := range 3 {
			e.change(uri, badPy+fmt.Sprintf("# %d\n", i), 10*round+i+2)
			time.Sleep(200 * time.Millisecond)
		}
		if n := warnings(); n != 1 {
			t.Errorf("round %d: the person was told %d times", round, n)
		}
		broken.Store(false)
		e.change(uri, badPy, 10*round+9)
		e.results(uri, 10*round+9, some)
	}
	e.quit()
}

// flaws knows one package with a flaw and no other.
type flaws struct{ asked atomic.Int32 }

func (f *flaws) Lookup(_ context.Context, ps []deps.Package) (map[string][]deps.Advisory, deps.Stats, error) {
	f.asked.Add(int32(len(ps)))
	out, st := map[string][]deps.Advisory{}, deps.Stats{}
	for _, p := range ps {
		if p.Name == "unheard-of" {
			st.Unchecked++
			continue
		}
		st.Checked++
		if p.Name == "django" && p.Version == "3.2.0" {
			out[p.Key()] = []deps.Advisory{{ID: "CVE-2021-35042", Summary: "SQL injection in order_by", Severity: core.SevCritical, Fixed: []string{"3.2.5"}}}
		}
	}
	return out, st, nil
}

func TestPackageFiles(t *testing.T) {
	dir := t.TempDir()
	uri := uriOf(put(t, dir, "requirements.txt", "django==3.2.5\n"))
	src := &flaws{}
	srv := &Server{wait: time.Millisecond, Settings: func(_ context.Context, _ string, o *scan.Options) error {
		o.Advisories, o.Offline = src, false
		return nil
	}}
	e := edit(t, srv.Serve, dir)
	e.open(uri, "pip-requirements", "django==3.2.5\n", 1)
	e.results(uri, 1, none)
	e.change(uri, "flask==3.0.0\ndjango==3.2.0\n", 2)
	p := e.results(uri, 2, some)
	if d := p.Diagnostics[0]; d.Code != "CVE-2021-35042" || d.Range.Start.Line != 1 || !strings.Contains(d.Message, "django 3.2.0") {
		t.Errorf("finding %+v", d)
	}
	e.change(uri, "unheard-of==1.0.0\n", 3)
	m := e.get("a word about packages without data", func(m message) bool { return m.Method == "window/showMessage" })
	if !strings.Contains(string(m.Params), "1 package in requirements.txt was not checked for known flaws") || !strings.Contains(string(m.Params), "Run kestiro scan once") {
		t.Errorf("message %s", m.Params)
	}
	// A lock file that is half typed is not a clean one.
	lock := uriOf(filepath.Join(dir, "poetry.lock"))
	whole := "[[package]]\nname = \"django\"\nversion = \"3.2.0\"\n"
	e.open(lock, "toml", whole, 1)
	e.results(lock, 1, some)
	e.quit()
}

func TestHalfTypedLockFile(t *testing.T) {
	dir := t.TempDir()
	const lock = `{"default": {"django": {"version": "==3.2.0"}}}`
	uri := uriOf(put(t, dir, "Pipfile.lock", lock))
	srv := &Server{wait: time.Millisecond, Settings: func(_ context.Context, _ string, o *scan.Options) error { o.Advisories = &flaws{}; return nil }}
	e := edit(t, srv.Serve, dir)
	e.open(uri, "json", lock, 1)
	e.results(uri, 1, some)
	e.change(uri, lock[:len(lock)-3], 2)
	e.get("a line in the log", func(m message) bool {
		if p, ok := asResults(m); ok && *p.Version == 2 {
			t.Errorf("results for a file that cannot be read: %+v", p)
		}
		return m.Method == "window/logMessage" && strings.Contains(string(m.Params), "Could not parse Pipfile.lock")
	})
	e.change(uri, strings.Replace(lock, "3.2.0", "3.2.5", 1), 3)
	e.get("results", func(m message) bool {
		p, ok := asResults(m)
		if ok && *p.Version == 2 {
			t.Errorf("results for a file that cannot be read: %+v", p)
		}
		return ok && *p.Version == 3 && len(p.Diagnostics) == 0
	})
	e.quit()
}

func TestDecidedFindingsAndFolders(t *testing.T) {
	base := t.TempDir()
	one, two, in := filepath.Join(base, "one"), filepath.Join(base, "two"), filepath.Join(base, "two", "in")
	files := map[string]string{one: put(t, one, "a.py", badPy), two: put(t, two, "b.py", badPy), in: put(t, in, "c.py", badPy), "": put(t, base, "d.py", badPy)}
	seen := make(chan [2]string, 100)
	srv := &Server{Settings: func(_ context.Context, root string, o *scan.Options) error {
		seen <- [2]string{root, o.Open.Path}
		return nil
	}, Decide: func(_ context.Context, root, text string, hits []scan.Hit) ([]scan.Hit, error) {
		if root == two && text == badPy && hits[0].File == "b.py" {
			return nil, nil // somebody accepted the risk
		}
		return hits, nil
	}}
	e := edit(t, srv.Serve, one, two, in)
	for root, f := range files {
		e.open(uriOf(f), "python", badPy, 1)
		want := some
		if root == two {
			want = none
		}
		e.results(uriOf(f), 1, want)
		if got := <-seen; got != [2]string{root, filepath.Base(f)} {
			t.Errorf("%s was checked as %q", f, got)
		}
		for len(seen) > 0 || root != "" && len(seen) == 0 && !quiet(seen) {
			<-seen
		}
	}
	// Without its folder, the file belongs to the one around it.
	e.send("workspace/didChangeWorkspaceFolders", map[string]any{"event": map[string]any{"removed": []any{map[string]any{"uri": uriOf(in)}}, "added": []any{}}})
	for got := range seen {
		if got == [2]string{two, "in/c.py"} {
			break
		}
	}
	e.quit()
}

// quiet waits until no check started for a moment.
func quiet(c chan [2]string) bool {
	select {
	case v := <-c:
		c <- v
		return false
	case <-time.After(1500 * time.Millisecond):
		return true
	}
}

func TestShutdownStopsWork(t *testing.T) {
	dir := t.TempDir()
	uri := uriOf(put(t, dir, "a.py", badPy))
	var slow atomic.Bool
	srv := &Server{wait: time.Millisecond, Settings: func(ctx context.Context, _ string, _ *scan.Options) error {
		if slow.Load() {
			<-ctx.Done()
		}
		return ctx.Err()
	}}
	e := edit(t, srv.Serve, dir)
	e.open(uri, "python", badPy, 1)
	e.results(uri, 1, some)
	slow.Store(true)
	e.change(uri, goodPy, 2)
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	e.quit()
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("quitting took %s", took)
	}
}

func TestBadMessages(t *testing.T) {
	e := edit(t, Serve)
	if _, err := fmt.Fprintf(e.in, "content-length: 9\r\n\r\n{\"id\": 1,"); err != nil {
		t.Fatal(err)
	}
	if m := e.request("textDocument/hover", map[string]any{}); string(m.Result) != "null" {
		t.Errorf("answer %s", m.Result)
	}
	e.change("file:///never/opened.py", badPy, 1)
	e.quit()
}

func TestLineRange(t *testing.T) {
	for _, c := range []struct {
		text        string
		line        int
		l, from, to int
	}{
		{"a\nbcd\n", 2, 1, 0, 3},
		{"a\r\n  bcd  \r\n", 2, 1, 2, 5},
		{"é = 'ü'\n", 1, 0, 0, 7},
		{"\t\"\U0001F600é\"\n", 1, 0, 1, 6}, // the emoji is two units
		{"x\ry\nz", 2, 2, 0, 1},             // a line end the scanner does not count
		{"a\n\nb", 2, 1, 0, 0},
		{"a\nb", 9, 1, 0, 1},
		{"", 1, 0, 0, 0},
	} {
		want := map[string]any{"start": map[string]int{"line": c.l, "character": c.from}, "end": map[string]int{"line": c.l, "character": c.to}}
		if got := lineRange(c.text, c.line); !reflect.DeepEqual(got, want) {
			t.Errorf("line %d of %q: %v, want %v", c.line, c.text, got, want)
		}
	}
}

func TestEmojiInFrontOfFinding(t *testing.T) {
	dir := t.TempDir()
	e := edit(t, Serve, dir)
	uri := uriOf(filepath.Join(dir, "caf\u00e9 \U0001F600.py"))
	e.open(uri, "python", strings.Replace(badPy, "\"ls \"", "\"\U0001F600\u00e9 \"", 1), 1)
	d := e.results(uri, 1, some).Diagnostics[0]
	if d.Range.Start.Character != 4 || d.Range.End.Character != 41 {
		t.Errorf("range %+v", d.Range)
	}
	e.quit()
}

func TestFilePath(t *testing.T) {
	for _, c := range []struct{ uri, windows, other string }{
		{"file:///c%3A/My%20Shop/a.py", `c:\My Shop\a.py`, "/mnt/c/My Shop/a.py"},
		{"file:///C:/x/100%25.py", `C:\x\100%.py`, "/mnt/c/x/100%.py"},
		{"file://C:/x/a.py", `C:\x\a.py`, "/mnt/c/x/a.py"},
		{"file:///c%3A", `c:\`, "/mnt/c"},
		{"file://localhost/c:/x", `c:\x`, "/mnt/c/x"},
		{"file://wsl.localhost/Ubuntu/home/me/a.py", `\\wsl.localhost\Ubuntu\home\me\a.py`, "/home/me/a.py"},
		{"file://wsl%24/Ubuntu/home/me/a.py", `\\wsl$\Ubuntu\home\me\a.py`, "/home/me/a.py"},
		{"file:///mnt/c/x/a.py", `c:\x\a.py`, "/mnt/c/x/a.py"},
		{"file:///home/me/caf%C3%A9.py", "", "/home/me/caf\u00e9.py"},
		{"file:///home/a#b.py", "", "/home/a#b.py"},
		{"untitled:Untitled-1", "", ""},
	} {
		if got := filePath(c.uri, true); c.windows != "" && runtime.GOOS == "windows" && got != c.windows {
			t.Errorf("Windows: %s gives %s, want %s", c.uri, got, c.windows)
		}
		if got := filePath(c.uri, false); got != c.other {
			t.Errorf("%s gives %s, want %s", c.uri, got, c.other)
		}
	}
}

// TestFarFindingsStay: findings that need the whole project do not go away
// while somebody types, as long as their line is there.
func TestFarFindingsStay(t *testing.T) {
	rule := func(id string, line int) scan.Hit { return scan.Hit{RuleID: id, Line: line} }
	far := []farHit{{rule("access.x", 2), "db.find(id)"}, {rule("access.y", 3), "gone()"}}
	got := withFar([]scan.Hit{rule("code.z", 1), rule("access.x", 4)}, far, "a\nb\nc\ndb.find(id)\n")
	want := []scan.Hit{rule("code.z", 1), rule("access.x", 4)}
	if !reflect.DeepEqual(got, want) {
		b, _ := json.Marshal(got)
		t.Errorf("got %s", b)
	}
}
