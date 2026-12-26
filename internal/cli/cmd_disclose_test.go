// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// dskLab is GitHub on this computer: it answers like the published interface
// and writes down what changed something.
type dskLab struct {
	*vfyCLI
	mu    sync.Mutex
	posts []string
	repo  string
}

func (l *dskLab) sent() []string { l.mu.Lock(); defer l.mu.Unlock(); return slices.Clone(l.posts) }

const dskRepo = "https://github.com/acme/shop"

// dskReply is the scripted model: it agrees with the scanner's lead, proves
// the query flaw and fixes it with a parameter.
func dskReply(c verifytest.ModelCall) string {
	switch {
	case strings.Contains(c.System, "Kestiro's security reviewer"):
		return verifytest.JSON(map[string]any{"confirmed": []string{"L1"}, "rejected": []string{}, "findings": []any{}})
	case strings.Contains(c.System, "fix engineer"):
		return verifytest.JSON(map[string]any{"summary": "Give the id as a parameter.", "edits": []map[string]string{
			{"path": "users.go", "search": "\t\"fmt\"\n", "replace": ""},
			{"path": "users.go", "search": `db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))`, "replace": `db.Query("SELECT * FROM users WHERE id = ?", id)`},
		}})
	}
	return vfyProofReply(c)
}

func dskSetup(t *testing.T) *dskLab {
	t.Helper()
	l := &dskLab{vfyCLI: vfyCLISetup(t, vfyShopFiles())}
	l.fixer.Reply, l.checker.Reply = dskReply, dskReply
	files := svFiles()
	files["LICENSE"] = "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files.\n"
	l.repo = verifytest.Repo(t, files)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			l.mu.Lock()
			l.posts = append(l.posts, r.URL.Path+" "+string(b))
			l.mu.Unlock()
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/private-vulnerability-reporting"):
			_, _ = w.Write([]byte(`{"enabled":true}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/security-advisories/reports"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ghsa_id":"GHSA-2222-3333-4444","html_url":"https://github.com/acme/shop/security/advisories/GHSA-2222-3333-4444","state":"triage"}`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("KESTIRO_DISCLOSURE_GITHUB_TOKEN", "token-for-the-local-server")
	oldTune, oldPerson, oldAnswer := dskTune, grdInteractive, dskAnswer
	dskTune = func(o *desk.Options) {
		o.HTTP, o.GitAllow = srv.Client(), "file"
		o.Endpoints = desk.Endpoints{GitHub: srv.URL, HackerOne: srv.URL, Intigriti: srv.URL, YesWeHack: srv.URL}
		o.CloneFrom = func(repo string) string {
			if repo == dskRepo {
				return "file://" + filepath.ToSlash(l.repo)
			}
			return "file:///does/not/exist"
		}
	}
	grdInteractive = func() bool { return true }
	dskAnswer = func(*App, string) (string, error) { return "SEND", nil }
	t.Cleanup(func() { dskTune, grdInteractive, dskAnswer = oldTune, oldPerson, oldAnswer })
	typePassphrase(t)
	return l
}

func (l *dskLab) ok(t *testing.T, args ...string) string {
	t.Helper()
	out, errOut, code := l.run(t, args...)
	if code != 0 {
		t.Fatalf("kestiro %v: exit %d\n%s\n%s", args, code, out, errOut)
	}
	return out + errOut
}

// TestREQ_DSK011_FromARepositoryToASentReport runs the real scan, proof and
// fix on a local copy and sends the report to a local GitHub.
func TestREQ_DSK011_FromARepositoryToASentReport(t *testing.T) {
	l := dskSetup(t)
	if out, _, code := l.run(t, "disclose", "research", dskRepo); code != core.ExitRefused {
		t.Fatalf("it worked while it was off: %d %s", code, out)
	}
	l.ok(t, "disclose", "on")
	out, errOut, code := l.run(t, "--json", "disclose", "research", dskRepo)
	var c desk.Copy
	if err := json.Unmarshal([]byte(out), &c); err != nil || code != 0 || len(c.Reports) != 1 {
		t.Fatalf("exit %d %v\n%s\n%s", code, err, out, errOut)
	}
	id := c.Reports[0]
	var v desk.View
	if err := json.Unmarshal([]byte(func() string { o, _, _ := l.run(t, "--json", "disclose", "draft", id); return o }()), &v); err != nil {
		t.Fatal(err)
	}
	if p := v.Report.Patch; p == nil || !p.FailedBefore || !p.PassedAfter || !strings.Contains(p.Diff, "id = ?") || !v.Ready {
		t.Fatalf("patch %+v\nnote %s\nchecks %+v", p, v.Report.PatchNote, v.Checks)
	}
	if v.Report.Confidence < desk.MinConfidence || !strings.Contains(v.Outgoing.Body, "an automated security tool") {
		t.Fatalf("%.2f\n%s", v.Report.Confidence, v.Outgoing.Body)
	}
	// Its findings are not among the user's, and the other way round.
	if out := l.ok(t, "findings", "list"); strings.Contains(out, "users.go") {
		t.Fatalf("a finding of the research is in the user's list:\n%s", out)
	}

	// Without a person nothing goes out, whatever the flags.
	grdInteractive = func() bool { return false }
	for _, args := range [][]string{{"disclose", "send", id}, {"--yes", "disclose", "send", id}, {"--yes", "--json", "disclose", "cve", id}, {"--yes", "disclose", "publish", id}, {"--yes", "disclose", "offer-fix", id}, {"disclose", "on"}} {
		if out, errOut, code := l.run(t, args...); code != core.ExitRefused || !strings.Contains(errOut, "person") {
			t.Fatalf("%v: exit %d %s %s", args, code, out, errOut)
		}
	}
	grdInteractive = func() bool { return true }
	// A person who types something else, or --yes in place of typing.
	dskAnswer = func(*App, string) (string, error) { return "yes", nil }
	if _, errOut, code := l.run(t, "--yes", "disclose", "send", id); code != core.ExitRefused || !strings.Contains(errOut, "not confirmed") {
		t.Fatalf("exit %d %s", code, errOut)
	}
	if n := len(l.sent()); n != 0 {
		t.Fatalf("%d requests went out", n)
	}
	dskAnswer = func(*App, string) (string, error) { return "SEND", nil }
	if out := l.ok(t, "disclose", "send", strings.TrimPrefix(id, "rpt_")[:12]); !strings.Contains(out, "GHSA-2222-3333-4444") {
		t.Fatalf("%s", out)
	}
	if s := l.sent(); len(s) != 1 || !strings.HasPrefix(s[0], "/repos/acme/shop/security-advisories/reports ") || !strings.Contains(s[0], "start_private_fork") {
		t.Fatalf("%v", s)
	}
	if out, _, code := l.run(t, "disclose", "publish", id); code != core.ExitRefused {
		t.Fatalf("published before the fix: %d %s", code, out)
	}
	if out := l.ok(t, "disclose", "status"); !strings.Contains(out, "1 sent") {
		t.Fatal(out)
	}
	if out := l.ok(t, "disclose", "log", "--check"); !strings.Contains(out, "are unchanged") || !strings.Contains(out, "refused") {
		t.Fatal(out)
	}
	// The fix is out: one more confirmed step makes the page.
	l.ok(t, "disclose", "outcome", id, "accepted", "--cve", "CVE-2027-0007")
	l.ok(t, "disclose", "fixed", id, "--version", "v1.2.1")
	if out := l.ok(t, "--json", "disclose", "publish", id); !strings.Contains(out, `"slug"`) {
		t.Fatal(out)
	}
	if out := l.ok(t, "disclose", "pages"); !strings.Contains(out, "CVE-2027-0007") {
		t.Fatal(out)
	}
	for _, args := range [][]string{{"disclose", "status"}, {"disclose", "list"}, {"disclose", "copies"}, {"disclose", "programs"}, {"disclose", "pages"}, {"disclose", "log"}} {
		l.ok(t, append([]string{"--json"}, args...)...)
	}
}

// TestREQ_DSK005_ARefusedAttemptReachesThePerson: a program that tries to
// send is refused, and the person's own alert channels hear of it.
func TestREQ_DSK005_ARefusedAttemptReachesThePerson(t *testing.T) {
	l := dskSetup(t)
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := (&notify.ChannelStore{DB: db}).Save(ctx, notify.Channel{Kind: notify.KindEmail, Enabled: true,
		Settings: notify.ChannelSettings{Host: "mail.example", Port: 587, From: "me@mail.example", To: []string{"me@mail.example"}}}, nil, "pat"); err != nil {
		t.Fatal(err)
	}
	l.ok(t, "disclose", "on")
	grdInteractive = func() bool { return false }
	if _, _, code := l.run(t, "--yes", "disclose", "send", "rpt_x"); code != core.ExitRefused {
		t.Fatalf("exit %d", code)
	}
	var event, category string
	if err := db.QueryRowContext(ctx, `SELECT event, category FROM notify_queue`).Scan(&event, &category); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(event, "send a report") || category != string(notify.CatIncidents) {
		t.Fatalf("%s %s", category, event)
	}
}

// TestREQ_DSK005_AProgramCannotChangeADraft: the attempt is refused, written
// to the log and told to the person, and the draft stays as it was.
func TestREQ_DSK005_AProgramCannotChangeADraft(t *testing.T) {
	l := dskSetup(t)
	l.ok(t, "disclose", "on")
	out, errOut, code := l.run(t, "--json", "disclose", "research", dskRepo, "--max", "1")
	var c desk.Copy
	if err := json.Unmarshal([]byte(out), &c); err != nil || code != 0 || len(c.Reports) != 1 {
		t.Fatalf("exit %d %v\n%s\n%s", code, err, out, errOut)
	}
	id := c.Reports[0]
	refused := func() (n int) {
		t.Helper()
		var log struct{ Entries []desk.LogEntry }
		if err := json.Unmarshal([]byte(l.ok(t, "--json", "disclose", "log")), &log); err != nil {
			t.Fatal(err)
		}
		for _, e := range log.Entries {
			if e.Kind == "refused" && e.Subject == "change a draft" && e.Actor == "a program without a terminal" {
				n++
			}
		}
		return n
	}
	before := l.ok(t, "--json", "disclose", "draft", id)
	grdInteractive = func() bool { return false }
	n := 0
	for _, args := range [][]string{{"--title", "Nothing to see"}, {"--summary", "x"}, {"--impact", "x"}, {"--steps", "x"}, {"--fix", "x"}, {"--severity", "low"}, {"--cvss", "x"}, {"--channel", "form"}, {"--title", "@/does/not/exist"}} {
		n++
		_, errOut, code := l.run(t, append([]string{"--yes", "disclose", "draft", id}, args...)...)
		if code != core.ExitRefused || !strings.Contains(errOut, "person at an interactive terminal") || refused() != n {
			t.Fatalf("%v: exit %d, %d in the log\n%s", args, code, refused(), errOut)
		}
	}
	// Reading it is open, changes nothing and is no attempt.
	if after := l.ok(t, "--json", "disclose", "draft", id); after != before || refused() != n {
		t.Fatalf("the draft changed or reading was refused:\n%s\n%s", before, after)
	}
	grdInteractive = func() bool { return true }
	l.ok(t, "disclose", "draft", id, "--title", "A clearer title")
	if out := l.ok(t, "disclose", "draft", id); !strings.Contains(out, "A clearer title") {
		t.Fatal(out)
	}
}

// TestREQ_DSK002_TheCommandNamesWhatWasNotTried: the flaws after the ones a
// run tries are in the output, with the way to try them.
func TestREQ_DSK002_TheCommandNamesWhatWasNotTried(t *testing.T) {
	var b strings.Builder
	app := &App{Out: &b}
	c := &desk.Copy{Key: "github.com/acme/shop", State: desk.CopyDone, Found: 3, Tried: 1, NotTried: 2, MaxProve: 1, Reports: []string{},
		Held: []desk.Held{{Title: "SQL injection", Why: "Not reproduced, so it is not reported"}, {Title: "Weak hash", Why: "Not tried: this run tries at most 1, the worst first"}, {Title: "Open redirect", Why: "Not tried: this run tries at most 1, the worst first"}}}
	if err := dskPrintCopy(app, c); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Held back: Weak hash. Not tried", "Held back: Open redirect. Not tried", "a higher --max (up to 100)"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("no %q in\n%s", want, b.String())
		}
	}
	b.Reset()
	c.NotTried, c.MaxProve = 1, desk.MostProve
	if err := dskPrintCopy(app, c); err != nil || strings.Contains(b.String(), "--max") {
		t.Fatalf("%v\n%s", err, b.String())
	}
}

func TestREQ_GAP049_YourOwnRepositoryIsRefused(t *testing.T) {
	l := dskSetup(t)
	if out, err := exec.Command("git", "-C", l.project, "remote", "add", "origin", "git@github.com:acme/mine.git").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	l.seed(t, vfyXSS())
	l.ok(t, "disclose", "on")
	_, errOut, code := l.run(t, "disclose", "research", "https://github.com/Acme/Mine")
	if code != core.ExitRefused || !strings.Contains(errOut, "your own projects") {
		t.Fatalf("exit %d %s", code, errOut)
	}
}

func TestREQ_GAP048_ProgrammesOnTheCommandLine(t *testing.T) {
	l := dskSetup(t)
	l.ok(t, "disclose", "on")
	f := filepath.Join(t.TempDir(), "acme.yaml")
	if err := os.WriteFile(f, []byte("platform: vendor\nhandle: acme\nname: Acme\nin_scope: [shop.acme.example]\nout_of_scope: [pay.acme.example]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var p desk.Program
	if err := json.Unmarshal([]byte(func() string {
		o, _, _ := l.run(t, "--json", "disclose", "programs", "import", "--file", f)
		return o
	}()), &p); err != nil || len(p.Scope) != 2 {
		t.Fatalf("%v %+v", err, p)
	}
	check := func(want string) {
		t.Helper()
		out, _, code := l.run(t, "disclose", "check", p.ID, "https://shop.acme.example/")
		if code != core.ExitRefused || !strings.Contains(out, want) {
			t.Fatalf("exit %d, want %q in %s", code, want, out)
		}
	}
	check("Unknown counts as no")
	l.ok(t, "disclose", "programs", "rules", p.ID, "--automation", "yes", "--quote", "Automated scanning is welcome here.", "--safe-harbour", "full", "--safe-harbour-quote", "We will not take legal action.", "--rate", "3")
	check("nobody has confirmed")
	l.ok(t, "disclose", "programs", "allow", p.ID, "--days", "20")
	if out, _, code := l.run(t, "disclose", "check", p.ID, "https://pay.acme.example/"); code != core.ExitRefused || !strings.Contains(out, "out of scope") {
		t.Fatalf("exit %d %s", code, out)
	}
	l.ok(t, "disclose", "programs", "revoke", p.ID)
	check("nobody has confirmed")
	l.ok(t, "disclose", "pause", "--reason", "Holiday")
	if _, errOut, code := l.run(t, "disclose", "research", dskRepo); code != core.ExitRefused || !strings.Contains(errOut, "Holiday") {
		t.Fatalf("exit %d %s", code, errOut)
	}
}

// TestREQ_GAP047_OnlyAPersonsClickReleases reads the source: what sends,
// publishes or requests may be called from the two places where a person has
// just confirmed one item, and nowhere else.
func TestREQ_GAP047_OnlyAPersonsClickReleases(t *testing.T) {
	allowed := map[string]bool{"internal/cli/cmd_disclose_send.go": true, "internal/api/h_desk.go": true}
	release := map[string]bool{"ReleaseReport": true, "ReleaseCVE": true, "ReleaseFix": true, "ReleasePage": true}
	calls, fset := map[string]int{}, token.NewFileSet()
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == "web" || strings.HasPrefix(d.Name(), ".") && rel != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), "Release") && !strings.HasPrefix(rel, "pkg/desk/") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, src, 0)
		if err != nil {
			return nil // half-written by someone else; the build says so
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if release[x.Sel.Name] {
					calls[rel]++
					if !allowed[rel] {
						t.Errorf("%s uses %s: only a person's confirmed step may", fset.Position(x.Pos()), x.Sel.Name)
					}
				}
				if strings.HasPrefix(rel, "pkg/desk/") && (x.Sel.Name == "MethodPost" || x.Sel.Name == "MethodPut" || x.Sel.Name == "MethodPatch") && rel != "pkg/desk/release.go" {
					t.Errorf("%s sends something outside release.go", fset.Position(x.Pos()))
				}
			case *ast.BasicLit:
				if strings.HasPrefix(rel, "pkg/desk/") && x.Kind == token.STRING && slices.Contains([]string{`"POST"`, `"PUT"`, `"PATCH"`}, x.Value) {
					t.Errorf("%s names a method that changes things", fset.Position(x.Pos()))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls["internal/cli/cmd_disclose_send.go"] != 4 {
		t.Fatalf("the check found %v, so it does not look at the right names", calls)
	}
}
