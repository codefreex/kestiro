// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package lsp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/scan"
)

// codes are the rules and lines of findings, in order.
func codes(ds []diagnostic) []string {
	out := []string{}
	for _, d := range ds {
		out = append(out, fmt.Sprintf("%s:%d", d.Code, d.Range.Start.Line+1))
	}
	slices.Sort(out)
	return out
}

func is(want ...string) func([]diagnostic) bool {
	return func(ds []diagnostic) bool { return slices.Equal(codes(ds), append([]string{}, want...)) }
}

// TestBrokenPackageFileStillShowsTheRest: when a package file cannot be read
// for a moment, only what is known about its packages stands still. The
// other checks do not need to read it.
func TestBrokenPackageFileStillShowsTheRest(t *testing.T) {
	dir := t.TempDir()
	const flaw, key = "CVE-2021-35042", "secrets.aws-access-key-id"
	secret := "  \"aws\": \"AKIA" + "Q3EGRSTUVW5XYZ2A\",,\n"
	pkg := "{\n  \"dependencies\": {\n    \"django\": \"3.2.0\"\n  }\n}\n"
	uri := uriOf(put(t, dir, "package.json", pkg))
	srv := &Server{wait: time.Millisecond, Settings: func(_ context.Context, _ string, o *scan.Options) error { o.Advisories = &flaws{}; return nil }}
	e := edit(t, srv.Serve, dir)
	e.open(uri, "json", pkg, 1)
	e.results(uri, 1, is(flaw+":3"))
	broken := "{\n" + secret + pkg[2:]
	e.change(uri, broken, 2)
	e.results(uri, 2, is(flaw+":4", key+":2"))
	broken = strings.Replace(broken, "3.2.0\"", "3.2.", 1) // its own line changed too
	e.change(uri, broken, 3)
	e.results(uri, 3, is(flaw+":4", key+":2"))
	e.change(uri, "{\n  ,,\n"+pkg[2:], 4) // without the key, and still not readable
	e.results(uri, 4, is(flaw+":4"))
	e.change(uri, strings.Replace(pkg, "3.2.0", "3.2.5", 1), 5)
	e.results(uri, 5, is())
	e.quit()
}

// largeProject is a server for which every check of the whole project takes
// a while. It counts them by file.
func largeProject(takes time.Duration) (*Server, func(string) int) {
	var mu sync.Mutex
	n := map[string]int{}
	return &Server{wait: 20 * time.Millisecond, slow: 1050 * time.Millisecond, Settings: func(ctx context.Context, _ string, o *scan.Options) error {
		if o.Open.Quick {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(takes):
		}
		mu.Lock()
		defer mu.Unlock()
		n[o.Open.Path]++
		return nil
	}}, func(file string) int {
		mu.Lock()
		defer mu.Unlock()
		return n[file]
	}
}

const (
	openApp   = "const express = require('express');\nconst db = require('./db');\nconst admin = require('./admin');\nconst app = express();\nfunction requireAdmin(req, res, next) { if (!req.session.user || !req.session.user.isAdmin) return res.status(403).end(); next(); }\napp.get('/orders', requireAdmin, async (req, res) => { res.json(await db.query('SELECT * FROM orders')); });\napp.use('/admin', admin);\napp.listen(3000);\n"
	adminPage = "const express = require('express');\nconst db = require('./db');\nconst router = express.Router();\nrouter.post('/users/:id/delete', async (req, res) => {\n  await db.query('DELETE FROM users WHERE id = $1', [req.params.id]);\n  res.json({ ok: true });\n});\nmodule.exports = router;\n"
)

// TestSaveChecksOtherFilesInLargeProject: a finding that depends on another
// file goes away and comes back when that file is saved, also in a project
// that takes long to check.
func TestSaveChecksOtherFilesInLargeProject(t *testing.T) {
	dir := t.TempDir()
	closedApp := strings.Replace(openApp, "'/admin', admin", "'/admin', requireAdmin, admin", 1)
	app, admin := uriOf(put(t, dir, "app.js", openApp)), uriOf(put(t, dir, "admin.js", adminPage))
	notes := uriOf(put(t, dir, "notes.md", "Hello\n"))
	put(t, dir, "db.js", "module.exports = { query() {} };\n")
	put(t, dir, "package.json", "{\"dependencies\": {\"express\": \"4.21.2\"}}\n")
	srv, count := largeProject(1100 * time.Millisecond)
	e := edit(t, srv.Serve, dir)
	signIn := func(ds []diagnostic) bool {
		return slices.ContainsFunc(ds, func(d diagnostic) bool { return d.Code == "access.missing-sign-in" })
	}
	e.open(app, "javascript", openApp, 1)
	e.open(notes, "markdown", "Hello\n", 1)
	e.open(admin, "javascript", adminPage, 1)
	e.results(admin, 1, signIn)
	for end := time.Now().Add(30 * time.Second); count("notes.md") == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("notes.md was not checked when it was opened")
		}
	}
	for v, text := range []string{closedApp, openApp} {
		e.change(app, text, v+2)
		put(t, dir, "app.js", text)
		e.send("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": app}})
		e.results(admin, 1, func(ds []diagnostic) bool { return signIn(ds) == (text == openApp) })
	}
	if n := count("notes.md"); n != 1 {
		t.Errorf("a file without code was checked with the whole project %d times after saving", n-1)
	}
	e.quit()
}

// TestFirstResultsDoNotWait: a file that is opened or changed gets results
// while the whole project is still being checked for another one, and that
// check still comes to its end.
func TestFirstResultsDoNotWait(t *testing.T) {
	dir := t.TempDir()
	a, b := uriOf(put(t, dir, "a.py", badPy)), uriOf(put(t, dir, "b.py", badPy))
	srv, count := largeProject(3 * time.Second)
	e := edit(t, srv.Serve, dir)
	e.open(a, "python", badPy, 1)
	e.results(a, 1, some)
	soon := func(what string, version int) {
		t.Helper()
		start := time.Now()
		e.results(b, version, some)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("results after b.py was %s took %s", what, took)
		}
	}
	e.open(b, "python", badPy, 1)
	soon("opened", 1)
	time.Sleep(300 * time.Millisecond)
	e.change(b, badPy+"\n", 2)
	soon("changed", 2)
	// Somebody who never stops typing does not hold up the check for ever.
	for v := 3; count("a.py") == 0; v++ {
		if v > 60 {
			t.Fatal("the check of a.py never came to its end")
		}
		e.change(b, badPy+strings.Repeat("\n", v), v)
		time.Sleep(500 * time.Millisecond)
	}
	e.quit()
}
