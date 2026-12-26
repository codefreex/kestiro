// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func ts(t time.Time) string { return t.Format(time.RFC3339) }

// ---------------------------------------------------------------------------
// Versions and advisories

func TestVersionCompare(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		{NPM, "1.2.3", "1.2.10", -1},
		{NPM, "1.0.0-alpha", "1.0.0", -1},
		{NPM, "1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{NPM, "1.0.0-beta.11", "1.0.0-beta.2", 1},
		{NPM, "2.0.0+build.1", "2.0.0", 0},
		{PyPI, "1.0", "1.0.0", 0},
		{PyPI, "1.0.dev1", "1.0a1", -1},
		{PyPI, "1.0a1", "1.0b1", -1},
		{PyPI, "1.0rc1", "1.0", -1},
		{PyPI, "1.0", "1.0.post1", -1},
		{PyPI, "2.9.0.post0", "2.9.0", 1},
		{PyPI, "1!0.1", "2.0", 1},
		{PyPI, "1.10", "1.9", 1},
		{PyPI, "2024.7.4", "2024.2.2", 1},
	}
	for _, c := range cases {
		got, ok := Compare(c.eco, c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("%s %s vs %s: got %d %v, want %d", c.eco, c.a, c.b, got, ok, c.want)
		}
	}
	if _, ok := Compare(NPM, "latest", "1.0.0"); ok {
		t.Error("tag compared as a version")
	}
	if NormalizeName(PyPI, "Python_Dateutil") != "python-dateutil" || NormalizeName(NPM, "Lodash") != "lodash" {
		t.Error("name normalisation")
	}
}

func TestOSVRanges(t *testing.T) {
	db := NewDB()
	db.Add(&OSV{ID: "GHSA-aaaa-bbbb-cccc", Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: "npm", Name: "lodash"},
		Ranges: []OSVRange{{Type: "SEMVER", Events: []OSVEvent{{Introduced: "0"}, {Fixed: "4.17.21"}}}}}}})
	db.Add(&OSV{ID: "PYSEC-1", Aliases: []string{"CVE-2099-1"}, Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: "PyPI", Name: "Django"},
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []OSVEvent{{Introduced: "4.0"}, {Fixed: "4.2.14"}, {Introduced: "5.0"}, {LastAffected: "5.0.6"}}}}}}})
	db.Add(&OSV{ID: "GHSA-wd", Withdrawn: "2024-01-01T00:00:00Z", Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: "npm", Name: "lodash"}, Versions: []string{"4.17.21"}}}})
	cases := []struct {
		eco, name, v string
		n            int
	}{
		{NPM, "lodash", "4.17.20", 1}, {NPM, "lodash", "4.17.21", 0}, {NPM, "Lodash", "1.0.0", 1},
		{PyPI, "django", "3.2", 0}, {PyPI, "django", "4.1", 1}, {PyPI, "django", "4.2.14", 0},
		{PyPI, "django", "5.0.6", 1}, {PyPI, "django", "5.0.7", 0}, {PyPI, "DJANGO", "4.0", 1},
	}
	for _, c := range cases {
		if got := len(db.Lookup(c.eco, c.name, c.v)); got != c.n {
			t.Errorf("%s %s %s: %d advisories, want %d", c.eco, c.name, c.v, got, c.n)
		}
	}
	if got := db.Lookup(PyPI, "django", "4.1")[0].DisplayID(); got != "CVE-2099-1" {
		t.Errorf("display id %s", got)
	}
	if fx := fixedFor(db.Lookup(NPM, "lodash", "4.17.0")[0], NPM, "lodash", "4.17.0"); fx != "4.17.21" {
		t.Errorf("fixed %s", fx)
	}
}

func TestLookAlike(t *testing.T) {
	cases := map[string]string{
		NPM + "|expresss": "express", NPM + "|loadsh": "lodash", NPM + "|cross_env": "cross-env",
		NPM + "|crossenv": "cross-env", NPM + "|reacct": "react", PyPI + "|reqeusts": "requests",
		PyPI + "|jeIlyfish": "jellyfish", PyPI + "|python3-dateutil": "python-dateutil",
		NPM + "|express": "", NPM + "|express-session": "", NPM + "|color": "", NPM + "|ms": "",
		NPM + "|@acme/lodash": "", PyPI + "|python_dateutil": "", PyPI + "|numpy": "", PyPI + "|tqdm": "",
	}
	for k, want := range cases {
		eco, name, _ := strings.Cut(k, "|")
		if got := LookAlike(eco, name); got != want {
			t.Errorf("%s %s: got %q, want %q", eco, name, got, want)
		}
	}
}

func TestParseSpec(t *testing.T) {
	cases := []struct{ in, eco, name, ver string }{
		{"npm:lodash@4.17.21", NPM, "lodash", "4.17.21"},
		{"lodash@4.17.21", NPM, "lodash", "4.17.21"},
		{"@babel/core@7.24.7", NPM, "@babel/core", "7.24.7"},
		{"@babel/core", NPM, "@babel/core", ""},
		{"pypi:requests==2.31.0", PyPI, "requests", "2.31.0"},
		{"requests==2.31.0", PyPI, "requests", "2.31.0"},
		{"pip:requests[security]==2.31.0", PyPI, "requests", "2.31.0"},
		{"pypi:requests", PyPI, "requests", ""},
		{"cargo:serde@1.0.0", Crates, "serde", "1.0.0"},
		{"go:github.com/google/uuid@v1.6.0", Go, "github.com/google/uuid", "v1.6.0"},
	}
	for _, c := range cases {
		p, err := ParseSpec(c.in, "")
		if err != nil || p.Ecosystem != c.eco || p.Name != c.name || p.Version != c.ver {
			t.Errorf("%s: %+v %v", c.in, p, err)
		}
	}
	for _, bad := range []string{"", "nuget:serde@1", "rm -rf@1"} {
		if _, err := ParseSpec(bad, ""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// A fake npm registry and PyPI index

type fakeRegistry struct {
	srv  *httptest.Server
	hits map[string]int
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	f := &fakeRegistry{hits: map[string]int{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	base := f.srv.URL
	ver := func(name, v string, extra map[string]any) map[string]any {
		short := name
		if i := strings.IndexByte(name, '/'); i >= 0 {
			short = name[i+1:]
		}
		m := map[string]any{"name": name, "version": v,
			"dist": map[string]any{"tarball": base + "/" + name + "/-/" + short + "-" + v + ".tgz", "shasum": "abc"}}
		for k, x := range extra {
			m[k] = x
		}
		return m
	}
	packument := func(name string, versions map[string]time.Time, latest string, extra map[string]map[string]any) map[string]any {
		vs, tm := map[string]any{}, map[string]any{"created": ts(now.Add(-1000 * 24 * time.Hour)), "modified": ts(now)}
		for v, at := range versions {
			vs[v] = ver(name, v, extra[v])
			tm[v] = ts(at)
		}
		return map[string]any{"name": name, "dist-tags": map[string]any{"latest": latest}, "versions": vs, "time": tm,
			"description": "a package"}
	}
	old := now.Add(-400 * 24 * time.Hour)
	docs := map[string]map[string]any{
		"/left-pad":     packument("left-pad", map[string]time.Time{"1.3.0": old}, "1.3.0", nil),
		"/event-stream": packument("event-stream", map[string]time.Time{"3.3.5": old, "3.3.6": old.Add(time.Hour), "4.0.1": old.Add(48 * time.Hour)}, "4.0.1", nil),
		"/@acme%2fevil": packument("@acme/evil", map[string]time.Time{"1.0.0": old, "1.0.1": old}, "1.0.1", nil),
		"/fresh-pkg":    packument("fresh-pkg", map[string]time.Time{"1.0.0": old, "1.1.0": now.Add(-time.Hour), "2.0.0-beta.1": now.Add(-2 * time.Hour)}, "1.1.0", nil),
		"/scripty":      packument("scripty", map[string]time.Time{"1.0.0": old}, "1.0.0", map[string]map[string]any{"1.0.0": {"scripts": map[string]any{"postinstall": "node steal.js"}}}),
	}
	docs["/fresh-pkg"]["dist-tags"].(map[string]any)["next"] = "2.0.0-beta.1"
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.EscapedPath()
		f.hits[p]++
		if d, ok := docs[strings.Replace(p, "%2F", "%2f", 1)]; ok {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(d)
			return
		}
		if strings.Contains(p, "/-/") && strings.HasSuffix(p, ".tgz") {
			w.Header().Set("Content-Type", "application/octet-stream")
			fmt.Fprint(w, "TARBALL:"+p)
			return
		}
		if p == "/-/ping" {
			fmt.Fprint(w, "{}")
			return
		}
		http.NotFound(w, r)
	})
	file := func(fn string, at time.Time) map[string]any {
		return map[string]any{"filename": fn, "url": base + "/packages/ab/cd/" + fn, "hashes": map[string]any{"sha256": "deadbeef"},
			"requires-python": ">=3.8", "upload-time": at.Format("2006-01-02T15:04:05.000000Z"), "yanked": false}
	}
	project := func(name string, files ...map[string]any) map[string]any {
		var fl []any
		for _, x := range files {
			fl = append(fl, x)
		}
		return map[string]any{"meta": map[string]any{"api-version": "1.1"}, "name": name, "files": fl}
	}
	simple := map[string]map[string]any{
		"requests":  project("requests", file("requests-2.32.3-py3-none-any.whl", old), file("requests-2.32.3.tar.gz", old)),
		"colourama": project("colourama", file("colourama-0.1.6.tar.gz", old)),
		"fresh-py":  project("fresh-py", file("fresh_py-1.0.0-py3-none-any.whl", old), file("fresh_py-2.0.0-py3-none-any.whl", now.Add(-30*time.Minute))),
	}
	mux.HandleFunc("/simple/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/simple/"), "/")
		f.hits["/simple/"+name]++
		d, ok := simple[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if !strings.Contains(r.Header.Get("Accept"), simpleJSON) {
			http.Error(w, "JSON only in this fake", 406)
			return
		}
		w.Header().Set("Content-Type", simpleJSON)
		json.NewEncoder(w).Encode(d)
	})
	mux.HandleFunc("/packages/", func(w http.ResponseWriter, r *http.Request) {
		f.hits[r.URL.Path]++
		fmt.Fprint(w, "FILE:"+r.URL.Path)
	})
	t.Cleanup(f.srv.Close)
	return f
}

type fwFixture struct {
	reg   *fakeRegistry
	proxy *httptest.Server
	px    *Proxy
	log   *Log
}

func malDir(t *testing.T) string {
	dir := t.TempDir()
	mal := `{"id":"MAL-2026-0001","summary":"Steals npm tokens on install","affected":[{"package":{"ecosystem":"npm","name":"@acme/evil"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`
	os.MkdirAll(filepath.Join(dir, "osv", "malicious", "npm", "@acme", "evil"), 0o700)
	os.WriteFile(filepath.Join(dir, "osv", "malicious", "npm", "@acme", "evil", "MAL-2026-0001.json"), []byte(mal), 0o600)
	return dir
}

func newFW(t *testing.T, pol Policy) *fwFixture {
	t.Helper()
	reg := newFakeRegistry(t)
	db, _, err := LoadDefault("", malDir(t))
	if err != nil {
		t.Fatal(err)
	}
	sdb, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sdb.Close() })
	lg := &Log{DB: sdb.DB}
	px := &Proxy{Registry: NewRegistry(reg.srv.URL, reg.srv.URL, reg.srv.URL),
		Checker: &Checker{DB: db, Policy: pol, Now: func() time.Time { return now }}, Log: lg}
	srv := httptest.NewServer(px)
	t.Cleanup(srv.Close)
	return &fwFixture{reg: reg, proxy: srv, px: px, log: lg}
}

func get(t *testing.T, u string, accept string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func versionsOf(t *testing.T, body string) (map[string]any, map[string]any) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("not JSON: %s", body)
	}
	vs, _ := doc["versions"].(map[string]any)
	tags, _ := doc["dist-tags"].(map[string]any)
	return vs, tags
}

// TestREQ_MON013_SeededMaliciousRefusedAtInstall drives the proxy the way
// npm and pip do: fetch the package list, then download the file.
func TestREQ_MON013_SeededMaliciousRefusedAtInstall(t *testing.T) {
	fw := newFW(t, DefaultPolicy())
	base := fw.proxy.URL

	// Benign package: listed and downloadable, address rewritten to the proxy.
	code, body, _ := get(t, base+"/left-pad", "application/vnd.npm.install-v1+json")
	vs, _ := versionsOf(t, body)
	if code != 200 || len(vs) != 1 {
		t.Fatalf("left-pad: %d %s", code, body)
	}
	tb := vs["1.3.0"].(map[string]any)["dist"].(map[string]any)["tarball"].(string)
	if !strings.HasPrefix(tb, base+"/") {
		t.Fatalf("tarball not rewritten to the proxy: %s", tb)
	}
	if code, body, _ := get(t, tb, ""); code != 200 || !strings.HasPrefix(body, "TARBALL:") {
		t.Fatalf("benign tarball: %d %s", code, body)
	}

	// Hijacked release (built-in list): removed from the list; download refused.
	code, body, _ = get(t, base+"/event-stream", "")
	vs, tags := versionsOf(t, body)
	if code != 200 || vs["3.3.6"] != nil || vs["3.3.5"] == nil || tags["latest"] != "4.0.1" {
		t.Fatalf("event-stream list: %d versions=%v tags=%v", code, keys(vs), tags)
	}
	code, body, _ = get(t, base+"/event-stream/-/event-stream-3.3.6.tgz", "")
	if code != 403 || !strings.Contains(body, "malicious") || !strings.Contains(body, "Kestiro package firewall") {
		t.Fatalf("event-stream 3.3.6 download: %d %s", code, body)
	}
	if code, _, _ := get(t, base+"/event-stream/3.3.6", ""); code != 403 {
		t.Fatalf("event-stream 3.3.6 manifest: %d", code)
	}

	// Package from the offline OSV list (scoped name, every version).
	code, body, _ = get(t, base+"/@acme%2fevil", "")
	if code != 403 || !strings.Contains(body, "MAL") && !strings.Contains(body, "Steals npm tokens") {
		t.Fatalf("@acme/evil: %d %s", code, body)
	}
	if code, _, _ := get(t, base+"/@acme/evil/-/evil-1.0.0.tgz", ""); code != 403 {
		t.Fatalf("@acme/evil tarball: %d", code)
	}
	if fw.reg.hits["/@acme/evil/-/evil-1.0.0.tgz"] != 0 {
		t.Fatal("blocked tarball was fetched from the registry")
	}

	// Too new: the fresh release is held back and latest falls back.
	code, body, _ = get(t, base+"/fresh-pkg", "")
	vs, tags = versionsOf(t, body)
	if code != 200 || vs["1.1.0"] != nil || tags["latest"] != "1.0.0" || tags["next"] != nil && tags["next"] == "2.0.0-beta.1" {
		t.Fatalf("fresh-pkg: versions=%v tags=%v", keys(vs), tags)
	}
	code, body, _ = get(t, base+"/fresh-pkg/latest", "")
	if code != 200 || !strings.Contains(body, `"1.0.0"`) {
		t.Fatalf("latest tag manifest: %d %s", code, body)
	}
	code, body, _ = get(t, base+"/fresh-pkg/-/fresh-pkg-1.1.0.tgz", "")
	if code != 403 || !strings.Contains(body, "held back") {
		t.Fatalf("fresh tarball: %d %s", code, body)
	}

	// PyPI: malicious project refused, benign served as HTML and JSON with
	// file addresses through the proxy, fresh release filtered.
	code, body, _ = get(t, base+"/pypi/simple/colourama/", "")
	if code != 403 || !strings.Contains(body, "malicious") {
		t.Fatalf("colourama: %d %s", code, body)
	}
	code, body, _ = get(t, base+"/pypi/simple/requests/", "text/html")
	if code != 200 || !strings.Contains(body, `href="`+base+`/pypi/files/packages/ab/cd/requests-2.32.3-py3-none-any.whl#sha256=deadbeef"`) ||
		!strings.Contains(body, `data-requires-python="&gt;=3.8"`) {
		t.Fatalf("requests html: %d %s", code, body)
	}
	code, body, hdr := get(t, base+"/pypi/simple/requests/", simpleJSON)
	if code != 200 || hdr.Get("Content-Type") != simpleJSON || !strings.Contains(body, base+"/pypi/files/") {
		t.Fatalf("requests json: %d %s", code, body)
	}
	if code, body, _ := get(t, base+"/pypi/files/packages/ab/cd/requests-2.32.3-py3-none-any.whl", ""); code != 200 || !strings.HasPrefix(body, "FILE:") {
		t.Fatalf("requests file: %d %s", code, body)
	}
	code, body, _ = get(t, base+"/pypi/simple/fresh-py/", "")
	if code != 200 || strings.Contains(body, "fresh_py-2.0.0") || !strings.Contains(body, "fresh_py-1.0.0") {
		t.Fatalf("fresh-py: %d %s", code, body)
	}
	if code, _, _ := get(t, base+"/pypi/files/packages/ab/cd/fresh_py-2.0.0-py3-none-any.whl", ""); code != 403 {
		t.Fatalf("fresh-py 2.0.0 file: %d", code)
	}
	if code, _, _ := get(t, base+"/pypi/files/packages/ab/cd/colourama-0.1.6.tar.gz", ""); code != 403 {
		t.Fatalf("colourama file: %d", code)
	}
	if code, _, _ := get(t, base+"/pypi/simple/Requests/", ""); code != 200 {
		t.Fatalf("name normalisation redirect: %d", code)
	}

	// Writes are refused; unknown packages say so.
	req, _ := http.NewRequest("PUT", base+"/left-pad", strings.NewReader("{}"))
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 405 {
		t.Fatalf("publish allowed: %d", resp.StatusCode)
	}
	resp.Body.Close()
	if code, body, _ := get(t, base+"/no-such-pkg-xyz", ""); code != 404 || !strings.Contains(body, "made up") {
		t.Fatalf("missing package: %d %s", code, body)
	}

	// Every refusal is logged once with its reason.
	entries, err := fw.log.Recent(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Name+"@"+e.Version] = true
	}
	for _, want := range []string{"event-stream@3.3.6", "@acme/evil@1.0.0", "fresh-pkg@1.1.0", "colourama@0.1.6", "fresh-py@2.0.0"} {
		if !got[want] {
			t.Errorf("refusal of %s not logged (have %v)", want, got)
		}
	}
}

func keys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestInstallScriptPolicy(t *testing.T) {
	fw := newFW(t, Policy{BlockInstallScripts: true})
	if code, _, _ := get(t, fw.proxy.URL+"/scripty", ""); code != 403 {
		t.Fatalf("install script allowed: %d", code)
	}
	fw = newFW(t, Policy{BlockInstallScripts: true, AllowInstallScripts: []string{"scripty"}})
	if code, _, _ := get(t, fw.proxy.URL+"/scripty", ""); code != 200 {
		t.Fatalf("allow-listed script refused: %d", code)
	}
	fw = newFW(t, Policy{MinAge: 0})
	if code, body, _ := get(t, fw.proxy.URL+"/fresh-pkg", ""); code != 200 || !strings.Contains(body, `"1.1.0"`) {
		t.Fatal("age check off still filters")
	}
}

func TestCheckerDecisions(t *testing.T) {
	db := NewDB()
	db.LoadBuiltin()
	c := &Checker{DB: db, Policy: DefaultPolicy(), Now: func() time.Time { return now }}
	young, old := now.Add(-time.Hour), now.Add(-30*24*time.Hour)
	cases := []struct {
		p       Package
		verdict Verdict
		code    string
	}{
		{Package{Ecosystem: NPM, Name: "ua-parser-js", Version: "0.7.29", PublishedAt: &old}, Block, ReasonMalicious},
		{Package{Ecosystem: NPM, Name: "ua-parser-js", Version: "0.7.30", PublishedAt: &old}, Allow, ""},
		{Package{Ecosystem: NPM, Name: "left-pad", Version: "1.3.0", PublishedAt: &young}, Block, ReasonTooNew},
		{Package{Ecosystem: NPM, Name: "left-pad", Version: "1.3.0"}, Warn, ReasonUnknownAge},
		{Package{Ecosystem: NPM, Name: "expresss", Version: "1.0.0", PublishedAt: &old}, Warn, ReasonLookAlike},
		{Package{Ecosystem: NPM, Name: "totally-made-up-helper", Missing: true}, Block, ReasonNotFound},
		{Package{Ecosystem: NPM, Name: "event-stream"}, Warn, ReasonMalicious},
		{Package{Ecosystem: PyPI, Name: "colourama"}, Block, ReasonMalicious},
	}
	for _, cs := range cases {
		d := c.Decide(cs.p)
		if d.Verdict != cs.verdict || cs.code != "" && (len(d.Reasons) == 0 || d.Reasons[0].Code != cs.code) {
			t.Errorf("%s: %s %+v", cs.p, d.Verdict, d.Reasons)
		}
	}
	// Allow list: exempts age; only an exact name@version overrides malicious.
	c.Policy.Allow = []string{"npm:left-pad", "ua-parser-js@0.7.29"}
	if d := c.Decide(Package{Ecosystem: NPM, Name: "left-pad", Version: "1.3.0", PublishedAt: &young}); d.Verdict == Block {
		t.Errorf("allow list ignored: %+v", d)
	}
	if d := c.Decide(Package{Ecosystem: NPM, Name: "ua-parser-js", Version: "0.7.29", PublishedAt: &old}); d.Verdict == Block {
		t.Errorf("exact allow ignored: %+v", d)
	}
	c.Policy.Allow = []string{"ua-parser-js"}
	if d := c.Decide(Package{Ecosystem: NPM, Name: "ua-parser-js", Version: "0.7.29", PublishedAt: &old}); d.Verdict != Block {
		t.Errorf("name-only allow overrode a malicious release")
	}
	c.Policy = Policy{MinAge: DefaultMinAge, BlockLookAlikes: true}
	if d := c.Decide(Package{Ecosystem: PyPI, Name: "reqeusts", Version: "1.0", PublishedAt: &old}); d.Verdict != Block {
		t.Errorf("look-alike not blocked: %+v", d)
	}
}

func TestCheckOnline(t *testing.T) {
	reg := newFakeRegistry(t)
	db := NewDB()
	db.LoadBuiltin()
	c := &Checker{DB: db, Policy: DefaultPolicy(), Now: func() time.Time { return now }}
	r := NewRegistry(reg.srv.URL, reg.srv.URL, reg.srv.URL)
	ctx := context.Background()
	d, err := c.CheckOnline(ctx, r, Package{Ecosystem: NPM, Name: "fresh-pkg"})
	if err != nil || d.Version != "1.1.0" || d.Verdict != Block {
		t.Fatalf("fresh-pkg latest: %+v %v", d, err)
	}
	d, err = c.CheckOnline(ctx, r, Package{Ecosystem: NPM, Name: "left-pad"})
	if err != nil || d.Verdict != Allow {
		t.Fatalf("left-pad: %+v %v", d, err)
	}
	d, _ = c.CheckOnline(ctx, r, Package{Ecosystem: NPM, Name: "imaginary-ai-suggested-pkg"})
	if d.Verdict != Block || d.Reasons[0].Code != ReasonNotFound {
		t.Fatalf("made-up package: %+v", d)
	}
	d, err = c.CheckOnline(ctx, r, Package{Ecosystem: PyPI, Name: "requests"})
	if err != nil || d.Version != "2.32.3" || d.Verdict != Allow {
		t.Fatalf("requests: %+v %v", d, err)
	}
	if _, err := c.CheckOnline(ctx, r, Package{Ecosystem: NPM, Name: "left-pad", Version: "9.9.9"}); err == nil {
		t.Fatal("unknown version accepted")
	}
}

// ---------------------------------------------------------------------------
// Lockfiles

func writeCorpus(t *testing.T, dir string) {
	t.Helper()
	lock := map[string]any{"name": "shop", "lockfileVersion": 3, "packages": map[string]any{
		"": map[string]any{"name": "shop", "version": "1.0.0"},
	}}
	pkgs := lock["packages"].(map[string]any)
	for _, p := range [][2]string{{"express", "4.19.2"}, {"lodash", "4.17.21"}, {"react", "18.3.1"}, {"react-dom", "18.3.1"},
		{"axios", "1.7.2"}, {"debug", "4.3.5"}, {"ms", "2.1.3"}, {"body-parser", "1.20.2"}, {"qs", "6.11.0"},
		{"semver", "7.6.2"}, {"chalk", "5.3.0"}, {"commander", "12.1.0"}, {"uuid", "9.0.1"}, {"typescript", "5.4.5"},
		{"@babel/core", "7.24.7"}, {"ua-parser-js", "1.0.37"}, {"event-stream", "4.0.1"}, {"rc", "1.2.8"},
		{"coa", "2.0.2"}, {"color", "4.2.3"}, {"colors", "1.4.0"}, {"minimatch", "9.0.4"}, {"picocolors", "1.0.1"},
		{"esbuild", "0.21.5"}, {"postcss", "8.4.38"}, {"nanoid", "3.3.7"}, {"tslib", "2.6.3"}, {"js-yaml", "4.1.0"}} {
		pkgs["node_modules/"+p[0]] = map[string]any{"version": p[1], "resolved": "https://registry.npmjs.org/x.tgz"}
	}
	b, _ := json.MarshalIndent(lock, "", "  ")
	os.WriteFile(filepath.Join(dir, "package-lock.json"), b, 0o600)
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(`# app
requests==2.32.3
urllib3==2.2.2
certifi==2024.7.4
idna==3.7
charset-normalizer==3.3.2
Django==5.0.6
flask==3.0.3
Jinja2==3.1.4
MarkupSafe==2.1.5
python-dateutil==2.9.0.post0
pytz==2024.1
six==1.16.0
colorama==0.4.6
jellyfish==1.0.4
numpy==1.26.4
pandas==2.2.2  # data
boto3==1.34.144 ; python_version >= "3.8"
`), 0o600)
}

func TestREQ_MON013_NoFalseBlocksOnCorpusLockfiles(t *testing.T) {
	dir := t.TempDir()
	writeCorpus(t, dir)
	db := NewDB()
	db.LoadBuiltin()
	c := &Checker{DB: db, Policy: DefaultPolicy(), Now: func() time.Time { return now }}
	files, err := FindLockfiles(dir, 3)
	if err != nil || len(files) != 2 {
		t.Fatalf("lockfiles: %v %v", files, err)
	}
	total := 0
	for _, f := range files {
		ds, err := c.CheckLockfile(f)
		if err != nil {
			t.Fatal(err)
		}
		total += len(ds)
		for _, d := range ds {
			if d.Verdict != Allow {
				t.Errorf("false %s for %s: %s", d.Verdict, d.Package, d.Summary())
			}
		}
	}
	if total < 40 {
		t.Fatalf("only %d dependencies read", total)
	}
	// The same lockfile with a seeded malicious release is caught.
	b, _ := os.ReadFile(filepath.Join(dir, "requirements.txt"))
	os.WriteFile(filepath.Join(dir, "requirements.txt"), append(b, []byte("jeIlyfish==0.6.1\n")...), 0o600)
	ds, _ := c.CheckLockfile(filepath.Join(dir, "requirements.txt"))
	blocked := 0
	for _, d := range ds {
		if d.Verdict == Block {
			blocked++
		}
	}
	if blocked != 1 {
		t.Fatalf("seeded malicious release: %d blocked", blocked)
	}
}

// ---------------------------------------------------------------------------
// MON-010: new advisories open findings

func TestREQ_MON010_NewAdvisoryOpensFinding(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	writeCorpus(t, root)
	sdb, err := store.Open(ctx, filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sdb.Close()
	fs := findings.New(sdb, findings.Options{Trusted: []ed25519.PublicKey{}})
	prj, err := fs.EnsureProject(ctx, root, "shop")
	if err != nil {
		t.Fatal(err)
	}
	feed := t.TempDir()
	adv := func(file, body string) {
		if err := os.WriteFile(filepath.Join(feed, file), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Replayed feed, day 1: one advisory affecting the project.
	adv("GHSA-1111.json", `{"id":"GHSA-1111-2222-3333","aliases":["CVE-2099-0001"],"summary":"Prototype pollution in axios","database_specific":{"severity":"HIGH","cwe_ids":["CWE-1321"]},
		"affected":[{"package":{"ecosystem":"npm","name":"axios"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.7.4"}]}]}],
		"references":[{"type":"ADVISORY","url":"https://github.com/advisories/GHSA-1111-2222-3333"}]}`)
	adv("GHSA-unrelated.json", `{"id":"GHSA-9999-9999-9999","summary":"old lodash bug","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`)
	run := func() *WatchResult {
		db, _, err := LoadDefault("", feed)
		if err != nil {
			t.Fatal(err)
		}
		w := &Watcher{Findings: fs, ProjectID: prj.ID, Root: root, DB: db}
		res, err := w.Run(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	start := time.Now()
	r1 := run()
	if r1.Ingest.Created != 1 || len(r1.Matches) != 1 || r1.Matches[0].FixedIn != "1.7.4" {
		t.Fatalf("first run: %+v %+v", r1.Ingest, r1.Matches)
	}
	f, err := fs.Get(ctx, prj.ID, r1.Ingest.IDs[0])
	if err != nil {
		t.Fatal(err)
	}
	if f.Kind != "deps" || f.RuleID != "GHSA-1111-2222-3333" || f.Severity != core.SevHigh || f.Location.File != "package-lock.json" ||
		!strings.Contains(f.Remediation, "1.7.4") || f.Location.StartLine == 0 {
		t.Fatalf("finding: %+v", f)
	}
	// Day 2: a new advisory arrives for a Python dependency.
	adv("PYSEC-2099-1.json", `{"id":"PYSEC-2099-1","aliases":["GHSA-4444-5555-6666"],"summary":"Header injection in requests","affected":[{"package":{"ecosystem":"PyPI","name":"requests"},
		"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"2.32.4"}]}]}]}`)
	r2 := run()
	if r2.Ingest.Created != 1 || r2.Ingest.Seen != 1 || len(r2.Matches) != 2 {
		t.Fatalf("second run: %+v", r2.Ingest)
	}
	if elapsed := time.Since(start); elapsed > time.Hour {
		t.Fatalf("took %v", elapsed)
	}
	list, _ := fs.List(ctx, findings.Filter{ProjectID: prj.ID, Kinds: []string{"deps"}})
	if len(list) != 2 {
		t.Fatalf("want 2 dependency findings, got %d", len(list))
	}
	var py *findings.Finding
	for i := range list {
		if list[i].RuleID == "GHSA-4444-5555-6666" {
			py = &list[i]
		}
	}
	if py == nil || py.Location.File != "requirements.txt" {
		t.Fatalf("python finding: %+v", list)
	}
	// A malicious release in a lockfile becomes a critical finding.
	b, _ := os.ReadFile(filepath.Join(root, "requirements.txt"))
	os.WriteFile(filepath.Join(root, "requirements.txt"), append(b, []byte("colourama==0.1.6\n")...), 0o600)
	r3 := run()
	found := false
	for _, m := range r3.Matches {
		if m.Malicious && m.Name == "colourama" && m.Severity == core.SevCritical {
			found = true
		}
	}
	if !found || r3.Ingest.Created != 1 {
		t.Fatalf("malicious dependency: %+v %+v", r3.Ingest, r3.Matches)
	}
}

func TestUpdateFromOSVExport(t *testing.T) {
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for name, body := range map[string]string{
		"MAL-2026-7.json": `{"id":"MAL-2026-7","summary":"steals keys","affected":[{"package":{"ecosystem":"npm","name":"evil-thing"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
		"GHSA-x.json":     `{"id":"GHSA-xxxx-yyyy-zzzz","affected":[{"package":{"ecosystem":"npm","name":"axios"},"versions":["1.0.0"]}]}`,
		"withdrawn.json":  `{"id":"GHSA-old","withdrawn":"2025-01-01T00:00:00Z","affected":[]}`,
		"not-json.txt":    `ignored`,
		"broken-one.json": `{not json`,
	} {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	zw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/npm/all.zip" {
			w.Write(zbuf.Bytes())
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := t.TempDir()
	res, err := Update(context.Background(), UpdateOptions{Dir: dir, Ecosystems: []string{NPM}, BaseURL: srv.URL})
	if err != nil || len(res) != 1 || res[0].Total != 2 || res[0].Malicious != 1 {
		t.Fatalf("update: %+v %v", res, err)
	}
	db, downloaded, err := LoadDefault(dir)
	if err != nil || !downloaded {
		t.Fatalf("load: %v %v", downloaded, err)
	}
	if len(db.Malicious(NPM, "evil-thing", "1.0.0")) != 1 || len(db.Vulnerabilities(NPM, "axios", "1.0.0")) != 1 {
		t.Fatal("downloaded advisories not matched")
	}
	if _, err := Update(context.Background(), UpdateOptions{Dir: dir, Ecosystems: []string{PyPI}, BaseURL: srv.URL}); err == nil {
		t.Fatal("missing export accepted")
	}
	// The previous list survives a failed download.
	if _, err := os.Stat(filepath.Join(dir, "osv-npm.jsonl")); err != nil {
		t.Fatal(err)
	}
}

func TestTarballOnlyFromRegistryHost(t *testing.T) {
	if !sameOrigin("https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://registry.npmjs.org") {
		t.Fatal("same host refused")
	}
	for _, u := range []string{"http://169.254.169.254/latest/meta-data/", "https://registry.npmjs.org.evil.example/a.tgz", "http://registry.npmjs.org/a.tgz"} {
		if sameOrigin(u, "https://registry.npmjs.org") {
			t.Fatalf("%s treated as the registry", u)
		}
	}
}

func TestFileVersion(t *testing.T) {
	cases := map[string][2]string{
		"requests-2.32.3-py3-none-any.whl":                   {"requests", "2.32.3"},
		"numpy-1.26.4-cp312-cp312-manylinux_2_17_x86_64.whl": {"numpy", "1.26.4"},
		"python_dateutil-2.9.0.post0-py2.py3-none-any.whl":   {"python_dateutil", "2.9.0.post0"},
		"requests-2.32.3.tar.gz":                             {"requests", "2.32.3"},
		"my-cool-lib-0.1.0.zip":                              {"my-cool-lib", "0.1.0"},
	}
	for fn, want := range cases {
		p, v, ok := FileVersion(fn)
		if !ok || p != want[0] || v != want[1] {
			t.Errorf("%s: %s %s %v", fn, p, v, ok)
		}
	}
}
