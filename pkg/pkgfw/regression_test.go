// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// PyPI's JSON API lists download addresses too (Poetry and others use
// them). They must go through the firewall, and the files of a refused
// latest release must not be listed at all.
func TestPyPIJSONAPIRoutesDownloadsThroughFirewall(t *testing.T) {
	old := now.Add(-400 * 24 * time.Hour)
	var files *httptest.Server
	file := func(fn string, at time.Time) map[string]any {
		return map[string]any{"filename": fn, "url": files.URL + "/packages/ab/" + fn,
			"upload_time_iso_8601": at.Format(time.RFC3339)}
	}
	files = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("FILE:" + r.URL.Path))
	}))
	defer files.Close()
	index := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var doc map[string]any
		switch r.URL.Path {
		case "/pypi/colourama/json", "/pypi/colourama/0.1.6/json":
			doc = map[string]any{"info": map[string]any{"name": "colourama", "version": "0.1.6"},
				"urls":     []any{file("colourama-0.1.6.tar.gz", old)},
				"releases": map[string]any{"0.1.6": []any{file("colourama-0.1.6.tar.gz", old)}}}
		case "/pypi/fresh-py/json":
			doc = map[string]any{"info": map[string]any{"name": "fresh-py", "version": "2.0.0"},
				"urls": []any{file("fresh_py-2.0.0-py3-none-any.whl", now.Add(-time.Hour))},
				"releases": map[string]any{
					"1.0.0": []any{file("fresh_py-1.0.0-py3-none-any.whl", old)},
					"2.0.0": []any{file("fresh_py-2.0.0-py3-none-any.whl", now.Add(-time.Hour))}}}
		default:
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(doc)
	}))
	defer index.Close()
	db, _, err := LoadDefault("")
	if err != nil {
		t.Fatal(err)
	}
	px := &Proxy{Registry: NewRegistry(index.URL, index.URL, files.URL),
		Checker: &Checker{DB: db, Policy: DefaultPolicy(), Now: func() time.Time { return now }}}
	srv := httptest.NewServer(px)
	defer srv.Close()

	type doc struct {
		URLs     []map[string]any            `json:"urls"`
		Releases map[string][]map[string]any `json:"releases"`
	}
	read := func(path string) (int, doc, string) {
		code, body, _ := get(t, srv.URL+path, "application/json")
		var d doc
		_ = json.Unmarshal([]byte(body), &d)
		return code, d, body
	}

	// Too-new latest release: its files are not listed; older releases are,
	// with addresses through the firewall.
	code, d, body := read("/pypi/pypi/fresh-py/json")
	if code != 200 || len(d.URLs) != 0 || d.Releases["2.0.0"] != nil || len(d.Releases["1.0.0"]) != 1 {
		t.Fatalf("fresh-py: %d %s", code, body)
	}
	u, _ := d.Releases["1.0.0"][0]["url"].(string)
	if !strings.HasPrefix(u, srv.URL+"/pypi/files/") {
		t.Fatalf("file address not through the firewall: %s", u)
	}
	if code, body, _ := get(t, u, ""); code != 200 || !strings.HasPrefix(body, "FILE:") {
		t.Fatalf("allowed file: %d %s", code, body)
	}
	if strings.Contains(body, files.URL) {
		t.Fatalf("a direct download address leaked: %s", body)
	}

	// Malicious project: nothing downloadable is listed.
	code, d, body = read("/pypi/pypi/colourama/json")
	if code != 200 || len(d.URLs) != 0 || len(d.Releases) != 0 || strings.Contains(body, files.URL) {
		t.Fatalf("colourama: %d %s", code, body)
	}
	if code, _, _ := get(t, srv.URL+"/pypi/pypi/colourama/0.1.6/json", ""); code != 403 {
		t.Fatalf("colourama 0.1.6 version document: %d", code)
	}
}

// Advisories whose ecosystem is spelled in another case still give the
// fixed version (the remediation of advisory-watch findings).
func TestFixedVersionsAnyEcosystemSpelling(t *testing.T) {
	o := &OSV{ID: "GHSA-xxxx", Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: "pypi", Name: "Requests"},
		Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: []OSVEvent{{Introduced: "0"}, {Fixed: "2.32.0"}}}}}}}
	if got := o.FixedVersions(PyPI, "requests"); len(got) != 1 || got[0] != "2.32.0" {
		t.Fatalf("fixed versions: %v", got)
	}
	if got := fixedFor(o, PyPI, "requests", "2.31.0"); got != "2.32.0" {
		t.Fatalf("fixedFor: %q", got)
	}
}

// Registries take known-malicious releases down. Checking such a pinned
// release online must still report it as blocked, not as a lookup error.
func TestCheckOnlineUnpublishedMaliciousRelease(t *testing.T) {
	reg := newFakeRegistry(t)
	db := NewDB()
	db.LoadBuiltin()
	db.Add(&OSV{ID: "MAL-TEST-left-pad", Summary: "seeded takedown",
		Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: NPM, Name: "left-pad"}, Versions: []string{"9.9.9"}}}})
	db.Add(&OSV{ID: "MAL-TEST-requests", Summary: "seeded takedown",
		Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: PyPI, Name: "requests"}, Versions: []string{"9.9.9"}}}})
	c := &Checker{DB: db, Policy: DefaultPolicy(), Now: func() time.Time { return now }}
	r := NewRegistry(reg.srv.URL, reg.srv.URL, reg.srv.URL)
	for _, tc := range []struct {
		pkg     Package
		blocked bool
	}{
		{Package{Ecosystem: NPM, Name: "left-pad", Version: "9.9.9"}, true},
		{Package{Ecosystem: PyPI, Name: "requests", Version: "9.9.9"}, true},
		{Package{Ecosystem: NPM, Name: "left-pad", Version: "9.9.8"}, false}, // gone and not listed: still an error
	} {
		d, err := c.CheckOnline(context.Background(), r, tc.pkg)
		if tc.blocked {
			if err != nil || d.Verdict != Block || d.Reasons[0].Code != ReasonMalicious {
				t.Errorf("%s@%s: want blocked as malicious, got %+v %v", tc.pkg.Name, tc.pkg.Version, d, err)
			}
		} else if err == nil {
			t.Errorf("%s@%s: unknown unlisted version accepted: %+v", tc.pkg.Name, tc.pkg.Version, d)
		}
	}
}
