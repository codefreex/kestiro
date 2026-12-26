// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// TestOSVStaleCacheUsedWhenNetworkFails: when the advisory database cannot
// be reached, expired cache entries are used instead of leaving the packages
// unchecked (the note promised this; the code did not do it).
func TestOSVStaleCacheUsedWhenNetworkFails(t *testing.T) {
	var calls int32
	srv := fakeOSV(t, &calls)
	cache := t.TempDir()
	pkgs := []Package{{Ecosystem: NPM, Name: "lodash", Version: "4.17.15"}}
	if _, _, err := (&OSV{BaseURL: srv.URL, CacheDir: cache}).Lookup(context.Background(), pkgs); err != nil {
		t.Fatal(err)
	}
	later := func() time.Time { return time.Now().Add(30 * 24 * time.Hour) } // query and details both expired
	down := &OSV{BaseURL: "http://127.0.0.1:1", CacheDir: cache, HTTP: &http.Client{Timeout: time.Second}, Now: later}
	adv, st, err := down.Lookup(context.Background(), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	if st.Checked != 1 || st.Unchecked != 0 || st.FromCache != 1 {
		t.Fatalf("stats = %+v", st)
	}
	l := adv[pkgs[0].Key()]
	if len(l) != 1 || l[0].Summary == "" || l[0].ID == "" || len(l[0].Fixed) == 0 {
		t.Fatalf("stale advisory details not used: %+v", l)
	}
	if atomic.LoadInt32(&calls) != 2 { // the first lookup only: one batch query, one detail
		t.Fatalf("unexpected calls to the fake database: %d", calls)
	}
}

// TestMalwareSummaryNotOrdinaryVulns: ordinary advisories that say an
// attacker can run "malicious code" are not malicious packages.
func TestMalwareSummaryNotOrdinaryVulns(t *testing.T) {
	cases := []struct {
		id, summary string
		want        bool
	}{
		{"MAL-2026-9", "anything", true},
		{"GHSA-aaaa-bbbb-cccc", "Malicious code in ua-parser-js", true},
		{"GHSA-aaaa-bbbb-cccd", "Malware in colourama", true},
		{"GHSA-aaaa-bbbb-ccce", "Cross-site scripting allows injection of malicious code", false},
		{"GHSA-aaaa-bbbb-cccf", "Prototype pollution lets attackers execute malicious code", false},
		{"GHSA-aaaa-bbbb-cccg", "Upload filter bypass lets a malicious package author overwrite files", false},
	}
	for _, c := range cases {
		v := &osvVuln{ID: c.id, Summary: c.summary}
		if got := v.advisory(Package{Ecosystem: NPM, Name: "x", Version: "1.0.0"}).Malicious; got != c.want {
			t.Errorf("%s %q: malicious = %v, want %v", c.id, c.summary, got, c.want)
		}
	}
}

// TestFixForPicksFixInInstalledLine: with several affected ranges the
// recommended upgrade is the lowest fixed version above the installed one,
// and commit hashes from GIT ranges are never recommended.
func TestFixForPicksFixInInstalledLine(t *testing.T) {
	a := Advisory{Fixed: []string{"1.2.3", "2.1.1", "3.0.0-rc.2"}}
	cases := map[string]string{"1.0.0": "1.2.3", "2.0.5": "2.1.1", "2.10.0": "3.0.0-rc.2", "3.0.0-rc.1": "3.0.0-rc.2", "9.0.0": "3.0.0-rc.2"}
	for installed, want := range cases {
		if got := a.FixFor(installed); got != want {
			t.Errorf("FixFor(%s) = %s, want %s", installed, got, want)
		}
	}
	if got := (Advisory{}).FixFor("1.0.0"); got != "" {
		t.Errorf("no fixes: %q", got)
	}
	v := &osvVuln{}
	raw := []byte(`{"id":"GHSA-x","affected":[{"package":{"ecosystem":"npm","name":"x"},"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"9f2c1d0e8b7a"}]},{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.4.2"}]}]}]}`)
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
	if got := v.advisory(Package{Ecosystem: NPM, Name: "x", Version: "1.0.0"}).Fixed; len(got) != 1 || got[0] != "1.4.2" {
		t.Fatalf("fixed = %v", got)
	}
}

// TestAdvisoryWithoutSummaryStaysEmpty: an advisory the database gives no
// summary keeps none; the first sentence of its details is not promoted to
// a summary (it often describes the package, not the problem).
func TestAdvisoryWithoutSummaryStaysEmpty(t *testing.T) {
	v := &osvVuln{ID: "GHSA-68rp-wp8r-4726", Details: "Flask is a lightweight WSGI web application framework. A response may be cached."}
	a := v.advisory(Package{Ecosystem: PyPI, Name: "flask", Version: "3.0.0"})
	if a.Summary != "" || a.Details == "" {
		t.Fatalf("advisory = %+v", a)
	}
	if !SummaryFromDetails("Flask is a lightweight WSGI web application framework.", v.Details) || SummaryFromDetails("Cookie cached by proxies", v.Details) {
		t.Fatal("SummaryFromDetails")
	}
}
