// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package offline

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/store"
)

const (
	flawed = `{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2026-1111"],"summary":"Flaw in left-lib","modified":"2026-12-01T00:00:00Z","published":"2026-12-01T00:00:00Z",
	 "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"database_specific":{"severity":"CRITICAL"},
	 "affected":[{"package":{"ecosystem":"npm","name":"left-lib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}`
	malware = `{"id":"MAL-2026-7","summary":"Malicious code in evil-lib (npm)","modified":"2026-12-01T00:00:00Z","published":"2026-12-01T00:00:00Z",
	 "affected":[{"package":{"ecosystem":"npm","name":"evil-lib"},"versions":["1.0.0"]}]}`
	withdrawn = `{"id":"GHSA-dddd-eeee-ffff","summary":"Taken back","modified":"2026-12-01T00:00:00Z","published":"2026-12-01T00:00:00Z","withdrawn":"2026-12-02T00:00:00Z",
	 "affected":[{"package":{"ecosystem":"npm","name":"fine-lib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`
)

func archive(t *testing.T, records ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i, r := range records {
		w, err := z.Create(string(rune('a'+i)) + ".json")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(r))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func open(t *testing.T) *DB {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return Open(db)
}

func signer(t *testing.T) (*evidence.Signer, []ed25519.PublicKey) {
	t.Helper()
	s, err := evidence.LoadOrCreateSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s, []ed25519.PublicKey{s.Pub}
}

// noNetwork fails the test when anything tries to connect.
type noNetwork struct{ t *testing.T }

func (n noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("a request was made to %s", r.URL.Host)
	return nil, errors.New("no network")
}

func lookup(t *testing.T, d *DB, pkgs ...deps.Package) (map[string][]deps.Advisory, deps.Stats) {
	t.Helper()
	src := &Source{DB: d, Next: &deps.OSV{CacheDir: t.TempDir(), Offline: true, HTTP: &http.Client{Transport: noNetwork{t}}}}
	got, st, err := src.Lookup(context.Background(), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	return got, st
}

func npm(name, version string) deps.Package {
	return deps.Package{Ecosystem: "npm", Name: name, Version: version, File: "package-lock.json"}
}

func server(t *testing.T, body map[string][]byte, modified time.Time) *Downloader {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := body[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Last-Modified", modified.UTC().Format(http.TimeFormat))
		_, _ = w.Write(b)
	}))
	t.Cleanup(ts.Close)
	return &Downloader{BaseURL: ts.URL}
}

// TestREQ_ENT013_AirGappedScanUsesTheSignedBundle goes the whole way: complete
// lists are stored on one computer, exported, imported on another one, and a
// real scan there finds the flaws without a single request.
func TestREQ_ENT013_AirGappedScanUsesTheSignedBundle(t *testing.T) {
	ctx := context.Background()
	asOf := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	online, away := open(t), open(t)
	away.Now = func() time.Time { return asOf.AddDate(0, 0, 3) }
	if _, err := online.Download(ctx, server(t, map[string][]byte{"npm/all.zip": archive(t, flawed, malware, withdrawn)}, asOf), []string{"npm"}); err != nil {
		t.Fatal(err)
	}
	s, trusted := signer(t)
	dir := filepath.Join(t.TempDir(), "bundle")
	if _, cov, err := online.Export(ctx, dir, s); err != nil || len(cov) != 1 {
		t.Fatalf("export: %v %v", cov, err)
	}

	lock := `{"lockfileVersion":3,"packages":{"node_modules/left-lib":{"version":"1.0.0"},"node_modules/evil-lib":{"version":"1.0.0"},"node_modules/fine-lib":{"version":"2.0.0"}}}`
	run := func() *scan.Result {
		t.Helper()
		res, err := scan.Run(ctx, scan.Options{FS: fstest.MapFS{"package-lock.json": {Data: []byte(lock)}}, Kinds: []scan.Kind{scan.KindDeps}, Offline: true,
			Advisories: &Source{DB: away, Next: &deps.OSV{CacheDir: t.TempDir(), Offline: true, HTTP: &http.Client{Transport: noNetwork{t}}}}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	before := run()
	if len(before.Hits) != 0 || !strings.Contains(strings.Join(before.Notes, "\n"), "3 packages were NOT checked") {
		t.Fatalf("without a bundle the scan must say that nothing was checked: %d hits, %q", len(before.Hits), before.Notes)
	}
	if _, _, cov, err := away.Import(ctx, dir, trusted); err != nil || len(cov) != 1 || !cov[0].AsOf.Equal(asOf) || cov[0].Records != 3 {
		t.Fatalf("import: %+v %v", cov, err)
	}
	after := run()
	titles := ""
	for _, h := range after.Hits {
		titles += h.Title + "\n"
	}
	if len(after.Hits) != 2 || !strings.Contains(titles, "left-lib") || !strings.Contains(titles, "evil-lib") {
		t.Fatalf("hits: %s", titles)
	}
	notes := strings.Join(after.Notes, "\n")
	if !strings.Contains(notes, "3 packages were checked") || !strings.Contains(notes, "20 December 2026") || strings.Contains(notes, "NOT checked") {
		t.Errorf("notes: %s", notes)
	}
}

func TestREQ_ENT013_OnlyCompleteListsCountAsChecked(t *testing.T) {
	ctx := context.Background()
	asOf := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	d := open(t)
	d.Now = func() time.Time { return asOf.AddDate(0, 0, 40) }
	if _, err := d.Download(ctx, server(t, map[string][]byte{"npm/all.zip": archive(t, flawed, malware)}, asOf), []string{"npm"}); err != nil {
		t.Fatal(err)
	}
	got, st := lookup(t, d, npm("left-lib", "1.0.0"), npm("left-lib", "1.2.3"), npm("evil-lib", "1.0.0"), npm("unknown-lib", "9.9.9"),
		deps.Package{Ecosystem: "PyPI", Name: "requests", Version: "2.0.0", File: "requirements.txt"})
	if a := got[npm("left-lib", "1.0.0").Key()]; len(a) != 1 || a[0].FixFor("1.0.0") != "1.2.3" || a[0].Severity != "critical" {
		t.Errorf("flawed version: %+v", a)
	}
	if a := got[npm("left-lib", "1.2.3").Key()]; len(a) != 0 {
		t.Errorf("the fixed version was reported: %+v", a)
	}
	if a := got[npm("evil-lib", "1.0.0").Key()]; len(a) != 1 || !a[0].Malicious {
		t.Errorf("malicious package: %+v", a)
	}
	if st.Checked != 4 || st.Unchecked != 1 {
		t.Errorf("checked %d, unchecked %d; want 4 and 1", st.Checked, st.Unchecked)
	}
	notes := strings.Join(st.Notes, "\n")
	for _, want := range []string{"1 packages were NOT checked", "PyPI", "40 days old"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes do not say %q: %s", want, notes)
		}
	}
}

func TestREQ_ENT013_BadDownloadsAndBundlesNeverCountAsComplete(t *testing.T) {
	ctx := context.Background()
	whole := archive(t, flawed, malware)
	for name, body := range map[string][]byte{
		"cut off": whole[:len(whole)/2], "not an archive": []byte("<html>sign in</html>"), "empty": archive(t),
		"one damaged record": archive(t, flawed, `{"id": "GHSA-`),
	} {
		d := open(t)
		if _, err := d.Download(ctx, server(t, map[string][]byte{"npm/all.zip": body}, time.Now()), []string{"npm"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if cov, _ := d.Coverage(ctx); len(cov) != 0 {
			t.Errorf("%s: counted as complete: %+v", name, cov)
		}
	}

	d := open(t)
	if _, err := d.Download(ctx, server(t, map[string][]byte{"npm/all.zip": whole}, time.Now()), []string{"npm"}); err != nil {
		t.Fatal(err)
	}
	s, trusted := signer(t)
	_, others := signer(t)
	export := func() string {
		dir := filepath.Join(t.TempDir(), "bundle")
		if _, _, err := d.Export(ctx, dir, s); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	refused := func(name, dir string, keys []ed25519.PublicKey) {
		away := open(t)
		if _, _, _, err := away.Import(ctx, dir, keys); err == nil {
			t.Errorf("%s: imported", name)
		}
		cov, _ := away.Coverage(ctx)
		if n, _ := away.TI.Count(ctx); n != 0 || len(cov) != 0 {
			t.Errorf("%s: %d records and %d lists were stored", name, n, len(cov))
		}
	}
	refused("signed by somebody else", export(), others)
	longer := export()
	_ = os.WriteFile(filepath.Join(longer, CoverageFile), []byte(`[{"name":"npm","as_of":"2026-12-24T00:00:00Z","records":2},{"name":"PyPI","as_of":"2026-12-24T00:00:00Z","records":9}]`), 0o600)
	refused("a list of ecosystems that was changed", longer, trusted)

	// A bundle without complete lists says nothing about them, even if
	// somebody puts the file next to it.
	plain := open(t)
	dir := filepath.Join(t.TempDir(), "plain")
	if _, cov, err := plain.Export(ctx, dir, s); err != nil || cov != nil {
		t.Fatal(cov, err)
	}
	_ = os.WriteFile(filepath.Join(dir, CoverageFile), []byte(`[{"name":"npm","as_of":"2026-12-24T00:00:00Z","records":2}]`), 0o600)
	away := open(t)
	_, _, cov, _ := away.Import(ctx, dir, trusted)
	if have, _ := away.Coverage(ctx); len(cov) != 0 || len(have) != 0 {
		t.Errorf("an unsigned list was believed: %+v", have)
	}
}

func TestParseEcosystems(t *testing.T) {
	if got, err := ParseEcosystems([]string{"node", "pypi", "npm"}); err != nil || strings.Join(got, ",") != "npm,PyPI" {
		t.Errorf("%v %v", got, err)
	}
	if got, err := ParseEcosystems([]string{"all"}); err != nil || len(got) != 8 {
		t.Errorf("%v %v", got, err)
	}
	if _, err := ParseEcosystems([]string{"../etc"}); err == nil {
		t.Error("an unknown name was accepted")
	}
}
