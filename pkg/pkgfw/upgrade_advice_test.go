// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_DET005_WatchAdviceFixesEveryFlawOfThePackage: the watch keeps two
// flaws of lodash apart, and its advice closes both.
func TestREQ_DET005_WatchAdviceFixesEveryFlawOfThePackage(t *testing.T) {
	db := NewDB()
	for _, r := range []string{
		`{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"summary":"Command Injection in lodash","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`,
		`{"id":"GHSA-r5fr-rjxr-66jc","aliases":["CVE-2026-4800"],"summary":"Code injection through _.template","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"4.18.0"}]}]}],"references":[{"type":"WEB","url":"https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}]}`,
	} {
		list, err := ParseOSV([]byte(r))
		if err != nil {
			t.Fatal(err)
		}
		db.Add(list[0])
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.15"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sdb, err := store.Open(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer sdb.Close()
	fs := findings.New(sdb, findings.Options{})
	p, err := fs.EnsureProject(t.Context(), root, "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Watcher{Findings: fs, ProjectID: p.ID, Root: root, DB: db}).Run(t.Context())
	if err != nil || res.Ingest.Created != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	list, err := fs.List(t.Context(), findings.Filter{ProjectID: p.ID})
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	for _, f := range list {
		if !strings.Contains(f.Remediation, "Upgrade lodash to 4.18.0 or later.") || strings.Contains(f.Remediation, "This flaw alone is fixed in 4.17.21,") != (f.RuleID == "GHSA-35jh-r3h4-6jhm") {
			t.Errorf("%s: %s", f.RuleID, f.Remediation)
		}
	}
}
