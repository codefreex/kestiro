// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/findings"
)

// TestREQ_DET005_OwnFixOfAFlaw: the advice names a version that closes every
// flaw of the package, but one flaw is gone as soon as its own fix is in.
func TestREQ_DET005_OwnFixOfAFlaw(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &findings.Finding{}
	f.Kind, f.RuleID, f.Location.File, f.Location.Snippet = "deps", "GHSA-35jh-r3h4-6jhm", "package-lock.json", "lodash@4.17.15"
	f.Remediation = "Upgrade lodash to 4.18.0 or later, then regenerate package-lock.json. This flaw alone is fixed in 4.17.21, but that version still has other known flaws."
	df := Dependency(root, f)
	if df.Fixed != "4.17.21" || df.UpgradeTo != "4.18.0" || !df.Found || df.HasFlaw("4.17.21") || !df.HasFlaw("4.17.20") {
		t.Errorf("%+v", df)
	}
	f.Remediation = "Upgrade lodash to 4.18.0 or later, then regenerate package-lock.json."
	if df := Dependency(root, f); df.Fixed != "4.18.0" || df.UpgradeTo != "4.18.0" || !df.HasFlaw("4.17.21") {
		t.Errorf("%+v", df)
	}
}
