// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify"
)

var (
	testFolder = regexp.MustCompile(`^(?:tests?|__tests__|__snapshots__|testdata|[a-zA-Z]*[a-z]Test)$`)
	testName   = regexp.MustCompile(`(?i)^(?:test_.*\.py|tests?\.py|conftest\.py|.*_test\.(?:go|py|rb|c|cc|cpp|rs|exs?)|.*_spec\.rb|.*_unittest\.cc|.*\.(?:test|spec|cy)\.[a-z0-9]+|.*\.snap)$`)
	testClass  = regexp.MustCompile(`^(?:.*[a-z0-9_.-])?(?:Tests?|IT|Spec)\.(?:java|kt|cs|php|scala|groovy|swift)$`)
)

// isTest reports whether a file belongs to the tests of a project.
func isTest(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, dir := range parts[:len(parts)-1] {
		if testFolder.MatchString(dir) {
			return true
		}
	}
	name := path.Base(rel)
	return testName.MatchString(name) || testClass.MatchString(name)
}

// changesTests names a test of the project that the edits change or delete.
// The tests say whether a fix breaks something (FIX-004), so a fix has to pass
// them as they are: with its own version of them it would always pass. New
// tests are welcome. A flaw that is in the tests themselves is repaired there,
// and a leaked secret has to go from every file.
func changesTests(dir string, at core.Location, kind string, edits []Edit) string {
	if scan.Kind(kind) == scan.KindSecrets || isTest(filepath.ToSlash(at.File)) {
		return ""
	}
	for _, e := range edits {
		p, err := verify.SafeRel(e.Path)
		if err != nil || !isTest(p) {
			continue // ApplyEdits says what is wrong with a path
		}
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(p))); err == nil {
			return p
		}
	}
	return ""
}
