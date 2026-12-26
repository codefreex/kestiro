// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
)

func TestTestFilesAreKnown(t *testing.T) {
	for _, f := range []string{"greet_test.go", "tests/test_orders.py", "shop/tests.py", "test_shop.py", "conftest.py", "src/app.test.tsx", "src/app.spec.ts", "src/__tests__/app.js",
		"src/__snapshots__/app.snap", "spec/models/user_spec.rb", "src/test/java/com/acme/Orders.java", "OrdersTest.java", "OrdersIT.java", "Shop.Tests.cs", "UserTest.php", "src/jvmTest/kotlin/A.kt",
		"tests/data/names.json", "crates/a/tests/it.rs"} {
		if !isTest(f) {
			t.Errorf("%s is a test", f)
		}
	}
	for _, f := range []string{"greet.go", "shop/db.py", "src/latest.cs", "src/Latest.java", "Contest.kt", "src/testimony.py", "contest/run.go", "src/attest/key.go", "web/spec/openapi.yaml", "AUDIT.java"} {
		if isTest(f) {
			t.Errorf("%s is no test", f)
		}
	}
}

func TestWhenATestMayChange(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"a_test.go", "tests/keys.py"} {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code := string(scan.KindCode)
	for _, c := range []struct{ name, at, kind, edit, want string }{
		{"a test of the project", "a.go", code, "a_test.go", "a_test.go"},
		{"a new test", "a.go", code, "b_test.go", ""},
		{"no test", "a.go", code, "a.go", ""},
		{"the flaw is in the tests", "tests/keys.py", code, "tests/keys.py", ""},
		{"a leaked secret", "a.go", string(scan.KindSecrets), "tests/keys.py", ""},
	} {
		if got := changesTests(dir, core.Location{File: c.at}, c.kind, []Edit{{Path: c.edit, Search: "x", Replace: "y"}}); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
