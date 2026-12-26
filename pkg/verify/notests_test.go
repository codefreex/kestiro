// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/sandbox"
)

// A runner that found no test exits with 0 in most languages. That must
// never read as "the flaw did not show" or "the fix works".
func TestREQ_DET020_ARunWithoutTestsProvesNothing(t *testing.T) {
	for _, c := range []struct {
		cmd, out string
		none     bool
	}{
		{"dotnet test --filter X", "  Determining projects to restore...\n", true}, // not a test project
		{"dotnet test --filter X", "", true},
		{"dotnet test --filter X", "No test matches the given testcase filter `X` in /w/A.dll\nPassed!  - Failed:     0, Passed:     1, Skipped:     0, Total:     1", false},
		{"sh -c cd src && exec dotnet test", "Test summary: total: 4, failed: 0, succeeded: 4", false},
		{"go test -run X ./...", "testing: warning: no tests to run\nPASS\nok  \texample.com/a\t0.01s [no tests to run]", true},
		{"go test ./...", "?   \texample.com/a\t[no test files]\nok  \texample.com/b\t0.012s", false},
		{"go test ./...", "?   \texample.com/a\t[no test files]\nok  \texample.com/b\t(cached)\tcoverage: 81.0% of statements", false},
		{"go test ./...", "?   \texample.com/a\t[no test files]", true},
		{"python -m unittest", "\n------\nRan 0 tests in 0.000s\n\nOK", true},
		{"python -m unittest", "Ran 3 tests in 0.000s\n\nOK", false},
		{"python -m pytest", "3 passed in 0.02s", false},
		{"npx jest", "No tests found, exiting with code 0", true},
		{"npx vitest run", "\x1b[31mNo test files found, exiting with code 0\x1b[39m", true},
		{"npx mocha", "\n\n  0 passing (2ms)\n", true},
		{"npx mocha", "\n\n  10 passing (2ms)\n", false},
		{"node --test", "ℹ tests 0\nℹ pass 0", true},
		{"node --test", "# tests 20\n# pass 20", false},
		{"mvn -o test", "[INFO] No tests to run.\n[INFO] BUILD SUCCESS", true},
		{"mvn -o test", "[INFO] No tests to run.\n[INFO] Tests run: 12, Failures: 0", false}, // two modules
		{"./gradlew test", "> Task :test NO-SOURCE\nBUILD SUCCESSFUL", true},
		{"cargo test x", "running 0 tests\n\ntest result: ok. 0 passed; 0 failed", true},
		{"cargo test x", "running 0 tests\n\ntest result: ok. 0 passed; 0 failed\nrunning 1 test\ntest result: ok. 1 passed", false},
		{"vendor/bin/phpunit", "No tests executed!", true},
		{"vendor/bin/phpunit", "OK (4 tests, 9 assertions)", false},
		{"bundle exec rspec", "0 examples, 0 failures", true},
		{"bundle exec rspec", "31 examples, 0 failures", false},
		{"bundle exec rake test", "0 runs, 0 assertions, 0 failures", true},
		{"ctest", "No tests were found!!!", true},
		{"ctest", "100% tests passed, 0 tests failed out of 9", false},
		{"sh -c cc a.c -o a && ./a", "", false}, // a program of its own says nothing
	} {
		if got := NoTestsRan(strings.Fields(c.cmd), sandbox.Result{Stdout: []byte(c.out)}); got != c.none {
			t.Errorf("%s %q: %v, want %v", c.cmd, c.out, got, c.none)
		}
	}
	if NoTestsRan([]string{"go", "test"}, sandbox.Result{ExitCode: 1, Stdout: []byte("no tests to run")}) {
		t.Error("a failed run is a failure")
	}
	if (&TestRun{NoTests: true}).Clean() {
		t.Error("an empty run is clean")
	}
}
