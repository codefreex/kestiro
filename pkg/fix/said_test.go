// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestREQ_FIX005_WhatTheReviewerSaysHoldsNoSecrets: the texts of a review are
// stored, shown in the console and written into the pull request.
func TestREQ_FIX005_WhatTheReviewerSaysHoldsNoSecrets(t *testing.T) {
	key := "ghp_" + strings.Repeat("a1B2", 9)
	in, _ := json.Marshal(map[string]any{"score": 0.4, "verdict": "reject", "correctness": "uses " + key, "security": "leaks " + key, "side_effects": key, "stops_working": []string{"The key " + key + " is refused."},
		"objection": "Remove " + key, "notes": key})
	rv, err := readReview(string(in))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(rv)
	if strings.Contains(string(out), key) || !strings.Contains(rv.Reason(), "Remove ") || len(rv.StopsWorking) != 1 {
		t.Fatalf("%s", out)
	}
}

// TestPythonTestNames: Python 3.11 and later print the whole name in brackets.
func TestPythonTestNames(t *testing.T) {
	got := readCases("test_a (tests.test_shop.ShopTest) ... ok\ntest_b (tests.test_shop.ShopTest.test_b) ... FAIL\n")
	if len(got) != 2 || got[0].Name != "tests.test_shop.ShopTest.test_a" || got[1].Name != "tests.test_shop.ShopTest.test_b" || got[1].Status != CaseFailed {
		t.Fatalf("%+v", got)
	}
}

// A candidate that was discarded before its tests did not fail them.
func TestATestThatDidNotRunDidNotFail(t *testing.T) {
	for want, c := range map[string]*Candidate{
		"not run": {},
		"fail":    {TestLog: "1 failed"},
		"pass":    {TestsPassed: true, TestLog: "3 passed"},
	} {
		if got := testsText(&Result{}, c); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if got := testsText(&Result{NoTests: true}, &Candidate{TestsPassed: true}); got != "none" {
		t.Errorf("a project without tests: %q", got)
	}
}
