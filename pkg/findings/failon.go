// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// FailOn says which findings end a scan with exit code 1 (--fail-on), and
// how many at the same severity did not and why.
type FailOn struct {
	Severity core.Severity `json:"severity"`
	// Unconfirmed is set when every open finding counts (--fail-on-unconfirmed).
	Unconfirmed bool `json:"unconfirmed"`
	Counted     int  `json:"counted"`
	NotCounted  int  `json:"not_counted"`
	// Why explains NotCounted in one sentence; empty when it is zero.
	Why string `json:"why,omitempty"`
	// NotRun says which checks could not run. The result is then not a clean
	// pass, whatever the numbers are.
	NotRun []string `json:"not_run,omitempty"`
}

// CheckFailOn applies the rule to the findings of a scan. Of the open ones at
// or above sev, those count that are Likely or Confirmed, and those where
// untrusted input was followed to the line. What a person dismissed or
// accepted, what was fixed and what was not reproduced is not open.
func CheckFailOn(fs []Finding, sev core.Severity, unconfirmed bool) FailOn {
	r := FailOn{Severity: sev, Unconfirmed: unconfirmed}
	for i := range fs {
		f := &fs[i]
		if !ActiveStatus(f.Status) || f.Severity.Rank() < sev.Rank() {
			continue
		}
		if unconfirmed || f.Traced || f.Label == core.LabelLikely || f.Label == core.LabelVerified {
			r.Counted++
		} else {
			r.NotCounted++
		}
	}
	if r.NotCounted > 0 {
		n, are := fmt.Sprintf("%d open findings", r.NotCounted), "they are"
		if r.NotCounted == 1 {
			n, are = "1 open finding", "it is"
		}
		r.Why = fmt.Sprintf("%s at or above %s did not count for --fail-on: %s Unconfirmed, and Kestiro did not follow untrusted input to the line. Add --fail-on-unconfirmed to count such findings too.",
			n, strings.ToLower(SeverityWord(sev)), are)
	}
	return r
}
