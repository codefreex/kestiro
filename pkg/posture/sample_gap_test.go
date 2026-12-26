// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"errors"
	"testing"
	"time"
)

// Regression: an account whose files could not be read counted as searched, so
// the page said that there was no sensitive data.
func TestREQ_EID009_AFailedSearchIsNotNothingFound(t *testing.T) {
	sn := newSnapshot(Account{Provider: GCP, Ref: "shop"}, time.Now())
	if sampleGap(nil) == "" || sampleGap(sn) == "" {
		t.Error("an account that was never searched counts as searched")
	}
	sn.done("data", "Samples of some stored files", errors.New("no permission"))
	if got := sampleGap(sn); got != "no permission" {
		t.Errorf("why: %q", got)
	}
	sn = newSnapshot(Account{Provider: GCP, Ref: "shop"}, time.Now())
	sn.done("data", "Samples of some stored files", nil)
	if got := sampleGap(sn); got != "" {
		t.Errorf("a complete search: %q", got)
	}
}

func TestIssue_ContextRaisesThePriority(t *testing.T) {
	sn := newSnapshot(Account{Provider: GCP, Ref: "shop"}, time.Now())
	sn.Data = []DataHit{{Resource: "gs://a"}}
	if c := contextOf(sn, Issue{Check: "storage-public", On: "gs://a"}); !c.InternetExposed || !c.HandlesMoneyOrPII {
		t.Errorf("open storage with personal data: %+v", c)
	}
	if c := contextOf(sn, Issue{Check: "storage-no-log", On: "gs://b"}); c.InternetExposed || c.HandlesMoneyOrPII {
		t.Errorf("storage without a log: %+v", c)
	}
	for name := range fromOutside {
		if _, ok := checks[name]; !ok {
			t.Errorf("there is no check %s", name)
		}
	}
}
