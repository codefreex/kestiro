// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"encoding/json"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_MON010_SeverityComesFromTheAdvisory: an advisory without a word for
// its severity is rated by its score, so a watcher does not call it medium
// when a scan calls it critical.
func TestREQ_MON010_SeverityComesFromTheAdvisory(t *testing.T) {
	for doc, want := range map[string]core.Severity{
		`{"id":"A","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`:                                         core.SevCritical,
		`{"id":"A","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]}`:                                         core.SevHigh,
		`{"id":"A","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}]}`:                                         core.SevLow,
		`{"id":"A","database_specific":{"severity":"HIGH"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`: core.SevHigh,
		`{"id":"A"}`:     core.SevMedium,
		`{"id":"MAL-1"}`: core.SevCritical,
	} {
		var o OSV
		if err := json.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		if got := severityOf(&o); got != want {
			t.Errorf("%s: %s, want %s", doc, got, want)
		}
	}
}
