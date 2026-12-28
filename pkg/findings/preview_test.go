// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestPreviewShowsDecisionsAndSavesNothing(t *testing.T) {
	f := newFixture(t)
	line := "\t" + patSnippet + "\n"
	writeFile(t, f.root, "src/a.go", "package a\n"+line)
	ids := f.ingest(t, f.proj.ID, patInput("src/a.go", 2, patSnippet))
	if _, err := f.st.UpdateStatus(f.ctx, f.proj.ID, ids[0], StatusChange{To: core.StatusAccepted, Reason: "internal tool", Approver: "ana",
		ExpiresAt: f.st.Now().Add(24 * time.Hour), Actor: "ana"}); err != nil {
		t.Fatal(err)
	}
	count := func() (n, seq int) {
		mustNoErr(t, f.st.db.QueryRowContext(f.ctx, `SELECT (SELECT COUNT(*) FROM findings)+(SELECT COUNT(*) FROM finding_events)+(SELECT COUNT(*) FROM projects), (SELECT next_seq FROM projects WHERE id=?)`, f.proj.ID).Scan(&n, &seq))
		return
	}
	n, seq := count()

	// The line moved in the editor and another one was added; neither is saved.
	text := "package a\n\n// new\n" + line + "x := run(q)\n"
	other := patInput("src/a.go", 5, "x := run(q)")
	other.RuleID, other.CWE = "code/exec", "CWE-78"
	got, err := f.st.Preview(f.ctx, f.root, map[string]string{"src/a.go": text}, []Input{patInput("src/a.go", 4, patSnippet), other})
	mustNoErr(t, err)
	if len(got) != 2 || got[0].ID != ids[0] || got[0].Status != core.StatusAccepted || got[0].Location.StartLine != 4 || got[1].Status != core.StatusOpen {
		t.Fatalf("preview %+v", got)
	}
	// A folder that was never scanned.
	fresh, err := f.st.Preview(f.ctx, t.TempDir(), nil, []Input{patInput("src/a.go", 4, patSnippet)})
	mustNoErr(t, err)
	if len(fresh) != 1 || fresh[0].Status != core.StatusOpen {
		t.Fatalf("new project %+v", fresh)
	}
	if n2, seq2 := count(); n2 != n || seq2 != seq {
		t.Fatalf("the preview saved something: %d rows, then %d", n, n2)
	}
	if kept := mustGet(t, f, ids[0]); kept.Location.StartLine != 2 {
		t.Fatalf("the stored finding moved to line %d", kept.Location.StartLine)
	}
}
