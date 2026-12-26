// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import "testing"

// Regression test from the review: SQLite row images hold blobs as text
// with a marker. Text that happened to start with that marker was written
// back as a blob by a recovery, changing the customer's data.
func TestSQLiteTextLikeBlobMarkerRestoredAsText(t *testing.T) {
	x := newSQLite(t, "marker")
	x.exec(`CREATE TABLE files(id INTEGER PRIMARY KEY, label TEXT, data BLOB)`)
	x.exec(`INSERT INTO files(id, label, data) VALUES (1, 'kst:blob:00ff', x'00ff'), (2, 'kst:text:plain', NULL), (3, 'plain', x'')`)
	x.capture(nil)
	x.agent("ses_m",
		st(`UPDATE files SET label = 'changed', data = x'01' WHERE id = 1`),
		st(`DELETE FROM files WHERE id = 2`),
		st(`UPDATE files SET label = 'kst:blob:abcd' WHERE id = 3`))
	p, _ := x.apply([]string{"ses_m"}, nil)
	if p.Summary.Restore != 2 || p.Summary.Reinserts != 1 {
		t.Fatalf("summary = %+v", p.Summary)
	}
	for _, c := range []struct {
		id         int
		label, typ string
		hexData    string
	}{
		{1, "kst:blob:00ff", "text", "00FF"},
		{2, "kst:text:plain", "text", ""},
		{3, "plain", "text", ""},
	} {
		if got := x.text(`SELECT label FROM files WHERE id = ?`, c.id); got != c.label {
			t.Fatalf("row %d label = %q, want %q", c.id, got, c.label)
		}
		if got := x.text(`SELECT typeof(label) FROM files WHERE id = ?`, c.id); got != c.typ {
			t.Fatalf("row %d label is stored as %s, want %s", c.id, got, c.typ)
		}
		if got := x.text(`SELECT hex(data) FROM files WHERE id = ?`, c.id); got != c.hexData {
			t.Fatalf("row %d data = %s, want %s", c.id, got, c.hexData)
		}
	}
	if got := x.text(`SELECT typeof(data) FROM files WHERE id = 1`); got != "blob" {
		t.Fatalf("row 1 data is stored as %s, want blob", got)
	}
}
