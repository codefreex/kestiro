// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/internal/testdb"
	"github.com/codefreex/kestiro/pkg/core"
)

// REC-015: old history goes away while a long-running command runs, and on
// request; the command says when.
func TestREQ_REC015_CleanupCLI(t *testing.T) {
	path, db := rcvSetupDB(t)
	if _, errOut, code := grdRun(t, "recover", "watch"); code != core.ExitUsage || !strings.Contains(errOut, "nothing is recorded yet") {
		t.Fatalf("watch with nothing to do: %d %s", code, errOut)
	}
	if out, _, code := grdRun(t, "recover", "cleanup", "--status"); code != 0 || !strings.Contains(out, "has not been removed yet") {
		t.Fatalf("status before: %d %s", code, out)
	}
	if out, errOut, code := grdRun(t, "recover", "capture", "--sqlite", path, "--name", "shop", "--keep", "14d"); code != 0 {
		t.Fatalf("capture: %d %s %s", code, out, errOut)
	}
	age := func(n int) {
		t.Helper()
		rcvAgentWrite(t, db, "ses_old", `UPDATE orders SET total_cents = total_cents + 1`)
		if _, err := db.Exec(`UPDATE kestiro_changes SET committed_at = ? WHERE id IN (SELECT id FROM kestiro_changes ORDER BY id DESC LIMIT ?)`,
			time.Now().Add(-15*24*time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"), n); err != nil {
			t.Fatal(err)
		}
	}
	age(3)
	rcvAgentWrite(t, db, "ses_new", `UPDATE orders SET status = 'x' WHERE id = 1`)
	out, errOut, code := grdRun(t, "recover", "cleanup")
	if code != 0 || !strings.Contains(out, "shop: history is kept for 14 days; removed 3 old records") {
		t.Fatalf("cleanup: %d %s %s", code, out, errOut)
	}
	rcvCheckWords(t, out)
	if n := rcvScalar(t, db, `SELECT COUNT(*) FROM kestiro_changes`); n != 1 {
		t.Fatalf("%d records left, want the new one", n)
	}
	if out, _, code := grdRun(t, "recover", "cleanup", "--status"); code != 0 || !strings.Contains(out, "last cleaned") || !strings.Contains(out, "next after") {
		t.Fatalf("status: %d %s", code, out)
	}

	// The next turn comes by itself while Kestiro runs.
	age(3)
	if res, err := db.Exec(`UPDATE kestiro_settings SET value = '2020-01-01T00:00:00Z' WHERE key = 'last_purge'`); err != nil {
		t.Fatal(err)
	} else if n, _ := res.RowsAffected(); n != 1 {
		t.Fatal("the database does not say when it was last cleaned")
	}
	w := rcvStart(t, "recover", "watch")
	w.waitFor(t, `Looking after the change history of shop`)
	for until := time.Now().Add(30 * time.Second); rcvScalar(t, db, `SELECT COUNT(*) FROM kestiro_changes`) != 1; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("old history is still there: %s", w.text())
		}
	}
	w.end(t)
}

// REC-001: PostgreSQL recorded from its own log, from the command line.
func TestREQ_REC001_CaptureFromTheLogCLI(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	url := testdb.NewPostgres(t)
	t.Cleanup(testdb.Stop)
	old := rcvInteractive
	rcvInteractive = func() bool { return true }
	t.Cleanup(func() { rcvInteractive = old })
	typePassphrase(t)
	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	do := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	do(`CREATE TABLE orders(id int PRIMARY KEY, total int, note text)`)
	do(`INSERT INTO orders SELECT g, g * 10, '' FROM generate_series(1, 20) g`)
	if _, errOut, code := grdRun(t, "recover", "capture", "--postgres", url, "--name", "shop", "--method", "binlog"); code != core.ExitUsage || !strings.Contains(errOut, "--method") {
		t.Fatalf("an unknown method: %d %s", code, errOut)
	}
	out, errOut, code := grdRun(t, "recover", "capture", "--postgres", url, "--name", "shop", "--method", "log")
	if code != 0 || !strings.Contains(out, "How changes are recorded") {
		t.Fatalf("capture: %d %s %s", code, out, errOut)
	}
	rcvCheckWords(t, out)
	do(`BEGIN; SELECT kestiro_tag('ses_log'); UPDATE orders SET total = 0; DELETE FROM orders WHERE id > 15; COMMIT`)
	do(`UPDATE orders SET note = 'a person' WHERE id = 3`)
	out, _, code = grdRun(t, "recover", "sessions")
	if code != 0 || !strings.Contains(out, "ses_log") || !strings.Contains(out, "25 changes (0 added, 20 changed, 5 deleted)") {
		t.Fatalf("sessions: %d %s", code, out)
	}
	out, errOut, code = grdRun(t, "--yes", "recover", "apply", "ses_log", "--approve")
	if code != 0 || !strings.Contains(out, "Applied and checked") {
		t.Fatalf("apply: %d %s %s", code, out, errOut)
	}
	if n := rcvScalar(t, db, `SELECT count(*) FROM orders WHERE total = id * 10 AND note = CASE id WHEN 3 THEN 'a person' ELSE '' END`); n != 20 {
		t.Fatalf("%d rows are right, want 20", n)
	}
	if out, errOut, code := grdRun(t, "recover", "capture", "--postgres", url, "--name", "shop", "--method", "triggers"); code != 0 {
		t.Fatalf("back to triggers: %d %s %s", code, out, errOut)
	}
}
