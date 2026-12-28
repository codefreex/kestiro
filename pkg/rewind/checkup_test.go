// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// UIP-011: Kestiro knows of every database and store whether its changes are
// recorded now, and why not. A place that was just checked is not asked
// again, and a missing database file is never created by asking.
func TestREQ_UIP011_CheckupSaysWhetherChangesAreRecorded(t *testing.T) {
	l := newLocal(t)
	ctx := context.Background()
	if cs, err := l.Checkups(ctx, 0); err != nil || len(cs) != 0 {
		t.Fatalf("nothing set up: %+v %v", cs, err)
	}
	dir := t.TempDir()
	path, gone := filepath.Join(dir, "shop.db"), filepath.Join(dir, "gone.db")
	tg, err := Open(ctx, SQLite, newFile(t, path), "shop")
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	x := &h{t: t, ctx: ctx, tg: tg}
	x.schema()
	for _, s := range []Source{{Name: "shop", Engine: SQLite, DSN: path}, {Name: "gone", Engine: SQLite, DSN: gone},
		{Name: "away", Engine: Postgres, DSN: "postgres://u:hidden-pw@127.0.0.1:1/x?connect_timeout=1"}} {
		if err := l.SaveSource(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.SaveStore(ctx, StoreSource{Name: "webshop", Kind: StoreWooCommerce, URL: "https://shop.example", Key: "k", Secret: "s"}); err != nil {
		t.Fatal(err)
	}
	if n, err := Places(ctx, l.db); err != nil || n != 4 {
		t.Fatalf("%d places, %v", n, err)
	}
	check := func(fresh time.Duration) map[string]Checkup {
		t.Helper()
		cs, err := l.Checkups(ctx, fresh)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]Checkup{}
		for _, c := range cs {
			if c.Recording != (c.Problem == "") {
				t.Errorf("%s: recording %v, problem %q", c.Name, c.Recording, c.Problem)
			}
			if strings.Contains(c.Problem, "hidden-pw") {
				t.Errorf("the password is in %q", c.Problem)
			}
			out[c.Name] = c
		}
		return out
	}
	for name, c := range check(0) {
		if c.Recording {
			t.Errorf("%s counts as recording: %+v", name, c)
		}
	}
	if _, err := os.Stat(gone); err == nil {
		t.Error("checking a missing database created it")
	}

	x.capture(nil)
	if c := check(time.Hour)["shop"]; c.Recording {
		t.Error("asked again although the check is fresh")
	}
	if c := check(0)["shop"]; !c.Recording {
		t.Errorf("shop records: %+v", c)
	}
	// Somebody removes the triggers.
	if x.scalar(`SELECT count(*) FROM sqlite_master WHERE type = 'trigger'`) == 0 {
		t.Fatal("no triggers")
	}
	for x.scalar(`SELECT count(*) FROM sqlite_master WHERE type = 'trigger'`) > 0 {
		x.exec(`DROP TRIGGER "` + x.text(`SELECT name FROM sqlite_master WHERE type = 'trigger' LIMIT 1`) + `"`)
	}
	if c := check(0)["shop"]; c.Recording {
		t.Error("counts as recording without its triggers")
	}

	// A store counts once a complete snapshot was taken, for two days.
	if err := l.SaveCheckup(ctx, Checkup{Kind: CleanupStore, Name: "webshop", CheckedAt: time.Now(), Recording: true}); err != nil {
		t.Fatal(err)
	}
	if c := check(0)["webshop"]; !c.Recording {
		t.Errorf("store: %+v", c)
	}
	if err := l.SaveCheckup(ctx, Checkup{Kind: CleanupStore, Name: "webshop", CheckedAt: time.Now().Add(-49 * time.Hour), Recording: true}); err != nil {
		t.Fatal(err)
	}
	if c := check(0)["webshop"]; c.Recording {
		t.Error("a store nobody looked at for two days counts as recording")
	}
}
