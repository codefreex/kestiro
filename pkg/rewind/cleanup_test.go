// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func newLocal(t *testing.T) *Local {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l, err := OpenLocal(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// REC-015: old history goes on its own while Kestiro runs, without anybody
// running a command, also when several parts of Kestiro run side by side.
// Databases that cannot be reached do not stop the others.
func TestREQ_REC015_CleanUpRunsOnSchedule(t *testing.T) {
	l := newLocal(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	path := filepath.Join(t.TempDir(), "shop.db")
	tg, err := Open(ctx, SQLite, newFile(t, path), "shop")
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	x := &h{t: t, ctx: ctx, tg: tg}
	x.schema()
	x.seed(2, 4, 0)
	x.capture(&Settings{Retention: 24 * time.Hour})
	x.agent("ses_old", st(`UPDATE orders SET status = 'old' WHERE id = 1`))
	x.agent("ses_new", st(`UPDATE orders SET status = 'new' WHERE id = 2`))
	x.exec(`UPDATE kestiro_changes SET committed_at = ? WHERE session_id = 'ses_old'`, tg.d.timeArg(time.Now().Add(-25*time.Hour)))
	for _, s := range []Source{{Name: "shop", Engine: SQLite, DSN: path}, {Name: "away", Engine: Postgres, DSN: "postgres://u:hidden-pw@127.0.0.1:1/x?connect_timeout=1"}} {
		if err := l.SaveSource(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.SaveStore(ctx, StoreSource{Name: "webshop", Kind: StoreWooCommerce, URL: "https://shop.example", Key: "k", Secret: "s", RetentionDays: 1}); err != nil {
		t.Fatal(err)
	}
	c, err := l.StoreCapture(ctx, "webshop")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.RecordAgentWrite(ctx, "ses_s", ObjectProducts, "1", Row{"price": "1"}, Row{"price": "2"}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := l.db.ExecContext(ctx, `UPDATE rewind_store_changes SET committed_at = ?`, time.Now().Add(-25*time.Hour).UTC().Format(timeFormat)); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var said []string
	j := func() *Janitor {
		return &Janitor{Local: l, Look: 20 * time.Millisecond, OnErr: func(name string, err error) {
			mu.Lock()
			defer mu.Unlock()
			said = append(said, fmt.Sprint(name, ": ", err))
		}}
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); j().Run(ctx) }()
	}
	deadline := time.Now().Add(20 * time.Second)
	count := func(q string) (n int) {
		if err := l.db.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for x.scalar(`SELECT COUNT(*) FROM kestiro_changes WHERE session_id = 'ses_old'`) > 0 || count(`SELECT COUNT(*) FROM rewind_store_changes`) > 0 ||
		count(`SELECT COUNT(*) FROM rewind_cleanups WHERE problem <> ''`) == 0 || count(`SELECT COUNT(*) FROM rewind_cleanups WHERE cleaned_at IS NOT NULL`) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("old history is still there; %v", said)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if x.scalar(`SELECT COUNT(*) FROM kestiro_changes WHERE session_id = 'ses_new'`) != 1 {
		t.Fatal("recent history was removed")
	}
	state, err := l.Cleanups(ctx)
	if err != nil || len(state) != 3 {
		t.Fatalf("%+v %v", state, err)
	}
	for _, s := range state {
		switch s.Name {
		case "away":
			if s.Problem == "" || strings.Contains(s.Problem, "hidden-pw") || s.CleanedAt != nil {
				t.Fatalf("%+v", s)
			}
		default:
			if s.Problem != "" || s.CleanedAt == nil || !s.NextAt.After(time.Now()) || s.Removed == 0 || s.Keep != 24*time.Hour {
				t.Fatalf("%+v", s)
			}
		}
	}
	// A database added while Kestiro runs is looked after too.
	path2 := filepath.Join(t.TempDir(), "two.db")
	tg2, err := Open(ctx, SQLite, newFile(t, path2), "two")
	if err != nil {
		t.Fatal(err)
	}
	defer tg2.Close()
	y := &h{t: t, ctx: ctx, tg: tg2}
	y.schema()
	y.capture(nil)
	if err := l.SaveSource(ctx, Source{Name: "two", Engine: SQLite, DSN: path2}); err != nil {
		t.Fatal(err)
	}
	for count(`SELECT COUNT(*) FROM rewind_cleanups WHERE name = 'two' AND cleaned_at IS NOT NULL`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("a new database is not looked after")
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(said) == 0 || !strings.Contains(strings.Join(said, "\n"), "away") {
		t.Fatalf("problems reported: %v", said)
	}
}

// REC-015: a clean-up works in small steps, also removes the values kept in
// old plans, and forgets old notes about missed changes.
func TestREQ_REC015_CleanUpInSteps(t *testing.T) {
	was := purgeRows
	purgeRows = 7
	defer func() { purgeRows = was }()
	eachEngine(t, func(t *testing.T, x *h) {
		now := time.Now()
		x.tg.SetClock(func() time.Time { return now })
		x.schema()
		x.seed(2, 40, 0)
		x.capture(nil)
		x.agent("ses_a", st(`UPDATE orders SET note = 'secret-note'`))
		_, rec := x.apply([]string{"ses_a"}, nil)
		if err := setSetting(x.ctx, x.tg.d, x.tg.DB, "gap:orders", now.UTC().Format(timeFormat)+"|"+now.UTC().Format(timeFormat)); err != nil {
			t.Fatal(err)
		}
		now = now.Add(31 * 24 * time.Hour)
		rep, err := x.tg.Purge(x.ctx)
		if err != nil || rep.Changes != 80 || rep.UndoSnapshots != 40 {
			t.Fatalf("%+v %v", rep, err)
		}
		if n := x.scalar(`SELECT COUNT(*) FROM kestiro_recoveries WHERE plan LIKE '%secret-note%'`); n != 0 {
			t.Fatal("the old plan still holds the values")
		}
		if v, _ := getSetting(x.ctx, x.tg.d, x.tg.DB, "gap:orders"); v != "" {
			t.Fatal("the note about missed changes is still there")
		}
		if _, err := x.tg.VerifyRecovery(x.ctx, rec.ID); !errors.Is(err, ErrUndoWindowOver) {
			t.Fatalf("verify: %v", err)
		}
		if list, err := x.tg.Recoveries(x.ctx); err != nil || len(list) != 1 || list[0].Status != StatusVerified {
			t.Fatalf("the recovery itself is off the record: %+v %v", list, err)
		}
	})
}

// GAP-078: a session that only changed the structure of tables is listed.
func TestREQ_GAP078_SchemaOnlySessionsAreListed(t *testing.T) {
	x := newPostgres(t, "shop")
	x.schema()
	x.capture(&Settings{Hold: HoldOff})
	x.agent("ses_only", st(`DROP TABLE notes`))
	list, err := x.tg.Sessions(x.ctx, time.Time{})
	if err != nil || len(list) != 1 || list[0].SessionID != "ses_only" || list[0].Schema != 1 || list[0].Actor != ActorAgent || list[0].Changes != 0 {
		t.Fatalf("%+v %v", list, err)
	}
}
