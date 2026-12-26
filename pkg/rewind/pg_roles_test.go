// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"strings"
	"testing"
)

// REC-001: changes are recorded for an application login that has no rights
// on Kestiro's tables, uses another search path and prints values its own
// way, and the recovery sees no differences that are not there.
func TestREQ_REC001_LimitedLoginIsRecorded(t *testing.T) {
	x := newPostgres(t, "shop")
	x.exec(`DO $$ BEGIN CREATE ROLE kst_app; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$`)
	x.exec(`CREATE SCHEMA app`)
	x.exec(`CREATE TABLE app.t(id INTEGER PRIMARY KEY, f DOUBLE PRECISION, at TIMESTAMPTZ, raw BYTEA, span INTERVAL)`)
	x.exec(`INSERT INTO app.t SELECT i, i / 3.0, '2026-03-01 10:00+00', '\x00ff', '1 day 2 hours' FROM generate_series(1, 5) i`)
	x.exec(`GRANT USAGE ON SCHEMA app TO kst_app`)
	x.exec(`GRANT SELECT, INSERT, UPDATE, DELETE ON app.t TO kst_app`)
	x.capture(nil)
	before := x.text(`SELECT string_agg(r::text, ' ' ORDER BY id) FROM app.t r`)
	as := func(session string, stmts ...string) error {
		conn, err := x.tg.DB.Conn(x.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer conn.ExecContext(x.ctx, `RESET ALL; RESET SESSION AUTHORIZATION`)
		all := append([]string{`SET SESSION AUTHORIZATION kst_app`, `SET search_path = app`, `SET timezone = 'Asia/Kolkata'`, `SET extra_float_digits = 0`,
			`SET bytea_output = 'escape'`, `SET intervalstyle = 'iso_8601'`, `BEGIN`}, stmts...)
		if session != "" {
			all = append(all[:7:7], append([]string{`SELECT set_config('kestiro.session_id', '` + session + `', true)`}, stmts...)...)
		}
		for _, s := range append(all, `COMMIT`) {
			if _, err := conn.ExecContext(x.ctx, s); err != nil {
				conn.ExecContext(x.ctx, `ROLLBACK`)
				return err
			}
		}
		return nil
	}
	if err := as("ses_app", `UPDATE t SET f = 0, raw = NULL, span = NULL WHERE id < 4`, `DELETE FROM t WHERE id = 4`); err != nil {
		t.Fatal(err)
	}
	if err := as("", `UPDATE t SET f = 2.5 WHERE id = 5`); err != nil {
		t.Fatal(err)
	}
	p, _ := x.apply([]string{"ses_app"}, nil)
	for _, s := range p.Steps {
		if len(s.Flags) > 0 {
			t.Fatalf("%s has flags %v", s.Ref, s.Flags)
		}
	}
	x.exec(`UPDATE app.t SET f = 5 / 3.0 WHERE id = 5`)
	if got := x.text(`SELECT string_agg(r::text, ' ' ORDER BY id) FROM app.t r`); got != before {
		t.Fatalf("got  %s\nwant %s", got, before)
	}
	// Calling itself Kestiro does not get an application past the hold.
	err := as("ses_evil", `SELECT set_config('kestiro.actor', 'system', true)`, `TRUNCATE t`)
	if err == nil {
		t.Fatal("an application login truncated a table by claiming to be Kestiro")
	}
	x.exec(`GRANT TRUNCATE ON app.t TO kst_app`)
	if _, held := HeldCode(as("ses_evil", `SELECT set_config('kestiro.actor', 'system', true)`, `TRUNCATE t`)); !held {
		t.Fatal("a claimed system actor was not held")
	}
	if err := as("", `SELECT count(*) FROM public.kestiro_changes`); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("an application login can read the change history: %v", err)
	}
}

// REC-004: the customer's own triggers do not run again during a recovery,
// so side effects are undone once, not twice.
func TestREQ_REC004_CustomerTriggersAreNotRepeated(t *testing.T) {
	x := newPostgres(t, "shop")
	for _, s := range []string{
		`CREATE TABLE stock(id INTEGER PRIMARY KEY, left_over INTEGER NOT NULL)`,
		`CREATE TABLE lines(id INTEGER PRIMARY KEY, stock_id INTEGER REFERENCES stock(id), qty INTEGER, changed_at TIMESTAMPTZ)`,
		`CREATE FUNCTION move() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			UPDATE stock SET left_over = left_over + COALESCE(OLD.qty, 0) - COALESCE(NEW.qty, 0) WHERE id = COALESCE(NEW.stock_id, OLD.stock_id);
			IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; NEW.changed_at := clock_timestamp(); RETURN NEW; END $$`,
		`INSERT INTO stock VALUES (1, 100)`,
		`INSERT INTO lines SELECT i, 1, 2, '2026-01-01' FROM generate_series(1, 5) i`,
		`CREATE TRIGGER lines_move BEFORE INSERT OR UPDATE OR DELETE ON lines FOR EACH ROW EXECUTE FUNCTION move()`,
	} {
		x.exec(s)
	}
	x.capture(nil)
	before := x.state("stock", "lines")
	x.agent("ses_1", st(`UPDATE lines SET qty = 10 WHERE id = 1`), st(`DELETE FROM lines WHERE id = 2`), st(`INSERT INTO lines(id, stock_id, qty) VALUES (9, 1, 5)`))
	damaged := x.state("stock", "lines")
	p, rec := x.apply([]string{"ses_1"}, nil)
	x.same("the data", x.state("stock", "lines"), before)
	if !strings.Contains(strings.Join(p.Warnings, " "), "lines_move") {
		t.Fatalf("warnings = %v", p.Warnings)
	}
	if _, err := x.tg.Undo(x.ctx, rec.ID, UndoOptions{ApprovedBy: "owner"}); err != nil {
		t.Fatal(err)
	}
	x.same("the data after undo", x.state("stock", "lines"), damaged)
	// The trigger works again afterwards.
	left := x.scalar(`SELECT left_over FROM stock`)
	x.exec(`UPDATE lines SET qty = qty + 1 WHERE id = 3`)
	if x.scalar(`SELECT left_over FROM stock`) != left-1 {
		t.Fatal("the trigger was not switched on again")
	}
}
