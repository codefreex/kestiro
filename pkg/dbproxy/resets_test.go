// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Connection pools clean a connection before the next user gets it. asyncpg
// sends exactly the first text here.
func TestREQ_GRD017_PoolsMayResetAConnection(t *testing.T) {
	env := newEnv(t, enforcePolicy, true, nil)
	cl := env.client(nil)
	for _, q := range []string{
		"SELECT pg_advisory_unlock_all();\nCLOSE ALL;\nUNLISTEN *;\nRESET ALL;", "CLOSE ALL; RESET ALL", "DEALLOCATE ALL; RESET ALL", "RESET ALL", "DISCARD ALL",
	} {
		if r := cl.query(q); r.err != nil {
			t.Errorf("%q: %+v", q, r)
		}
	}
	// Anything that could change data without the mark is refused still.
	for _, q := range []string{
		"RESET ALL; SELECT pg_advisory_unlock_all()", "SELECT refund(7); RESET ALL", "RESET ALL; RESET ALL; DELETE FROM orders WHERE id = 2",
		"BEGIN; CLOSE ALL; RESET ALL", "CLOSE ALL; UPDATE orders SET note = 'a' WHERE id = 1; RESET ALL", "SELECT * FROM a_view; RESET ALL",
		"SELECT pg_advisory_unlock_all() FROM a_view; RESET ALL",
	} {
		if r := cl.query(q); r.err == nil || !strings.Contains(r.err['M'], "kestiro.*") {
			t.Errorf("%q: %+v, want refused", q, r)
		}
	}
}

// RESET ALL between the statements of a pipeline would take the mark off
// the ones after it.
func TestREQ_GRD017_RealPostgresResetInsideAPipeline(t *testing.T) {
	r := newRealPG(t, enforcePolicy, shop...)
	r.capture()
	for i, before := range [][]string{{}, {`SELECT 1`}, {`SELECT 1`, `SELECT 2`}} {
		p := r.connect(r.via).PgConn().StartPipeline(r.ctx)
		run := func(q string) error {
			p.SendQueryParams(q, nil, nil, nil, nil)
			p.SendFlushRequest()
			if err := p.Flush(); err != nil {
				return err
			}
			res, err := p.GetResults()
			if err != nil {
				return err
			}
			return res.(*pgconn.ResultReader).Read().Err
		}
		id := strconv.Itoa(2*i + 1)
		for _, q := range append(before, `UPDATE orders SET note = 'a' WHERE id = `+id) {
			if err := run(q); err != nil {
				t.Fatal(q, err)
			}
		}
		err := run(`RESET ALL`)
		if err == nil {
			_ = run(`DELETE FROM orders WHERE id = ` + id + ` + 1`)
		}
		_ = p.Sync()
		_ = p.Close()
		if err == nil || !strings.Contains(err.Error(), "kestiro.*") {
			t.Errorf("RESET ALL inside a pipeline after %v: %v, want refused", before, err)
		}
	}
	if n := r.text(`SELECT count(*)::text FROM kestiro_changes WHERE session_id IS DISTINCT FROM '` + r.sessionID() + `'`); n != "0" {
		t.Errorf("%s changes have lost the agent's session", n)
	}
}
