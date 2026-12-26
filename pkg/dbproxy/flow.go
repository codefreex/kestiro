// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
)

// This file runs client requests on the server: it opens a transaction that
// carries the agent session around changes, marks what cannot run in a
// transaction, saves tables before a schema change, and keeps pipelines
// (requests that end in Flush instead of Sync) in step.

// unit is one request on the server, ended by ReadyForQuery.
type unit struct {
	internal bool         // swallow every answer (the proxy's own query)
	holdZ    atomic.Bool  // do not relay ReadyForQuery (the proxy finishes it)
	drop     map[int]bool // statement ordinals the proxy added
	capture  map[int]bool // ordinals whose first column the proxy reads
	ord      int
	tags     []string
	errs     []map[byte]string
	captured []string
	// last is the newest CommandComplete of a request the proxy commits
	// itself. The client gets it once the commit worked, as it would from
	// the server.
	last   *message
	copyIn chan struct{}
	done   chan byte

	// Requests that end in Flush get no ReadyForQuery, so the proxy counts
	// the answers it still expects.
	pending  atomic.Int64
	failed   atomic.Bool
	progress chan struct{}
}

func newUnit() *unit {
	return &unit{copyIn: make(chan struct{}, 1), done: make(chan byte, 1), progress: make(chan struct{}, 1)}
}

// answered counts one expected answer.
func (u *unit) answered() {
	u.pending.Add(-1)
	u.nudge()
}

func (u *unit) nudge() {
	select {
	case u.progress <- struct{}{}:
	default:
	}
}

// expect adds the answers msgs will produce.
func (u *unit) expect(msgs []message) {
	n := int64(0)
	for _, m := range msgs {
		switch m.typ {
		case 'P', 'B', 'C', 'D', 'E':
			n++
		}
	}
	u.pending.Add(n)
}

// settle waits until the server has answered everything sent so far in an
// open pipeline, or has failed it.
func (c *conn) settle(u *unit) error {
	for u.pending.Load() > 0 && !u.failed.Load() {
		select {
		case <-u.progress:
		case <-u.copyIn:
			if err := c.relayCopyIn(); err != nil {
				c.close()
				return err
			}
		case <-c.gone:
			return errClosed
		}
	}
	return nil
}

// internalOpen runs statements of the proxy's own inside an open pipeline,
// without ending it.
func (c *conn) internalOpen(sql string) (*unit, error) {
	prev := c.cur.Load()
	if err := c.settle(prev); err != nil {
		return nil, err
	}
	var stmts []string
	for _, s := range Split(sql) {
		stmts = append(stmts, s.Text)
	}
	msgs := internalMsgs(stmts, nil, nil, nil)
	msgs[len(msgs)-1] = message{typ: 'H'} // Flush instead of Sync
	u := newUnit()
	u.internal = true
	u.expect(msgs)
	c.cur.Store(u)
	err := c.writeServer(msgs...)
	if err == nil {
		err = c.settle(u)
	}
	if u.failed.Load() {
		prev.failed.Store(true)
	}
	c.cur.Store(prev)
	return u, err
}

// ask runs the proxy's own statements, inside the pipeline when one is open.
func (c *conn) ask(sql string) (*unit, error) {
	if c.cur.Load() != nil {
		return c.internalOpen(sql)
	}
	u, _, err := c.internal(sql)
	return u, err
}

const failTransaction = `DO $kestiro$BEGIN RAISE EXCEPTION 'Kestiro Guard refused a statement in this transaction'; END$kestiro$`

// abortPipeline ends an open pipeline the way an error does: everything it
// ran since the last Sync is rolled back.
func (c *conn) abortPipeline() (byte, error) {
	if err := c.settle(c.cur.Load()); err != nil {
		return 0, err
	}
	_, st, err := c.internal(failTransaction)
	if err != nil {
		return 0, err
	}
	if c.wrapped {
		c.wrapped = false
		if _, st, err = c.internal("ROLLBACK"); err != nil {
			return 0, err
		}
	}
	c.noteStatus(st)
	return st, nil
}

// ---------------------------------------------------------------------------
// How a request runs

type runMode int

const (
	runAsIs   runMode = iota
	runInTxn          // inside a tagged transaction the proxy opens
	runMarked         // with the session set on the connection around it
	runNever          // it cannot carry the session
)

// modeOf decides how statements sent outside a transaction carry the
// session. A request with several statements is one transaction on the
// server anyway.
func (c *conn) modeOf(ss []Statement) (runMode, error) {
	writes := false
	for _, s := range ss {
		if s.Class == ClassTransaction {
			return runAsIs, nil // the tags go after its own BEGIN
		}
		writes = writes || s.Writes() && !s.Prepares
	}
	if !writes {
		return runAsIs, nil
	}
	if len(ss) > 1 || !ss[0].Alone {
		return runInTxn, nil
	}
	switch ss[0].Op {
	case "vacuum", "analyze", "checkpoint", "load", "lock":
		return runAsIs, nil // changes no rows and no tables
	}
	pooled, err := c.pooled()
	if err != nil {
		return runAsIs, err
	}
	if !pooled {
		return runMarked, nil
	}
	// Behind a connection pool a setting of the connection could reach
	// somebody else's work, so only a transaction can carry the session.
	switch ss[0].Op {
	case "do", "call", "reindex", "cluster":
		return runInTxn, nil
	}
	return runNever, nil
}

const poolText = "Kestiro reaches this database through a connection pool, so it cannot record this statement as the agent's work: it has to run outside a transaction. Point the Kestiro database address at the database server itself, or run this statement yourself."

// pooled reports whether a connection pool sits between the proxy and the
// server: the process id the server gave at sign-in is then not the one
// that runs the statements.
func (c *conn) pooled() (bool, error) {
	if c.poolKnown || c.serverPID == 0 {
		return c.isPooled, nil
	}
	u, _, err := c.internal("SELECT pg_backend_pid()")
	if err != nil {
		return false, err
	}
	if len(u.captured) == 1 {
		c.isPooled = u.captured[0] != fmt.Sprint(c.serverPID)
		c.poolKnown = true
	}
	return c.isPooled, nil
}

// approvedBy returns the approval that lets the schema changes in ss run,
// or "".
func (c *conn) approvedBy(ss []Statement) string {
	for _, s := range ss {
		if s.Class == ClassSchema {
			return c.approval
		}
	}
	return ""
}

// tagSQL sets the session (and, for approved schema changes, the approval)
// for the open transaction and asks for its id.
func (c *conn) tagSQL(sid, approval string) string {
	set := "SET LOCAL kestiro.session_id = " + quoteLiteral(sid)
	if approval != "" {
		set += "; SET LOCAL kestiro.approved = " + quoteLiteral(approval)
	}
	if c.standby.Load() {
		// A standby cannot assign transaction ids (txid_current fails there),
		// and its transactions change nothing, so there is no id to link.
		return set
	}
	return set + "; SELECT txid_current()"
}

// errNotStarted carries the text the client gets when a request could not
// be prepared; nothing ran.
type errNotStarted struct{ text string }

func (e errNotStarted) Error() string { return e.text }

// beginTagged opens a transaction carrying the session id and saves the
// tables the statements are about to change.
func (c *conn) beginTagged(ss []Statement) error {
	u, st, err := c.internal("BEGIN; " + c.tagSQL(c.sid, c.approvedBy(ss)))
	if err != nil {
		return err
	}
	if len(u.errs) > 0 {
		if st != 'I' {
			_, _, _ = c.internal("ROLLBACK")
		}
		c.p.logf("database proxy: start a tagged transaction: %s", redact.String(u.errs[0]['M']))
		return errNotStarted{"Kestiro could not tag this change with the agent session, so it did not run."}
	}
	c.tagged = true
	if len(u.captured) > 0 {
		c.recordTxn(u.captured[len(u.captured)-1])
	}
	if err := c.saveFirst(ss); err != nil {
		if errors.Is(err, errClosed) {
			return err
		}
		_, st, rerr := c.internal("ROLLBACK")
		if rerr != nil {
			return rerr
		}
		c.noteStatus(st)
		return err
	}
	return nil
}

// finishWrapped commits (or, after an error, rolls back) the proxy's
// transaction and tells the client the connection is idle again.
func (c *conn) finishWrapped(ran *unit, st byte) (*unit, error) {
	sql := "COMMIT"
	if st == 'E' {
		sql = "ROLLBACK"
	}
	u, st2, err := c.internal(sql)
	if err != nil {
		return nil, err
	}
	c.noteStatus(st2)
	if len(u.errs) > 0 {
		e := u.errs[0]
		c.writeClient(errorMsg("ERROR", e['C'], e['M']), false)
	} else if ran.last != nil {
		c.writeClient(*ran.last, false)
	}
	ran.last = nil
	c.writeClient(message{typ: 'Z', payload: []byte{st2}}, true)
	return u, nil
}

// notStarted answers a request that could not be prepared.
func (c *conn) notStarted(err error, ready bool) (outcome, error) {
	var ns errNotStarted
	if !errors.As(err, &ns) {
		return outcome{}, err
	}
	if c.cur.Load() != nil {
		if _, err := c.abortPipeline(); err != nil {
			return outcome{}, err
		}
	}
	c.writeClient(errorMsg("ERROR", codeInternal, ns.text), !ready)
	if ready {
		c.writeClient(message{typ: 'Z', payload: []byte{c.txStatus()}}, true)
	} else {
		c.skipToSync = true
	}
	return outcome{Error: ns.text}, nil
}

// runWrapped runs a request in a tagged transaction of its own.
func (c *conn) runWrapped(ss []Statement, msgs ...message) (outcome, error) {
	if err := c.beginTagged(ss); err != nil {
		return c.notStarted(err, true)
	}
	u := newUnit()
	u.holdZ.Store(true)
	st, err := c.exchange(u, msgs...)
	if err != nil {
		return outcome{}, err
	}
	cu, err := c.finishWrapped(u, st)
	if err != nil {
		return outcome{}, err
	}
	o := outcomeOf(u, cu)
	o.Tagged = true
	return o, nil
}

// runWithMark runs a statement that cannot be in a transaction block. The
// session is set on the connection just before it and cleared right after.
func (c *conn) runWithMark(ss []Statement, msgs ...message) (outcome, error) {
	set := "SET kestiro.session_id = " + quoteLiteral(c.sid)
	if a := c.approvedBy(ss); a != "" {
		set += "; SET kestiro.approved = " + quoteLiteral(a)
	}
	u, _, err := c.internal(set)
	if err != nil {
		return outcome{}, err
	}
	if len(u.errs) > 0 {
		return c.notStarted(errNotStarted{"Kestiro could not tag this change with the agent session, so it did not run."}, true)
	}
	if err := c.saveFirst(ss); err != nil {
		if _, _, cerr := c.internal("RESET kestiro.session_id; RESET kestiro.approved"); cerr != nil {
			return outcome{}, cerr
		}
		return c.notStarted(err, true)
	}
	u = newUnit()
	u.holdZ.Store(true)
	st, err := c.exchange(u, msgs...)
	if err != nil {
		return outcome{}, err
	}
	if _, st, err = c.internal("RESET kestiro.session_id; RESET kestiro.approved"); err != nil {
		return outcome{}, err
	}
	c.noteStatus(st)
	if u.last != nil {
		c.writeClient(*u.last, false)
		u.last = nil
	}
	c.writeClient(message{typ: 'Z', payload: []byte{st}}, true)
	o := outcomeOf(u)
	o.Tagged = true
	return o, nil
}

// injection is SQL the proxy puts into a query string before (or, for a
// BEGIN, after) one of its statements. The answers are dropped.
type injection struct {
	at   int // byte offset
	next int // index of the statement that follows it
	sql  string
}

// inject builds the query string with the injections and says which answers
// to drop and which to read.
func inject(q string, inj []injection) (string, map[int]bool, map[int]bool) {
	if len(inj) == 0 {
		return q, nil, nil
	}
	var b strings.Builder
	drop, capture := map[int]bool{}, map[int]bool{}
	last, added := 0, 0
	for _, in := range inj {
		b.WriteString(q[last:in.at])
		last = in.at
		b.WriteString(";" + in.sql + ";")
		for _, s := range Split(in.sql) {
			ord := in.next + added
			drop[ord] = true
			if strings.Contains(s.Text, "txid_current") {
				capture[ord] = true
			}
			added++
		}
	}
	b.WriteString(q[last:])
	return b.String(), drop, capture
}

// injections adds the session after each statement that opens a
// transaction block, so a query string like "BEGIN; UPDATE ...; COMMIT" is
// tagged too, and saves tables before a schema change in it.
func (c *conn) injections(ss []Statement) ([]injection, error) {
	approval := c.approvedBy(ss)
	var out []injection
	for i, s := range ss {
		if s.Begins {
			out = append(out, injection{at: s.End, next: i + 1, sql: c.tagSQL(c.sid, approval)})
			continue
		}
		if !s.Saveable() {
			continue
		}
		in, err := c.recorder()
		if err != nil {
			return nil, err
		}
		if in != "" {
			out = append(out, injection{at: s.Start, next: i, sql: saveSQL(in, s)})
		}
	}
	return out, nil
}

func saveSQL(schema string, s Statement) string {
	return "SELECT " + schema + ".kestiro_before_change(" + quoteLiteral(s.Tag) + ", " + dollarQuote(s.Text) + ")"
}

// dollarQuote quotes any text without escapes, whatever the server's string
// settings are.
func dollarQuote(s string) string {
	tag := "$kestiro$"
	for i := 0; strings.Contains(s, tag); i++ {
		tag = fmt.Sprintf("$kestiro%d$", i)
	}
	return tag + s + tag
}

// ---------------------------------------------------------------------------
// Saving tables before a schema change

// recorder returns the schema (quoted) where Kestiro keeps this database's
// change history, or "" when it keeps none. The owner check stops a look-alike
// function from being called.
func (c *conn) recorder() (string, error) {
	if c.recSchema != "" || c.txStatus() == 'E' {
		return c.recSchema, nil
	}
	u, err := c.ask(`SELECT quote_ident(n.nspname) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace ` +
		`JOIN pg_catalog.pg_class k ON k.relnamespace = n.oid AND k.relname = 'kestiro_changes' AND k.relowner = p.proowner ` +
		`WHERE p.proname = 'kestiro_before_change' ORDER BY p.oid LIMIT 1`)
	if err != nil {
		return "", err
	}
	if len(u.errs) == 0 && len(u.captured) == 1 {
		c.recSchema = u.captured[0]
	}
	return c.recSchema, nil
}

// saveFirst asks the database to save every table the statements are about
// to change or empty. It runs in the same transaction, so the copy is exact
// and goes away again if the transaction does.
func (c *conn) saveFirst(ss []Statement) error {
	for _, s := range ss {
		if !s.Saveable() {
			continue
		}
		in, err := c.recorder()
		if err != nil {
			return err
		}
		if in == "" {
			return nil // no change history here; the approver was told so
		}
		u, err := c.ask(saveSQL(in, s))
		if err != nil {
			return err
		}
		if len(u.errs) > 0 {
			return errNotStarted{"Kestiro could not save the data first, so this statement did not run: " + redact.String(u.errs[0]['M'])}
		}
	}
	return nil
}

// undoText tells the person who is asked to approve whether Recovery can
// put the change back.
func (c *conn) undoText(ss []Statement) (string, error) {
	saveable, other := false, false
	for _, s := range ss {
		if s.Class != ClassSchema || s.Temporary {
			continue
		}
		if s.Saveable() {
			saveable = true
		} else if s.Op == "drop" || s.Op == "alter" {
			other = true
		}
	}
	if !saveable && !other {
		return "", nil
	}
	in, err := c.recorder()
	if err != nil {
		return "", err
	}
	switch {
	case in == "":
		return undoNever, nil
	case other:
		return "Recovery saves tables and their rows. It cannot undo every part of this statement.", nil
	}
	return "Kestiro saves the tables first, so Recovery can undo this.", nil
}

// ---------------------------------------------------------------------------
// Simple protocol

func (c *conn) simpleQuery(ctx context.Context, m message) error {
	q := string(bytes.TrimSuffix(m.payload, []byte{0}))
	ss := applyPathShift(SplitLex(q, c.lex()), c.pathShifted.Load())
	if len(ss) == 0 {
		st, err := c.exchange(newUnit(), m)
		c.noteStatus(st)
		return err
	}
	if msg := c.settingsRefusal(ss, false); msg != "" {
		return c.refusal(codeRefused, msg, true)
	}
	est := c.estimate(ss, nil, false)
	undo, err := c.undoText(ss)
	if err != nil {
		return err
	}
	req := c.call(ss, est, nil, nil, undo)
	st0 := c.txStatus()
	return c.decide(ctx, req, true, func(sid string) (outcome, error) {
		return c.withCode(ctx, ss, func() (outcome, error) {
			o, err := c.runSimple(q, ss, st0, m)
			o.estimated(est)
			if err == nil {
				c.notePath(ss)
			}
			return o, err
		})
	}, nil)
}

func (c *conn) runSimple(q string, ss []Statement, st0 byte, m message) (outcome, error) {
	if st0 == 'I' {
		mode, err := c.modeOf(ss)
		if err != nil {
			return outcome{}, err
		}
		switch mode {
		case runInTxn:
			return c.runWrapped(ss, m)
		case runMarked:
			return c.runWithMark(ss, m)
		case runNever:
			return c.notStarted(errNotStarted{poolText}, true)
		}
	}
	cleared, err := c.approveInTxn(ss, st0)
	if err != nil {
		return outcome{}, err
	}
	inj, err := c.injections(ss)
	if err != nil {
		return outcome{}, err
	}
	text, drop, capture := inject(q, inj)
	u := newUnit()
	u.drop, u.capture = drop, capture
	u.holdZ.Store(cleared)
	msg := m
	if text != q {
		msg = queryMsg(text)
	}
	st, err := c.exchange(u, msg)
	if err != nil {
		return outcome{}, err
	}
	if cleared {
		if st, err = c.clearApproval(u, st); err != nil {
			return outcome{}, err
		}
	}
	o := outcomeOf(u)
	began := false
	for _, s := range ss {
		began = began || s.Begins
	}
	if began && (len(u.captured) > 0 || len(u.errs) == 0) {
		// The tag ran after each BEGIN (on a standby without a txid).
		o.Tagged = true
		if st != 'I' {
			c.tagged = true
		}
	}
	if len(u.captured) > 0 {
		o.TxID = u.captured[len(u.captured)-1]
		for _, t := range u.captured {
			c.recordTxn(t)
		}
	}
	c.noteStatus(st)
	if st0 == 'I' && st == 'T' && !c.tagged {
		if err := c.tagOpenTxn(); err != nil {
			return o, err
		}
	}
	if c.tagged && st != 'I' {
		o.Tagged = true
	}
	return o, nil
}

// approveInTxn tells the database about an approval inside a transaction
// the client opened. It reports whether the approval must be cleared again
// after the statement.
func (c *conn) approveInTxn(ss []Statement, st0 byte) (bool, error) {
	a := c.approvedBy(ss)
	if st0 != 'T' || a == "" {
		return false, nil
	}
	u, _, err := c.internal("SET LOCAL kestiro.approved = " + quoteLiteral(a))
	return err == nil && len(u.errs) == 0, err
}

// clearApproval takes the approval back and finishes the request for the
// client.
func (c *conn) clearApproval(u *unit, st byte) (byte, error) {
	if st == 'T' {
		_, st2, err := c.internal("SET LOCAL kestiro.approved = ''")
		if err != nil {
			return 0, err
		}
		st = st2
	}
	if u.last != nil {
		c.writeClient(*u.last, false)
		u.last = nil
	}
	c.writeClient(message{typ: 'Z', payload: []byte{st}}, true)
	return st, nil
}

// ---------------------------------------------------------------------------
// Extended protocol

// extended handles one batch of extended-protocol messages ending in Sync
// (sync) or Flush.
func (c *conn) extended(ctx context.Context, batch []message, sync bool) error {
	u0 := c.cur.Load()
	open := u0 != nil // an earlier Flush left the sequence open
	if open && u0.failed.Load() {
		// The server skips everything up to the next Sync.
		return c.forwardBatch(batch, sync)
	}
	var ss []Statement
	var bs []bound // what each statement of ss runs with
	var pr *prepared
	var pi *portalInfo
	binds := false
	for _, m := range batch {
		switch m.typ {
		case 'P':
			p, err := readParse(m.payload)
			if err != nil {
				continue
			}
			st := InspectLex(p.query, c.lex())
			if c.pathShifted.Load() {
				st = distrustUnqualifiedReads(st)
			}
			c.stmts[p.name] = prepared{query: p.query, oids: p.oids, stmt: st}
		case 'B':
			binds = true
			b, err := readBind(m.payload)
			if err != nil {
				continue
			}
			c.portals[b.portal] = portalInfo{stmt: b.stmt, formats: b.formats, params: b.params}
		case 'C':
			kind, name := readClose(m.payload)
			if kind == 'S' {
				delete(c.stmts, name)
			} else if kind == 'P' {
				delete(c.portals, name)
			}
		case 'E':
			portal := readExecutePortal(m.payload)
			info, ok := c.portals[portal]
			if !ok {
				// The server reports the unknown portal.
				ss, bs = append(ss, Statement{Op: "other", Class: ClassWrite, Text: "(unknown portal)"}), append(bs, bound{})
				continue
			}
			p, ok := c.stmts[info.stmt]
			if !ok {
				ss, bs = append(ss, Statement{Op: "other", Class: ClassWrite, Text: "(unknown statement)"}), append(bs, bound{})
				continue
			}
			st := p.stmt
			if c.pathShifted.Load() {
				st = distrustUnqualifiedReads(InspectLex(p.query, c.lex()))
			}
			ss, bs = append(ss, st), append(bs, bound{&p, &info})
			if pr == nil || Riskier(st, pr.stmt) {
				pp, ii := p, info
				pr, pi = &pp, &ii
			}
		}
	}
	ss = applyPathShift(ss, c.pathShifted.Load())
	if len(ss) == 0 {
		if !sync && !open && !binds && c.txStatus() != 'E' {
			return c.prepareOnly(batch)
		}
		return c.forwardBatch(batch, sync)
	}
	if msg := c.settingsRefusal(ss, open); msg != "" {
		if err := c.forwardPrepOnly(batch); err != nil {
			return err
		}
		return c.refusal(codeRefused, msg, sync)
	}
	est := c.estimate(ss, bs, open)
	undo, err := c.undoText(ss)
	if err != nil {
		return err
	}
	var params [][]byte
	var formats []int16
	if pi != nil {
		params, formats = pi.params, pi.formats
	}
	req := c.call(ss, est, params, formats, undo)
	st0 := c.txStatus()
	return c.decide(ctx, req, sync, func(string) (outcome, error) {
		return c.withCode(ctx, ss, func() (outcome, error) {
			o, err := c.runExtended(ss, batch, sync, open, st0)
			o.estimated(est)
			if err == nil {
				c.notePath(ss)
			}
			return o, err
		})
	}, func() error { return c.forwardPrepOnly(batch) })
}

func (c *conn) runExtended(ss []Statement, batch []message, sync, open bool, st0 byte) (outcome, error) {
	mode, saved := runAsIs, false
	if st0 == 'I' && !c.wrapped {
		var err error
		if open {
			// Settings of the connection cannot change inside a pipeline;
			// a statement that has to run alone fails there anyway.
			for _, s := range ss {
				if s.Writes() && !s.Prepares && s.Class != ClassTransaction {
					mode = runInTxn
				}
			}
		} else if mode, err = c.modeOf(ss); err != nil {
			return outcome{}, err
		}
	}
	switch {
	case mode == runNever:
		return c.notStarted(errNotStarted{poolText}, sync)
	case mode == runInTxn && sync && !open:
		return c.runWrapped(ss, batch...)
	case mode == runMarked && sync:
		return c.runWithMark(ss, batch...)
	case mode == runInTxn && open:
		// The pipeline already started with reads. A BEGIN turns what the
		// server treats as one transaction into a block that can be tagged.
		u, err := c.internalOpen("BEGIN; " + c.tagSQL(c.sid, c.approvedBy(ss)))
		if err != nil {
			return outcome{}, err
		}
		if len(u.errs) > 0 {
			return c.notStarted(errNotStarted{"Kestiro could not tag this change with the agent session, so it did not run."}, sync)
		}
		c.startWrapped(u)
	case mode == runInTxn || mode == runMarked:
		if err := c.beginTagged(ss); err != nil {
			return c.notStarted(err, sync)
		}
		c.wrapped, saved = true, true
	}
	cleared := false
	if !saved && (open || st0 == 'T') {
		// Inside a transaction or a pipeline that is already open.
		if a := c.approvedBy(ss); a != "" && (open || !sync) {
			// The approval lasts until this transaction ends; the proxy
			// cannot take it back in the middle of a pipeline.
			if _, err := c.ask("SET LOCAL kestiro.approved = " + quoteLiteral(a)); err != nil {
				return outcome{}, err
			}
		} else {
			var err error
			if cleared, err = c.approveInTxn(ss, st0); err != nil {
				return outcome{}, err
			}
		}
		if err := c.saveFirst(ss); err != nil {
			return c.notStarted(err, sync)
		}
	}
	if !sync {
		u, err := c.forwardOpen(batch)
		o := outcomeOf(u)
		o.Tagged = c.tagged
		return o, err
	}
	u := c.cur.Load()
	if u == nil {
		u = newUnit()
	}
	if cleared || c.wrapped {
		u.holdZ.Store(true)
	}
	st, err := c.exchange(u, batch...)
	if err != nil {
		return outcome{}, err
	}
	if c.wrapped {
		c.wrapped = false
		cu, err := c.finishWrapped(u, st)
		if err != nil {
			return outcome{}, err
		}
		o := outcomeOf(u, cu)
		o.Tagged = true
		return o, nil
	}
	if cleared {
		if st, err = c.clearApproval(u, st); err != nil {
			return outcome{}, err
		}
	}
	c.noteStatus(st)
	o := outcomeOf(u)
	if st0 == 'I' && st == 'T' && !c.tagged {
		if err := c.tagOpenTxn(); err != nil {
			return o, err
		}
	}
	o.Tagged = c.tagged
	return o, nil
}

// startWrapped notes that the open pipeline now runs in a transaction the
// proxy opened.
func (c *conn) startWrapped(u *unit) {
	c.wrapped, c.tagged = true, true
	if len(u.captured) > 0 {
		c.recordTxn(u.captured[len(u.captured)-1])
	}
}

// prepareOnly passes a Flush-terminated batch that only parses, describes
// or closes statements. It ends in Sync on the server, so nothing is left
// open there; the client does not see the extra ReadyForQuery.
func (c *conn) prepareOnly(batch []message) error {
	msgs := append(append([]message{}, batch[:len(batch)-1]...), syncMsg())
	u := newUnit()
	u.holdZ.Store(true)
	st, err := c.exchange(u, msgs...)
	if err != nil {
		return err
	}
	c.noteStatus(st)
	c.flushClient()
	if len(u.errs) > 0 {
		c.skipToSync = true // as the server would
	}
	return nil
}

// forwardPrepOnly sends the Parse and Close messages of a refused batch, so
// named prepared statements exist as the client expects; nothing runs.
func (c *conn) forwardPrepOnly(batch []message) error {
	if c.cur.Load() != nil {
		if _, err := c.abortPipeline(); err != nil {
			return err
		}
	}
	var msgs []message
	for _, m := range batch {
		if m.typ == 'P' || m.typ == 'C' {
			msgs = append(msgs, m)
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	u := newUnit()
	u.internal = true
	_, err := c.exchange(u, append(msgs, syncMsg())...)
	return err
}

// forwardBatch passes a batch that runs nothing (Parse, Describe, Close).
func (c *conn) forwardBatch(batch []message, sync bool) error {
	u := c.cur.Load()
	if u == nil {
		u = newUnit()
	}
	if !sync {
		u.expect(batch)
		c.cur.Store(u)
		return c.writeServer(batch...)
	}
	if c.wrapped {
		u.holdZ.Store(true)
	}
	st, err := c.exchange(u, batch...)
	if err != nil {
		return err
	}
	if c.wrapped {
		c.wrapped = false
		if _, err := c.finishWrapped(u, st); err != nil {
			return err
		}
	} else {
		c.noteStatus(st)
	}
	if c.idle() {
		c.settleCode(context.Background())
	}
	return nil
}

// forwardOpen passes a Flush-terminated batch and waits until the server
// has answered it.
func (c *conn) forwardOpen(batch []message) (*unit, error) {
	u := c.cur.Load()
	if u == nil {
		u = newUnit()
	}
	u.expect(batch)
	c.cur.Store(u)
	if err := c.writeServer(batch...); err != nil {
		return u, err
	}
	err := c.settle(u)
	c.flushClient()
	return u, err
}

func (c *conn) flushClient() {
	c.cwMu.Lock()
	defer c.cwMu.Unlock()
	if err := c.cw.Flush(); err != nil {
		go c.close()
	}
}

// functionCall handles the old fast-path FunctionCall message.
func (c *conn) functionCall(ctx context.Context, m message) error {
	ss := []Statement{{Op: "function_call", Class: ClassWrite, Text: "function call"}}
	req := c.call(ss, -1, nil, nil, "")
	st0 := c.txStatus()
	return c.decide(ctx, req, true, func(string) (outcome, error) {
		return c.withCode(ctx, ss, func() (outcome, error) {
			if st0 == 'I' {
				return c.runWrapped(ss, m)
			}
			u := newUnit()
			st, err := c.exchange(u, m)
			c.noteStatus(st)
			return outcomeOf(u), err
		})
	}, nil)
}

// ---------------------------------------------------------------------------
// Refusals

// refusal sends the client the error for a statement Guard did not let
// run. Inside a transaction block the transaction is marked failed, as the
// server would after an error; when the agent is stopped it is rolled back.
func (c *conn) refusal(code, text string, ready bool) error {
	st := c.txStatus()
	if c.cur.Load() != nil {
		var err error
		if st, err = c.abortPipeline(); err != nil {
			return err
		}
	}
	if _, stopped := c.p.o.Backend.Stopped(c.id); stopped && st != 'I' {
		_, s2, err := c.internal("ROLLBACK")
		if err != nil {
			return err
		}
		st = s2
		c.noteStatus(st)
	} else if st == 'T' {
		_, s2, err := c.internal(failTransaction)
		if err != nil {
			return err
		}
		st = s2
	}
	c.writeClient(errorMsg("ERROR", code, text), !ready)
	if !ready {
		// Like the server after an error: ignore messages until Sync.
		c.skipToSync = true
	}
	if ready {
		c.writeClient(message{typ: 'Z', payload: []byte{st}}, true)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Tags

// undoNever tells the person who approves a schema change that nothing
// saves the tables.
const undoNever = "Kestiro keeps no change history for this database, so this cannot be undone. To change that, run: kestiro recover capture"

func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (c *conn) recordTxn(txid string) {
	c.noteTxn(txid)
	if txid == "" || c.p.o.OnTxn == nil {
		return
	}
	c.p.o.OnTxn(TxnLink{Database: c.p.o.Name + "/" + c.dbName, Server: c.p.o.Upstream, TxID: txid, SessionID: c.sid, Agent: c.id.Agent,
		Team: c.id.Team, DBUser: c.user, StartedAt: time.Now()})
}

// tagOpenTxn tags a transaction the client opened (extended protocol).
func (c *conn) tagOpenTxn() error {
	u, _, err := c.internal(c.tagSQL(c.sid, ""))
	if err != nil {
		return err // the connection broke
	}
	if len(u.errs) > 0 {
		// The server refused the tag. That ends this transaction's link to
		// the session, not the agent's connection.
		c.p.logf("database proxy: could not tag a transaction of %s with its session: %s", c.id.Agent, redact.String(u.errs[0]['M']))
		return nil
	}
	c.tagged = true
	if len(u.captured) > 0 {
		c.recordTxn(u.captured[len(u.captured)-1])
	}
	return nil
}

// notePath remembers that search_path changed, so later unqualified names
// are not trusted as built-in read-only functions.
func (c *conn) notePath(ss []Statement) {
	for _, s := range ss {
		if s.SetsSearchPath {
			c.pathShifted.Store(true)
			return
		}
	}
}

// noteStatus keeps the tagged flag in step with the transaction status.
func (c *conn) noteStatus(st byte) {
	if st == 'I' {
		c.tagged = false
	}
}
