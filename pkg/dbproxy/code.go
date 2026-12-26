// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"context"
	"strconv"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// Code that runs inside the database (a DO block, a procedure, a function,
// a statement put together at run time) can clear or change the mark that
// ties the changes of a transaction to the agent session. The proxy cannot
// read what such code does, but it knows on which connection and between
// which moments it ran. History gives those changes to the session.

// History finds out what code changed and says whose work it was.
type History interface {
	// Watch notes how far the change history of a database has got (every
	// database of the server when the name is empty). settle, called when
	// the work ended, gives what the connection or transactions in w changed
	// since then to their session. It is nil when there is no history.
	Watch(ctx context.Context, database string) (settle func(ctx context.Context, w []rewind.Work) error, err error)
}

// runsCode reports whether the proxy cannot tell what a statement does.
func runsCode(ss []Statement) bool {
	for _, s := range ss {
		switch s.Op {
		case "do", "call", "function_call", "dynamic":
			return true
		}
		if s.Code && !s.Prepares {
			return true
		}
	}
	return false
}

const historyWait = 5 * time.Second

// watched is code that ran, or runs, and that nobody has looked at yet.
type watched struct {
	sid    string
	settle func(context.Context, []rewind.Work) error
}

func (p *Proxy) watch(ctx context.Context, database, sid string, ss []Statement) *watched {
	if p.o.History == nil || !runsCode(ss) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, historyWait)
	defer cancel()
	settle, err := p.o.History.Watch(ctx, database)
	if err != nil {
		p.logf("database proxy: watch what code inside the database changes: %v", redact.String(err.Error()))
	}
	if settle == nil {
		return nil
	}
	return &watched{sid, settle}
}

func (p *Proxy) settle(ctx context.Context, w *watched, work []rewind.Work) {
	if len(work) == 0 {
		return
	}
	for i := range work {
		work[i].SessionID = w.sid
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), historyWait)
	defer cancel()
	if err := w.settle(ctx, work); err != nil {
		p.logf("database proxy: record what code inside the database changed: %v", redact.String(err.Error()))
	}
}

// ---------------------------------------------------------------------------
// PostgreSQL

// idle reports whether no transaction and no pipeline is open.
func (c *conn) idle() bool {
	return c.txStatus() == 'I' && c.cur.Load() == nil && !c.wrapped
}

// withCode runs a request and has what its code changed recorded as the
// session's once the transaction ended.
func (c *conn) withCode(ctx context.Context, ss []Statement, run func() (outcome, error)) (outcome, error) {
	if c.idle() {
		c.settleCode(ctx)
	}
	if c.code == nil {
		if c.code = c.p.watch(ctx, c.dbName, c.sid, ss); c.code != nil {
			c.codeTx = nil
			if c.txid != 0 && c.txStatus() != 'I' {
				c.codeTx = append(c.codeTx, c.txid)
			}
			if c.cur.Load() == nil && c.txStatus() != 'E' {
				if _, err := c.pooled(); err != nil {
					return outcome{}, err
				}
			}
		}
	}
	o, err := run()
	if err == nil && c.idle() {
		c.settleCode(ctx)
	}
	return o, err
}

func (c *conn) settleCode(ctx context.Context) {
	w := c.code
	if w == nil {
		return
	}
	c.code = nil
	var work []rewind.Work
	if c.poolKnown && !c.isPooled {
		work = []rewind.Work{{Conn: int64(c.serverPID)}}
	} else {
		// Behind a connection pool the server's process also works for
		// others, so only the transactions the proxy opened are meant.
		for _, id := range c.codeTx {
			work = append(work, rewind.Work{TxID: id})
		}
	}
	c.p.settle(ctx, w, work)
}

// endCode looks at code that was still running, or had not been looked at,
// when the connection closed. A procedure can commit parts of its work.
func (c *conn) endCode(ctx context.Context) {
	if c.code != nil {
		time.Sleep(time.Second / 2) // the server ends the statement first
		c.settleCode(ctx)
	}
}

func (c *conn) noteTxn(txid string) {
	id, err := strconv.ParseInt(txid, 10, 64)
	if err != nil {
		return
	}
	c.txid = id
	if c.code != nil {
		c.codeTx = append(c.codeTx, id)
	}
}

// ---------------------------------------------------------------------------
// MySQL and MariaDB

func (c *myConn) withCode(ctx context.Context, ss []Statement, run func() (outcome, error)) (outcome, error) {
	if !c.inTxn.Load() {
		c.settleCode(ctx)
	}
	code := runsCode(ss)
	if c.code == nil && code {
		// A procedure may change tables in any database of the server.
		if c.code = c.p.watch(ctx, "", c.sid, ss); c.code != nil {
			c.codeConn = int64(c.threadID)
			rd, r, err := c.own("SELECT CONNECTION_ID()")
			if err != nil {
				return outcome{}, err
			}
			if r.err == nil && len(rd.rows) == 1 && len(rd.rows[0]) == 1 {
				if n, err := strconv.ParseInt(rd.rows[0][0], 10, 64); err == nil {
					c.codeConn = n
				}
			}
		}
	}
	o, err := run()
	if code {
		c.tagged = false // the next change is marked again
	}
	if err == nil && !c.inTxn.Load() {
		c.settleCode(ctx)
	}
	return o, err
}

func (c *myConn) settleCode(ctx context.Context) {
	if w := c.code; w != nil {
		c.code = nil
		c.p.settle(ctx, w, []rewind.Work{{Conn: c.codeConn}})
	}
}

func (c *myConn) endCode(ctx context.Context) {
	if c.code != nil {
		time.Sleep(time.Second / 2)
		c.settleCode(ctx)
	}
}
