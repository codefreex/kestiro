// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"regexp"
	"strings"
)

// Statements that live in .sql files and are called by their name, as aiosql,
// PugSQL and sqlc do it:
//
//	-- name: get-order-by-id^
//	SELECT * FROM orders WHERE id = :order_id;
var (
	sqlName  = regexp.MustCompile(`(?m)^[ \t]*--[ \t]*name:[ \t]*([\w-]+).*$`)
	sqlParam = regexp.MustCompile(`(^|[^:\w]):([A-Za-z_]\w*)`)
)

func (p *project) namedStatements(x Input) {
	at := sqlName.FindAllStringSubmatchIndex(x.Text, -1)
	for i, m := range at {
		end := len(x.Text)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		if p.stmts == nil {
			p.stmts = map[string]string{}
		}
		p.stmts[plain(x.Text[m[2]:m[3]])] = strings.TrimSpace(x.Text[m[1]:end])
	}
}

// namedStatement is queries.get_order_by_id(conn, order_id=order_id).
func (e *ev) namedStatement(c *callSite) *val {
	if len(e.p.stmts) == 0 || c.recvx == nil || !hasAny(plain(dotted(c.recvx)), "queries", "query", "sql", "statement", "db") {
		return nil
	}
	s := e.p.stmts[plain(c.name)]
	if s == "" {
		return nil
	}
	o := &object{}
	for _, k := range c.order {
		o.set(k, c.named[k])
	}
	if len(c.order) == 0 && len(c.args) > 1 { // the connection, then the values in the order of the statement
		seen := map[string]bool{}
		i := 1
		for _, m := range sqlParam.FindAllStringSubmatch(s, -1) {
			if n := m[2]; !seen[n] && i < len(c.args) {
				seen[n] = true
				o.set(n, c.args[i])
				i++
			}
		}
	}
	return e.sqlOp(text(s), []*val{{obj: o}}, c.line(), c.text())
}
