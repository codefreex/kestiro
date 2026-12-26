// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"sync/atomic"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// CommandSQL is one database statement that a shell command runs, in the
// form the database proxy would ask Guard about it.
type CommandSQL struct {
	Tool string
	Kind policy.ToolKind
	Args map[string]any
	SQL  *SQL
}

type commandSQL struct {
	read  func(cmd, dir string) []CommandSQL
	layer func(*policy.Set) *policy.Set
}

var sqlReader atomic.Pointer[commandSQL]

// RegisterCommandSQL sets what reads the statements in commands such as
// psql -c, mysql -e and sqlite3, and the rules added for them. Package
// dbproxy calls it, so the rules are those of the database proxy.
func RegisterCommandSQL(read func(cmd, dir string) []CommandSQL, layer func(*policy.Set) *policy.Set) {
	sqlReader.Store(&commandSQL{read, layer})
}

// commandFindings judges the statements a command runs. Only written rules
// count: the command itself already meets the policy's defaults.
func commandFindings(cmd, dir string, set *policy.Set, f policy.Facts) []finding {
	r := sqlReader.Load()
	if r == nil || cmd == "" {
		return nil
	}
	calls := r.read(cmd, dir)
	if len(calls) == 0 {
		return nil
	}
	if r.layer != nil {
		set = r.layer(set)
	}
	var out []finding
	for _, c := range calls {
		q := f
		q.Tool, q.Kind, q.Args = c.Tool, c.Kind, c.Args
		q.HasSQL, q.SQLOp, q.SQLRows = true, c.SQL.Op, c.SQL.RowsEstimate
		res := set.Evaluate(&q)
		for _, l := range res.Layers {
			if !l.Explicit || l.Then.Action == policy.Allow {
				continue
			}
			reason := l.Then.Message
			if reason == "" {
				reason = ruleReason(l)
			}
			out = append(out, finding{action: l.Then.Action, rule: l.RuleID, reason: reason, hard: true, wouldOnly: l.Mode != policy.Enforce})
		}
	}
	return out
}
