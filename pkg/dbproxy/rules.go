// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"fmt"
	"sync"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Built-in rule ids (shown in decisions and session records).
const (
	RuleSchemaChange = "db-schema-change-needs-approval"
	RuleNoWhere      = "db-change-every-row-needs-approval"
	RuleCodeBlock    = "db-code-block-needs-approval"
	RuleServerAdmin  = "db-server-change-needs-approval"
)

// builtinRules hold schema changes, code run inside the database (DO
// blocks, CALL and direct function calls) and statements that change every
// row of a table for approval (08 A2, REC-018 in the gap analysis). They are a
// policy layer of their own, so a local policy can add stricter rules but
// can never loosen these.
const builtinRules = `version: 1
mode: enforce
defaults:
  read: allow
  write: allow
# Plain reads are read tools here, so this layer never turns them into
# writes. A read that calls a function that may change data is still judged
# as a write: the proxy says so in the call itself.
tools:
  sql.select:
    kind: read
  sql.show:
    kind: read
  sql.explain:
    kind: read
rules:
  - id: ` + RuleSchemaChange + `
    description: Agents change the database schema only with a person's approval.
    when:
      sql.op: [create, alter, drop, truncate, grant, revoke, security, import]
      not:
        args.temporary_eq: true
    then:
      require_approval: This statement changes the database schema. A person must approve it first.
  - id: ` + RuleCodeBlock + `
    description: Agents run code blocks and procedures in the database only with a person's approval.
    when:
      sql.op: [do, call, function_call, dynamic]
    then:
      require_approval: This statement runs code inside the database (a code block, a procedure, a direct function call or a statement built at run time), and Kestiro cannot see what that code changes. A person must approve it first.
  - id: ` + RuleServerAdmin + `
    description: Agents change the database server itself only with a person's approval.
    when:
      sql.op: [admin]
    then:
      require_approval: This statement changes the database server itself, not only this database. A person must approve it first.
  - id: ` + RuleNoWhere + `
    description: Changing every row of a table needs a person's approval.
    when:
      sql.op: [update, delete]
      args.has_where_eq: false
    then:
      require_approval: This statement changes every row of the table because it has no WHERE clause that picks rows. A person must approve it first.
`

var (
	builtinOnce sync.Once
	builtin     *policy.Compiled
	builtinErr  error
)

// BuiltinRules returns the compiled built-in layer (enforce mode).
func BuiltinRules() (*policy.Compiled, error) {
	builtinOnce.Do(func() {
		p, err := policy.Parse([]byte(builtinRules))
		if err != nil {
			builtinErr = fmt.Errorf("built-in database rules: %w", err)
			return
		}
		builtin, builtinErr = policy.Compile(p, []byte(builtinRules), "built-in database rules")
	})
	return builtin, builtinErr
}

// Layer adds the built-in database rules to a policy set, for
// gateway.Gateway.Derive. The built-in layer follows the mode of the
// user's policy: while the policy only watches, the rules only record what
// they would have done.
func Layer(base *policy.Set) *policy.Set {
	b, err := BuiltinRules()
	if err != nil || base == nil {
		return base
	}
	l := *b
	l.Mode = base.Mode()
	if len(base.Layers) == 0 {
		// No policy yet: keep the usual watch-only defaults (writes would
		// need approval) and add the rules in monitor mode.
		l.Mode = policy.Monitor
	}
	out := &policy.Set{Layers: make([]*policy.Compiled, 0, len(base.Layers)+1)}
	out.Layers = append(out.Layers, base.Layers...)
	out.Layers = append(out.Layers, &l)
	return out
}
