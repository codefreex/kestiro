// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/codefreex/kestiro/pkg/gateway"
)

// GRD-017: an approval counts for exactly the statement and values a person
// saw. What is too long to show, or not text, is there as a fingerprint.
func TestREQ_GRD017_ApprovalIsForWhatWasShown(t *testing.T) {
	p := &Proxy{o: Options{Name: "postgres"}}
	args := func(sql string, vals ...any) string {
		t.Helper()
		req := p.request(gateway.Identity{Agent: "a"}, "shop", "app", Split(sql), -1, vals, "")
		b, err := json.Marshal(req.Args)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	many := func(last string) string {
		var b strings.Builder
		for i := range 30 {
			fmt.Fprintf(&b, "UPDATE t SET a = %d WHERE id = 1; ", i)
		}
		return b.String() + last
	}
	pad := strings.Repeat("x", 9000)
	values := func(last any) []any {
		v := make([]any, 40)
		v[39] = last
		return v
	}
	for name, pair := range map[string][2]string{
		"the end of a long statement": {args("UPDATE t SET a = '" + pad + "' WHERE id = 1"), args("UPDATE t SET a = '" + pad + "' WHERE id = 2")},
		"a later statement":           {args(many("DELETE FROM t WHERE id = 1")), args(many("DELETE FROM t WHERE id = 2"))},
		"a later value":               {args("DELETE FROM t WHERE id = $40", values("1")...), args("DELETE FROM t WHERE id = $40", values("2")...)},
	} {
		if pair[0] == pair[1] {
			t.Errorf("%s: two different requests look the same to the person who approves", name)
		}
	}
	if a, b := binaryValue([]byte{0, 0, 0, 1}), binaryValue([]byte{0, 0, 0, 2}); a == b || a != "(binary value 0x00000001)" {
		t.Errorf("binary values are shown as %s and %s", a, b)
	}
}

// The same with a driver that sends numbers in binary form.
func TestREQ_GRD017_RealPostgresApprovedValuesCannotChange(t *testing.T) {
	r := newRealPG(t, `version: 1
mode: enforce
defaults:
  read: allow
  write: allow
rules:
  - id: deletes
    when: { sql.op: [delete] }
    then: { require_approval: { message: "A person approves deletes." } }
`, shop...)
	c := r.connect(r.via)
	del := func(id int32) error {
		_, err := c.Exec(r.ctx, `DELETE FROM orders WHERE id = $1`, id)
		return err
	}
	waits := func(err error) bool {
		var pe *pgconn.PgError
		return errors.As(err, &pe) && pe.Code == codePending
	}
	if err := del(5); !waits(err) {
		t.Fatalf("the delete was not held: %v", err)
	}
	r.approve()
	if err := del(6); !waits(err) {
		t.Fatalf("the approval for row 5 let another delete through: %v", err)
	}
	if err := del(5); err != nil {
		t.Fatalf("the approved delete: %v", err)
	}
	if got := r.text(`SELECT string_agg(id::text, ',' ORDER BY id) FROM orders WHERE id BETWEEN 4 AND 7`); got != "4,6,7" {
		t.Fatalf("orders left: %s", got)
	}
}
