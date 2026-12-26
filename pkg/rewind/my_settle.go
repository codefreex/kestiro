// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"fmt"
	"strings"
)

// The customer's own triggers run during a recovery on MySQL and MariaDB,
// because stopping one means dropping it for everybody. What they did when
// the agent wrote is already undone as recorded, so whatever they do now
// must go again.

// goal is a row and what it must hold in the end.
type goal struct {
	table *Table
	key   Row
	ref   string
	want  Row // nil: the row must not exist
}

func planGoals(p *Plan) []goal {
	var out []goal
	for i := range p.Steps {
		if s := &p.Steps[i]; s.Write {
			out = append(out, goal{table: s.table, key: s.Key, ref: s.Ref, want: s.Result})
		}
	}
	return out
}

// readGoals reads what each goal's row holds now.
func (t *Target) readGoals(ctx context.Context, q queryer, goals []goal) ([]Row, error) {
	list := make([]*rowWork, len(goals))
	for i, g := range goals {
		list[i] = &rowWork{table: g.table, key: g.key}
	}
	if err := t.readWorks(ctx, q, list, false); err != nil {
		return nil, err
	}
	out := make([]Row, len(goals))
	for i, w := range list {
		out[i] = w.current
	}
	return out, nil
}

func isMySQL(d dialect) bool { _, ok := d.(*mysqlDialect); return ok }

const settleRounds = 6

// settle brings every goal, and every other row that changed under session,
// to what it must hold. It returns what it could not settle.
func (t *Target) settle(ctx context.Context, q queryer, goals []goal, session string, big *bigWork) ([]string, error) {
	d, ok := t.d.(*mysqlDialect)
	if !ok || len(goals) == 0 && big == nil {
		return nil, nil
	}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND TRIGGER_NAME NOT LIKE 'kestiro\_%'`).Scan(&n); err != nil {
		return nil, fmt.Errorf("read triggers: %w", err)
	}
	if n == 0 {
		return nil, nil
	}
	known := map[string]bool{}
	for _, g := range goals {
		known[keyText(g.table.Name, g.key)] = true
	}
	for round := 0; ; round++ {
		// Rows the triggers touched must go back to what they held.
		more, err := t.touched(ctx, q, session, big, known)
		if err != nil {
			return nil, err
		}
		for _, g := range more {
			known[keyText(g.table.Name, g.key)] = true
			goals = append(goals, g)
		}
		var bad []goal
		var now []Row
		moved := 0
		got, err := t.readGoals(ctx, q, goals)
		if err != nil {
			return nil, err
		}
		for i, g := range goals {
			if !rowsMatch(g.table, got[i], g.want) {
				bad, now = append(bad, g), append(now, got[i])
			}
		}
		if err := big.verify(ctx, q, func(g goal, cur Row) error {
			if round == settleRounds {
				if len(bad) < 20 {
					bad = append(bad, g)
				}
				return nil
			}
			moved++
			if err := d.force(ctx, q, g, cur, round > 0); err != nil {
				return fmt.Errorf("%s: %w", g.ref, err)
			}
			return nil
		}); err != nil {
			return nil, err
		}
		if len(bad) == 0 && moved == 0 {
			return nil, nil
		}
		if round == settleRounds {
			var out []string
			for _, g := range bad {
				names, err := d.userTriggers(ctx, q, g.table.Name)
				if err != nil {
					return nil, err
				}
				var list []string
				for _, o := range names {
					list = append(list, o.Name)
				}
				why := "a trigger of another table changes it"
				if len(list) > 0 {
					why = "a trigger of this table changes it (" + strings.Join(list, ", ") + ")"
				}
				if len(out) < 20 {
					out = append(out, fmt.Sprintf("%s does not keep the value it should have: %s. Remove the trigger while you recover, then create it again, or choose skip for this row.", g.ref, why))
				}
			}
			return out, nil
		}
		for i, g := range bad {
			if err := d.force(ctx, q, g, now[i], round > 0); err != nil {
				return nil, fmt.Errorf("%s: %w", g.ref, err)
			}
		}
	}
}

// force writes a row. With replace, a row is removed and added again instead
// of updated, so a trigger that changes every update does not see it.
func (d *mysqlDialect) force(ctx context.Context, q queryer, g goal, cur Row, replace bool) error {
	switch {
	case g.want == nil:
		return d.deleteRow(ctx, q, g.table, g.key)
	case cur == nil:
		return d.insertRow(ctx, q, g.table, g.want)
	case !replace:
		if set := difference(g.table, cur, g.want); len(set) > 0 {
			return d.updateRow(ctx, q, g.table, g.key, set)
		}
		return nil
	}
	// Recorded as two changes of one transaction, which counts as an update.
	if _, err := q.ExecContext(ctx, `SET foreign_key_checks = 0`); err != nil {
		return err
	}
	defer func() {
		_, _ = q.ExecContext(context.WithoutCancel(ctx), `SET foreign_key_checks = 1`)
	}()
	if err := d.deleteRow(ctx, q, g.table, g.key); err != nil {
		return err
	}
	return d.insertRow(ctx, q, g.table, g.want)
}

// joinReplaced turns a row that was removed and added again in one step
// (REPLACE INTO) into the update it is.
func joinReplaced(list []Change) []Change {
	last := map[string]int{}
	out := list[:0]
	for _, c := range list {
		k := keyText(c.Table, c.Key)
		i, ok := last[k]
		if ok && c.Op == OpInsert && out[i].Op == OpDelete && out[i].SessionID == c.SessionID &&
			(c.TxID != 0 && out[i].TxID == c.TxID || c.TxID == 0 && out[i].TxID == 0 && c.ID == out[i].ID+1) {
			out[i].Op, out[i].After = OpUpdate, c.After
			continue
		}
		last[k] = len(out)
		out = append(out, c)
	}
	return out
}

// again starts a new transaction after a statement that ended the last one.
func (*mysqlDialect) again(ctx context.Context, q queryer) error {
	for _, s := range []string{`SET TRANSACTION ISOLATION LEVEL READ COMMITTED`, `START TRANSACTION`} {
		if _, err := q.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("continue the recovery: %w", err)
		}
	}
	return nil
}

// finishSwap removes tables that are no longer needed. The recovery is
// complete already, so a failure is only reported.
func (t *Target) finishSwap(ctx context.Context, run *schemaRun) error {
	if err := run.swap.finish(ctx); err != nil {
		return fmt.Errorf("a table that is no longer needed could not be removed yet; it goes with the next clean-up (%v)", err)
	}
	return nil
}
