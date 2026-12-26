// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package rewindbench is the recovery benchmark (BEN-005, 19 section 3.2).
// An agent session damages a small shop database while people keep working
// in it. Four ways to recover are then scored on the same damage: Kestiro
// recovery, restoring a backup, and two kinds of SQL written by hand from the
// backup and a complete list of the agent's statements. The first resets
// every value the agent wrote; the second also checks that a value is still
// the agent's before it resets it. Few teams have such a list, so both are
// generous to the manual way.
//
// The right answer is worked out without any of the four: the same
// people's changes are applied to a second database the agent never touched.
// Whatever that database holds is what recovery should produce.
package rewindbench

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// Version names the scenario set; it changes whenever a scenario does.
const Version = "v0"

// Systems are the ways to recover, in the order they are reported.
var Systems = []string{"kestiro", "backup-restore", "manual-sql", "manual-sql-checked"}

// OpenFunc makes an empty database and returns it with a cleanup function.
type OpenFunc func(ctx context.Context) (*rewind.Target, func(), error)

// Outcome is one recovery of one scenario.
type Outcome struct {
	Scenario string `json:"scenario"`
	Seed     int64  `json:"seed"`
	Engine   string `json:"engine"`
	System   string `json:"system"`
	// Damaged cells are values that differ from the right answer before
	// recovery; Restored are those that are right afterwards.
	Damaged  int `json:"damaged"`
	Restored int `json:"restored"`
	// HumanCells are values people wrote after the agent; HumanKept are
	// those still there.
	HumanCells int `json:"human_cells"`
	HumanKept  int `json:"human_kept"`
	// Broken are values that were right before the recovery and wrong after.
	Broken     int   `json:"broken"`
	MoneyWant  int64 `json:"money_want"`
	MoneyGot   int64 `json:"money_got"`
	Exact      bool  `json:"exact"`
	PreviewOK  *bool `json:"preview_matches,omitempty"` // Kestiro only
	NeedsHuman bool  `json:"needs_human,omitempty"`     // the plan would not run without a decision
	// Conflicts are rows where the plan told the person that someone else had
	// changed the same field later. Kestiro only.
	Conflicts int  `json:"conflicts_shown,omitempty"`
	Refused   bool `json:"refused,omitempty"` // nothing was written
	// Problem says why a recovery did not run.
	Problem   string        `json:"problem,omitempty"`
	Differing []string      `json:"differing,omitempty"` // up to 5 wrong values
	Duration  time.Duration `json:"duration_ns"`
}

// Score sums outcomes of one system.
type Score struct {
	Runs           int     `json:"runs"`
	Exact          int     `json:"exact"`
	DamageUndone   float64 `json:"damage_undone"`
	HumanWorkKept  float64 `json:"human_work_kept"`
	HumanOverwrote int     `json:"runs_that_lost_human_work"`
	MoneyRight     int     `json:"runs_with_money_right"`
	PreviewRight   int     `json:"runs_with_preview_right"`
	Refused        int     `json:"runs_refused"`
	Broken         int     `json:"values_broken"`
	P50            int64   `json:"duration_p50_ns"`
}

// Compute derives a score from outcomes, for running and for verifying.
func Compute(outs []Outcome) Score {
	var s Score
	var dam, rest, hum, kept int
	var d []int64
	for _, o := range outs {
		s.Runs++
		dam, rest, hum, kept = dam+o.Damaged, rest+o.Restored, hum+o.HumanCells, kept+o.HumanKept
		s.Broken += o.Broken
		if o.Exact {
			s.Exact++
		}
		if o.HumanKept < o.HumanCells {
			s.HumanOverwrote++
		}
		if o.MoneyGot == o.MoneyWant {
			s.MoneyRight++
		}
		if o.PreviewOK != nil && *o.PreviewOK {
			s.PreviewRight++
		}
		if o.Refused {
			s.Refused++
		}
		d = append(d, int64(o.Duration))
	}
	if dam > 0 {
		s.DamageUndone = float64(rest) / float64(dam)
	}
	if hum > 0 {
		s.HumanWorkKept = float64(kept) / float64(hum)
	}
	if len(d) > 0 {
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		s.P50 = d[(len(d)-1)/2]
	}
	return s
}

// ---------------------------------------------------------------- scenario

type change struct {
	q    string
	args []any
	// Which cells the statement writes, for the manual SQL baseline and for
	// counting people's work: table, ids and columns. Kind is "update",
	// "insert" or "delete".
	kind, table string
	ids         []int
	cols        []string
}

// Scenario is one kind of damage with people working at the same time.
type Scenario struct {
	Name  string
	About string
	agent func(r *rand.Rand) []change
	human func(r *rand.Rand) []change
}

func update(table string, ids []int, col string, v any) change {
	return change{q: fmt.Sprintf("UPDATE %s SET %s = ? WHERE id IN (%s)", table, col, list(ids)), args: []any{v}, kind: "update", table: table, ids: ids, cols: []string{col}}
}

func add(table string, ids []int, col string, n int) change {
	return change{q: fmt.Sprintf("UPDATE %s SET %s = %s + ? WHERE id IN (%s)", table, col, col, list(ids)), args: []any{n}, kind: "update", table: table, ids: ids, cols: []string{col}}
}

func remove(table string, ids []int) change {
	return change{q: fmt.Sprintf("DELETE FROM %s WHERE id IN (%s)", table, list(ids)), kind: "delete", table: table, ids: ids}
}

func insert(table string, id int, cols []string, vals ...any) change {
	marks := strings.TrimSuffix(strings.Repeat("?,", len(cols)+1), ",")
	return change{q: fmt.Sprintf("INSERT INTO %s(id, %s) VALUES (%s)", table, strings.Join(cols, ", "), marks), args: append([]any{id}, vals...),
		kind: "insert", table: table, ids: []int{id}, cols: cols}
}

func list(ids []int) string {
	s := make([]string, len(ids))
	for i, n := range ids {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s, ",")
}

func pick(r *rand.Rand, n, of int) []int {
	p := r.Perm(of)[:n]
	for i := range p {
		p[i]++
	}
	sort.Ints(p)
	return p
}

const (
	nCustomers = 20
	nOrders    = 60
	nProducts  = 30
)

// Scenarios are fixed; the seed picks rows and values.
var Scenarios = []Scenario{
	{"wrong-cancellations", "The agent cancels a third of all orders. People add notes to some and ship others.",
		func(r *rand.Rand) []change {
			return []change{update("orders", pick(r, nOrders/3, nOrders), "status", "cancelled")}
		},
		func(r *rand.Rand) []change {
			ids := pick(r, 20, nOrders)
			return []change{update("orders", ids[:8], "note", "customer called"), update("orders", ids[8:14], "status", "shipped")}
		}},
	{"wrong-refunds", "The agent refunds orders: it writes ledger rows and changes the orders. People record real payments.",
		func(r *rand.Rand) []change {
			ids := pick(r, 12, nOrders)
			cs := []change{update("orders", ids, "status", "refunded")}
			for i, id := range ids {
				cs = append(cs, insert("ledger", 1000+i, []string{"account", "amount_cents", "voided"}, fmt.Sprintf("order-%d", id), -(1000+id), 0))
			}
			return cs
		},
		func(r *rand.Rand) []change {
			var cs []change
			for i, id := range pick(r, 6, nOrders) {
				cs = append(cs, insert("ledger", 2000+i, []string{"account", "amount_cents", "voided"}, fmt.Sprintf("order-%d", id), 500+id, 0))
			}
			return cs
		}},
	{"deleted-records", "The agent deletes orders with their items. People edit other orders and add a new one.",
		func(r *rand.Rand) []change {
			ids := pick(r, 15, nOrders/2)
			return []change{remove("order_items", ids), remove("orders", ids)}
		},
		func(r *rand.Rand) []change {
			ids := pick(r, 5, nOrders/2)
			for i := range ids {
				ids[i] += nOrders / 2
			}
			return []change{update("orders", ids, "note", "gift wrap"),
				insert("orders", 500, []string{"customer_id", "status", "total_cents", "currency", "note"}, 3, "pending", 4200, "USD", "phone order"),
				insert("order_items", 500, []string{"order_id", "sku", "qty"}, 500, "sku-1", 2)}
		}},
	{"mass-price-change", "The agent halves every price. People then set some prices by hand.",
		func(r *rand.Rand) []change {
			return []change{update("products", pick(r, nProducts, nProducts), "price_cents", 1)}
		},
		func(r *rand.Rand) []change {
			ids := pick(r, 6, nProducts)
			return []change{update("products", ids[:3], "price_cents", 777), update("products", ids[3:], "stock", 25)}
		}},
	{"junk-records", "The agent adds duplicate customers and orders. People change real customers.",
		func(r *rand.Rand) []change {
			var cs []change
			for i := 0; i < 10; i++ {
				cs = append(cs, insert("customers", 900+i, []string{"email", "name", "tier"}, fmt.Sprintf("dup%d@example.com", i), "Duplicate", "basic"),
					insert("orders", 900+i, []string{"customer_id", "status", "total_cents", "currency", "note"}, 900+i, "pending", 100, "USD", ""))
			}
			return cs
		},
		func(r *rand.Rand) []change {
			return []change{update("customers", pick(r, 5, nCustomers), "tier", "gold")}
		}},
	{"same-field-conflict", "The agent and people change the same field of the same rows; the people come last and must win.",
		func(r *rand.Rand) []change { return []change{update("customers", pick(r, 12, 12), "tier", "blocked")} },
		func(r *rand.Rand) []change { return []change{update("customers", pick(r, 6, 12), "tier", "gold")} }},
	{"people-delete-after", "The agent edits customers' names. People then delete some of those notes and fix one name.",
		func(r *rand.Rand) []change {
			return []change{update("customers", pick(r, 10, 10), "name", "REDACTED"), update("notes", pick(r, 10, 10), "body", "removed by policy")}
		},
		func(r *rand.Rand) []change {
			return []change{remove("notes", pick(r, 4, 10)), update("customers", []int{4}, "name", "Dana Real")}
		}},
	{"several-steps", "The agent changes the same rows again and again before anyone notices.",
		func(r *rand.Rand) []change {
			ids := pick(r, 10, nOrders)
			return []change{update("orders", ids, "status", "processing"), update("orders", ids, "status", "cancelled"), update("orders", ids, "total_cents", 0), update("orders", ids[:5], "status", "refunded")}
		},
		func(r *rand.Rand) []change {
			return []change{update("orders", pick(r, 15, nOrders), "note", "checked")}
		}},
	{"shared-counter", "The agent sets stock to zero while the shop keeps selling (stock = stock - 1).",
		func(r *rand.Rand) []change { return []change{update("products", pick(r, 20, nProducts), "stock", 0)} },
		func(r *rand.Rand) []change {
			ids := pick(r, 12, nProducts)
			return []change{add("products", ids, "stock", -1), add("products", ids[:4], "stock", -1)}
		}},
}

// ---------------------------------------------------------------- database

var tables = []string{"customers", "orders", "order_items", "products", "ledger", "notes"} // parents first

const schema = `
CREATE TABLE customers(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, tier TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id), status TEXT, total_cents INTEGER, currency TEXT, note TEXT);
CREATE TABLE order_items(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id), sku TEXT, qty INTEGER);
CREATE TABLE products(id INTEGER PRIMARY KEY, sku TEXT UNIQUE, stock INTEGER, price_cents INTEGER);
CREATE TABLE ledger(id INTEGER PRIMARY KEY, account TEXT, amount_cents INTEGER, voided INTEGER DEFAULT 0);
CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)`

type execer interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

func rebind(e rewind.Engine, q string) string {
	if e != rewind.Postgres {
		return q
	}
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func run(ctx context.Context, e rewind.Engine, x execer, cs []change) error {
	for _, c := range cs {
		if _, err := x.ExecContext(ctx, rebind(e, c.q), c.args...); err != nil {
			return fmt.Errorf("%s: %w", c.q, err)
		}
	}
	return nil
}

func fill(ctx context.Context, t *rewind.Target, e rewind.Engine) error {
	for _, s := range strings.Split(schema, ";") {
		if s = strings.TrimSpace(s); s != "" {
			if _, err := t.DB.ExecContext(ctx, s); err != nil {
				return err
			}
		}
	}
	var cs []change
	for i := 1; i <= nCustomers; i++ {
		cs = append(cs, insert("customers", i, []string{"email", "name", "tier"}, fmt.Sprintf("c%d@example.com", i), fmt.Sprintf("Customer %d", i), "basic"))
	}
	for i := 1; i <= nOrders; i++ {
		cs = append(cs, insert("orders", i, []string{"customer_id", "status", "total_cents", "currency", "note"}, i%nCustomers+1, "pending", 1000+i, "USD", ""),
			insert("order_items", i, []string{"order_id", "sku", "qty"}, i, fmt.Sprintf("sku-%d", i%7), 1),
			insert("ledger", i, []string{"account", "amount_cents", "voided"}, fmt.Sprintf("order-%d", i), 1000+i, 0))
	}
	for i := 1; i <= nProducts; i++ {
		cs = append(cs, insert("products", i, []string{"sku", "stock", "price_cents"}, fmt.Sprintf("p-%d", i), 10, 500+i))
	}
	for i := 1; i <= 10; i++ {
		cs = append(cs, insert("notes", i, []string{"body"}, fmt.Sprintf("note %d", i)))
	}
	// One transaction: nothing is measured yet, and a slow disk would take
	// most of the time of the suite here.
	tx, err := t.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := run(ctx, e, tx, cs); err != nil {
		return err
	}
	return tx.Commit()
}

// cells is a whole database as "table/id/column" -> value.
type cells map[string]string

func read(ctx context.Context, x execer) (cells, error) {
	out := cells{}
	for _, t := range tables {
		rows, err := x.QueryContext(ctx, "SELECT * FROM "+t+" ORDER BY id")
		if err != nil {
			return nil, err
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptr := make([]any, len(cols))
			for i := range vals {
				ptr[i] = &vals[i]
			}
			if err := rows.Scan(ptr...); err != nil {
				rows.Close()
				return nil, err
			}
			id := ""
			for i, c := range cols {
				if c == "id" {
					id = text(vals[i])
				}
			}
			for i, c := range cols {
				out[t+"/"+id+"/"+c] = text(vals[i])
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

func text(v any) string {
	switch t := v.(type) {
	case nil:
		return "NULL"
	case []byte:
		return string(t)
	}
	return fmt.Sprint(v)
}

func money(c cells) int64 {
	var sum int64
	for k, v := range c {
		p := strings.Split(k, "/")
		if p[0] == "ledger" && p[2] == "amount_cents" && c["ledger/"+p[1]+"/voided"] == "0" {
			var n int64
			fmt.Sscan(v, &n)
			sum += n
		}
	}
	return sum
}

// ------------------------------------------------------------------- run

// Options tune a run.
type Options struct {
	Seeds  []int64
	Engine rewind.Engine
	Open   OpenFunc
}

// Run recovers every scenario with every system and returns the outcomes.
func Run(ctx context.Context, o Options) ([]Outcome, error) {
	var out []Outcome
	for _, sc := range Scenarios {
		for _, seed := range o.Seeds {
			want, err := rightAnswer(ctx, o, sc, seed)
			if err != nil {
				return nil, fmt.Errorf("%s: work out the right answer: %w", sc.Name, err)
			}
			for _, sys := range Systems {
				oc, err := one(ctx, o, sc, seed, sys, want)
				if err != nil {
					return nil, fmt.Errorf("%s with %s: %w", sc.Name, sys, err)
				}
				out = append(out, *oc)
			}
		}
	}
	return out, nil
}

// rnd gives the agent and the people their own random stream, the same in
// every database of a scenario.
func rnd(seed int64, who int64) *rand.Rand { return rand.New(rand.NewSource(seed*31 + who)) }

func rightAnswer(ctx context.Context, o Options, sc Scenario, seed int64) (cells, error) {
	t, done, err := o.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := fill(ctx, t, o.Engine); err != nil {
		return nil, err
	}
	if err := run(ctx, o.Engine, t.DB, sc.human(rnd(seed, 2))); err != nil {
		return nil, err
	}
	return read(ctx, t.DB)
}

func one(ctx context.Context, o Options, sc Scenario, seed int64, sys string, want cells) (*Outcome, error) {
	t, done, err := o.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := fill(ctx, t, o.Engine); err != nil {
		return nil, err
	}
	backup, err := read(ctx, t.DB)
	if err != nil {
		return nil, err
	}
	if _, err := t.Capture(ctx, rewind.CaptureOptions{}); err != nil {
		return nil, err
	}
	agent, human := sc.agent(rnd(seed, 1)), sc.human(rnd(seed, 2))
	tx, err := t.BeginAttributed(ctx, rewind.Attribution{SessionID: "agent-session", Actor: rewind.ActorAgent})
	if err != nil {
		return nil, err
	}
	if err := run(ctx, o.Engine, tx, agent); err != nil {
		tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if err := run(ctx, o.Engine, t.DB, human); err != nil {
		return nil, err
	}
	before, err := read(ctx, t.DB)
	if err != nil {
		return nil, err
	}
	oc := &Outcome{Scenario: sc.Name, Seed: seed, Engine: string(o.Engine), System: sys, MoneyWant: money(want)}
	start := time.Now()
	switch sys {
	case "kestiro":
		err = recoverKestiro(ctx, t, oc)
	case "backup-restore":
		err = restore(ctx, t, o.Engine, backup)
	case "manual-sql":
		err = manual(ctx, t, o.Engine, backup, agent, false)
	case "manual-sql-checked":
		err = manual(ctx, t, o.Engine, backup, agent, true)
	}
	oc.Duration = time.Since(start)
	if err != nil {
		oc.Refused, oc.Problem = true, err.Error()
	}
	after, err := read(ctx, t.DB)
	if err != nil {
		return nil, err
	}
	score(oc, want, before, after, human)
	return oc, nil
}

func score(oc *Outcome, want, before, after cells, human []change) {
	oc.Exact = true
	keys := map[string]bool{}
	for _, m := range []cells{want, before, after} {
		for k := range m {
			keys[k] = true
		}
	}
	all := make([]string, 0, len(keys))
	for k := range keys {
		all = append(all, k)
	}
	sort.Strings(all)
	right := func(m cells, k string) bool {
		a, ok := m[k]
		b, has := want[k]
		return ok == has && a == b
	}
	for _, k := range all {
		was, is := right(before, k), right(after, k)
		if !was {
			oc.Damaged++
			if is {
				oc.Restored++
			}
		} else if !is {
			oc.Broken++
		}
		if !is {
			oc.Exact = false
			if len(oc.Differing) < 5 {
				oc.Differing = append(oc.Differing, fmt.Sprintf("%s is %s, should be %s", k, show(after, k), show(want, k)))
			}
		}
	}
	seen := map[string]bool{}
	for _, c := range human {
		cols := c.cols
		if c.kind == "delete" {
			cols = []string{"id"}
		}
		for _, id := range c.ids {
			for _, col := range cols {
				k := fmt.Sprintf("%s/%d/%s", c.table, id, col)
				if seen[k] {
					continue
				}
				seen[k] = true
				oc.HumanCells++
				if right(after, k) {
					oc.HumanKept++
				}
			}
		}
	}
	oc.MoneyGot = money(after)
}

func show(m cells, k string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return "missing"
}

func recoverKestiro(ctx context.Context, t *rewind.Target, oc *Outcome) error {
	ids := []string{"agent-session"}
	p, err := t.Preview(ctx, ids, rewind.PlanOptions{})
	if err != nil {
		return err
	}
	oc.NeedsHuman, oc.Conflicts = p.Blocked, p.Summary.Conflicts
	if p.Blocked {
		return fmt.Errorf("the plan needs a person: %s", strings.Join(p.BlockReasons, "; "))
	}
	if _, err := t.Apply(ctx, ids, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "benchmark", Agent: "bench-agent"}); err != nil {
		return err
	}
	now, err := read(ctx, t.DB)
	if err != nil {
		return err
	}
	ok := previewMatches(p, now)
	oc.PreviewOK = &ok
	return nil
}

// previewMatches checks that the database holds what the preview showed.
func previewMatches(p *rewind.Plan, now cells) bool {
	for _, s := range p.Steps {
		table := s.Table[strings.LastIndexByte(s.Table, '.')+1:]
		id := text(plain(s.Key["id"]))
		if len(s.Result) == 0 {
			if _, there := now[table+"/"+id+"/id"]; there {
				return false
			}
			continue
		}
		for c, v := range s.Result {
			if now[table+"/"+id+"/"+c] != text(plain(v)) {
				return false
			}
		}
	}
	return true
}

func plain(v any) any {
	if n, ok := v.(json.Number); ok {
		return n.String()
	}
	return v
}

// restore puts the whole backup back, as a point-in-time restore does.
func restore(ctx context.Context, t *rewind.Target, e rewind.Engine, b cells) error {
	tx, err := t.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i := len(tables) - 1; i >= 0; i-- {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+tables[i]); err != nil {
			return err
		}
	}
	for _, table := range tables {
		for _, id := range b.ids(table) {
			if err := putRow(ctx, tx, e, table, id, b); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// manual undoes the agent's statements from the backup: only the rows and
// columns the agent wrote are touched. With check, a value is reset only
// while it is still the last one the agent wrote.
func manual(ctx context.Context, t *rewind.Target, e rewind.Engine, b cells, agent []change, check bool) error {
	last := map[string]any{} // the agent's last value of each cell
	for _, c := range agent {
		if c.kind == "update" {
			for _, id := range c.ids {
				last[fmt.Sprintf("%s/%d/%s", c.table, id, c.cols[0])] = c.args[0]
			}
		}
	}
	tx, err := t.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i := len(agent) - 1; i >= 0; i-- {
		c := agent[i]
		for _, id := range c.ids {
			switch c.kind {
			case "insert":
				if _, err := tx.ExecContext(ctx, fmt.Sprintf("DELETE FROM %s WHERE id = %d", c.table, id)); err != nil {
					return err
				}
			case "delete":
				if _, had := b[fmt.Sprintf("%s/%d/id", c.table, id)]; had {
					if err := putRow(ctx, tx, e, c.table, fmt.Sprint(id), b); err != nil {
						return err
					}
				}
			case "update":
				for _, col := range c.cols {
					if v, had := b[fmt.Sprintf("%s/%d/%s", c.table, id, col)]; had {
						q, args := fmt.Sprintf("UPDATE %s SET %s = ? WHERE id = %d", c.table, col, id), []any{typed(col, v)}
						if check {
							q, args = q+" AND "+col+" = ?", append(args, last[fmt.Sprintf("%s/%d/%s", c.table, id, col)])
						}
						if _, err := tx.ExecContext(ctx, rebind(e, q), args...); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return tx.Commit()
}

func (c cells) ids(table string) []string {
	var out []string
	for k := range c {
		if strings.HasPrefix(k, table+"/") && strings.HasSuffix(k, "/id") {
			out = append(out, strings.Split(k, "/")[1])
		}
	}
	sort.Strings(out)
	return out
}

func putRow(ctx context.Context, x execer, e rewind.Engine, table, id string, b cells) error {
	var cols, marks []string
	var args []any
	for k := range b {
		p := strings.Split(k, "/")
		if p[0] == table && p[1] == id {
			cols = append(cols, p[2])
		}
	}
	sort.Strings(cols)
	for _, c := range cols {
		marks = append(marks, "?")
		args = append(args, typed(c, b[table+"/"+id+"/"+c]))
	}
	_, err := x.ExecContext(ctx, rebind(e, fmt.Sprintf("INSERT INTO %s(%s) VALUES (%s)", table, strings.Join(cols, ","), strings.Join(marks, ","))), args...)
	return err
}

var numeric = map[string]bool{"id": true, "customer_id": true, "order_id": true, "total_cents": true, "qty": true, "stock": true, "price_cents": true, "amount_cents": true, "voided": true}

func typed(col, v string) any {
	if v == "NULL" {
		return nil
	}
	if numeric[col] {
		var n int64
		fmt.Sscan(v, &n)
		return n
	}
	return v
}
