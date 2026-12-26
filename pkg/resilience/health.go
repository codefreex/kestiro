// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// Health looks for data that contradicts itself in a recorded database.
type Health struct {
	Place string `json:"place"`
	// Rules are the company's own: each returns the rows that are wrong.
	Rules []Rule `json:"rules"`
	// Ignore are tables, or table.column, that are not looked at.
	Ignore []string `json:"ignore"`
}

// Fault is one contradiction in one table.
type Fault struct {
	Rule     string        `json:"rule"`
	Table    string        `json:"table"`
	Column   string        `json:"column"`
	Title    string        `json:"title"`
	Detail   string        `json:"detail"`
	Fix      string        `json:"fix"`
	Rows     int64         `json:"rows"`
	Of       int64         `json:"of"`
	Examples []string      `json:"examples"`
	Severity core.Severity `json:"severity"`
	// Sure is false when Kestiro worked out the rule from the names of the
	// columns, or from what most rows have in common.
	Sure    bool   `json:"sure"`
	Finding string `json:"finding_id,omitempty"`
	// FindingUID is its id, which no other project uses.
	FindingUID string `json:"finding_uid,omitempty"`
}

// HealthResult is what a data health check saw.
type HealthResult struct {
	Tables  int      `json:"tables"`
	Rows    int64    `json:"rows"`
	Checks  int      `json:"checks"`
	Faults  []Fault  `json:"faults"`
	Skipped []string `json:"skipped"`
}

func (h *Health) check(ctx context.Context, e *Engine) error {
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	if _, err := l.Source(ctx, h.Place); err != nil {
		return core.Usage("no recorded database is named %q; add it with kestiro recover capture", h.Place)
	}
	if len(h.Rules) > 50 {
		return core.Usage("a data health check takes at most 50 rules of your own")
	}
	for _, r := range h.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return core.Usage("give every rule a name")
		}
		if err := readOnlySQL(r.SQL); err != nil {
			return core.Usage("rule %q: %v", r.Name, err)
		}
	}
	return nil
}

func (e *Engine) health(ctx context.Context, it Item, h *Health) (any, []Issue, string, error) {
	l, err := e.local(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	src, err := l.Source(ctx, h.Place)
	if err != nil {
		return nil, nil, "", err
	}
	r, err := openReader(ctx, src)
	if err != nil {
		return nil, nil, "", err
	}
	defer r.close()
	if err := r.shape(ctx); err != nil {
		return nil, nil, "", err
	}
	k := &examiner{r: r, res: &HealthResult{Faults: []Fault{}, Skipped: []string{}}, skip: map[string]bool{}, count: map[*table]int64{}, now: e.now()}
	for _, x := range h.Ignore {
		k.skip[strings.ToLower(strings.TrimSpace(x))] = true
	}
	for _, t := range r.tables {
		if ctx.Err() != nil {
			return nil, nil, "", context.Cause(ctx)
		}
		if k.skip[strings.ToLower(t.full())] {
			continue
		}
		n, err := r.number(ctx, "SELECT COUNT(*) FROM "+r.name(t))
		if err != nil {
			k.res.Skipped = append(k.res.Skipped, t.full()+": "+plain(err))
			continue
		}
		k.count[t] = n
		k.res.Tables++
		k.res.Rows += n
		if n == 0 {
			continue
		}
		e.say("Looking at %s", t.full())
		k.links(ctx, t)
		k.doubles(ctx, t)
		k.dates(ctx, t)
		k.negatives(ctx, t)
	}
	for _, t := range r.tables {
		if k.count[t] > 0 {
			k.totals(ctx, t)
		}
	}
	for _, x := range h.Rules {
		k.own(ctx, x)
	}
	if ctx.Err() != nil {
		return nil, nil, "", context.Cause(ctx)
	}
	res := k.res
	sort.SliceStable(res.Faults, func(i, j int) bool { return res.Faults[i].Severity.Rank() > res.Faults[j].Severity.Rank() })
	var issues []Issue
	bad := int64(0)
	for _, f := range res.Faults {
		on := f.Table
		if f.Column != "" {
			on += "." + f.Column
		}
		why := f.Detail
		if len(f.Examples) > 0 {
			why += " For example: " + strings.Join(f.Examples, ", ") + "."
		}
		issues = append(issues, Issue{Rule: "data-" + f.Rule, Title: f.Title, On: orElse(on, "rule"), Why: why, Fix: f.Fix, Severity: f.Severity, CWE: "CWE-1288"})
		bad += f.Rows
	}
	sum := fmt.Sprintf("Looked at %s with %s: nothing contradicts itself.", plural(res.Tables, "table", "tables"), plural(int(res.Rows), "row", "rows"))
	if len(res.Faults) > 0 {
		sum = fmt.Sprintf("Looked at %s with %s: %s in %s.", plural(res.Tables, "table", "tables"), plural(int(res.Rows), "row", "rows"), plural(len(res.Faults), "problem", "problems"), plural(int(bad), "row", "rows"))
	}
	return res, issues, sum, nil
}

type examiner struct {
	r     *reader
	res   *HealthResult
	skip  map[string]bool
	count map[*table]int64
	now   time.Time
}

func (k *examiner) ignored(t *table, col string) bool {
	return k.skip[strings.ToLower(t.full()+"."+col)] || k.skip["*."+strings.ToLower(col)]
}

// key is the expression that names a row for people: its key, never other
// data, which could be about a person.
func (k *examiner) key(t *table, alias string) string {
	if len(t.PK) != 1 {
		return ""
	}
	return k.r.text(alias + k.r.q(t.PK[0]))
}

// find counts rows that are wrong and names a few.
func (k *examiner) find(ctx context.Context, f Fault, t *table, alias, from string) {
	k.res.Checks++
	n, err := k.r.number(ctx, "SELECT COUNT(*) FROM "+from)
	if err != nil {
		if ctx.Err() == nil && len(k.res.Skipped) < 50 {
			k.res.Skipped = append(k.res.Skipped, f.Table+": "+plain(err))
		}
		return
	}
	if n == 0 {
		return
	}
	if key := k.key(t, alias); key != "" {
		if _, rows, err := k.r.rows(ctx, 5, "SELECT "+key+" FROM "+from+" ORDER BY 1 LIMIT 5"); err == nil {
			for _, x := range rows {
				f.Examples = append(f.Examples, t.Name+" "+x[0])
			}
		}
	}
	f.Rows, f.Of = n, k.count[t]
	if f.Examples == nil {
		f.Examples = []string{}
	}
	f.Detail = strings.ReplaceAll(f.Detail, "{n}", plural(int(n), "row", "rows"))
	k.res.Faults = append(k.res.Faults, f)
}

// links finds rows that point at a row that is not there.
func (k *examiner) links(ctx context.Context, t *table) {
	r := k.r
	have := map[string]bool{}
	list := append([]link{}, t.FKs...)
	for _, f := range t.FKs {
		have[strings.ToLower(f.Column)] = true
	}
	for _, c := range t.Cols {
		name := strings.ToLower(c.Name)
		if have[name] || !strings.HasSuffix(name, "_id") || len(t.PK) == 1 && strings.EqualFold(t.PK[0], c.Name) {
			continue
		}
		if to := k.pointsAt(t, strings.TrimSuffix(name, "_id"), c.Type); to != nil {
			list = append(list, link{Column: c.Name, Table: to.full(), Ref: to.PK[0]})
		}
	}
	for _, f := range list {
		to := r.table(f.Table)
		if to == nil || k.ignored(t, f.Column) || k.skip[strings.ToLower(to.full())] {
			continue
		}
		ref := orElse(f.Ref, first(to.PK))
		if ref == "" {
			continue
		}
		a, b := "c."+r.q(f.Column), "p."+r.q(ref)
		if x, y := t.col(f.Column), to.col(ref); x == nil || y == nil {
			continue
		} else if !sameFamily(x.Type, y.Type) {
			a, b = r.text(a), r.text(b)
		}
		extra := ""
		if !f.Declared && numeric(t.col(f.Column).Type) {
			extra = " AND " + a + " <> 0" // programs write 0 for "none"
		}
		fault := Fault{Rule: "orphan", Table: t.full(), Column: f.Column, Title: "Rows point at something that is gone", Severity: core.SevMedium, Sure: f.Declared,
			Detail: fmt.Sprintf("{n} in %s name a row of %s that does not exist.", t.full(), to.full()),
			Fix:    fmt.Sprintf("Find out what removed the rows of %s. Bring them back, or remove what points at them, and add a foreign key so it cannot happen again.", to.full())}
		if f.Declared {
			fault.Severity = core.SevHigh
			fault.Fix = fmt.Sprintf("The database has a rule against this that was switched off for a while, for example during an import. Bring the rows of %s back, or remove what points at them.", to.full())
		}
		before := len(k.res.Faults)
		k.find(ctx, fault, t, "c.", fmt.Sprintf("%s c WHERE %s IS NOT NULL%s AND NOT EXISTS (SELECT 1 FROM %s p WHERE %s = %s)", r.name(t), a, extra, r.name(to), b, a))
		// When most rows point at nothing, the names only look alike.
		if len(k.res.Faults) > before && !f.Declared {
			if x := &k.res.Faults[before]; x.Rows*2 > x.Of {
				k.res.Faults = k.res.Faults[:before]
			}
		}
	}
}

func first(l []string) string {
	if len(l) == 1 {
		return l[0]
	}
	return ""
}

// pointsAt finds the table that a column like customer_id is about.
func (k *examiner) pointsAt(t *table, what, typ string) *table {
	for _, n := range []string{what, what + "s", what + "es", strings.TrimSuffix(what, "y") + "ies"} {
		for _, o := range k.r.tables {
			if strings.EqualFold(o.Name, n) && o.Schema == t.Schema && len(o.PK) == 1 && o != t {
				if c := o.col(o.PK[0]); c != nil && sameFamily(c.Type, typ) {
					return o
				}
			}
		}
	}
	return nil
}

func numeric(t string) bool {
	for _, w := range []string{"int", "numeric", "decimal", "double", "real", "float", "money", "serial"} {
		if strings.Contains(t, w) {
			return true
		}
	}
	return false
}

func dated(t string) bool { return strings.Contains(t, "timestamp") || strings.Contains(t, "date") }

func sameFamily(a, b string) bool {
	switch {
	case numeric(a) && numeric(b), a == b:
		return true
	case strings.Contains(a, "char") || strings.Contains(a, "text"):
		return strings.Contains(b, "char") || strings.Contains(b, "text")
	}
	return false
}

// single are columns whose value belongs to one row only.
var single = map[string]string{"email": "e-mail address", "email_address": "e-mail address", "user_email": "e-mail address", "username": "user name", "sku": "product number",
	"order_number": "order number", "invoice_number": "invoice number", "stripe_id": "Stripe number", "stripe_charge_id": "Stripe payment", "stripe_payment_id": "Stripe payment",
	"payment_intent_id": "Stripe payment", "payment_intent": "Stripe payment", "charge_id": "payment", "transaction_id": "payment", "payment_reference": "payment", "external_id": "number in another system"}

// doubles finds values that should be there once.
func (k *examiner) doubles(ctx context.Context, t *table) {
	r := k.r
	for _, c := range t.Cols {
		what := single[strings.ToLower(c.Name)]
		if what == "" || k.ignored(t, c.Name) || strings.Contains(c.Type, "json") {
			continue
		}
		mail := strings.Contains(what, "mail")
		if mail && !isPeople(t.Name) {
			continue // an order may repeat the address of its customer
		}
		one := false
		for _, u := range t.Unique {
			one = one || len(u) == 1 && strings.EqualFold(u[0], c.Name)
		}
		if one && !mail {
			continue // the database already keeps it so
		}
		x := r.text(r.q(c.Name))
		v := "LOWER(TRIM(" + x + "))"
		sub := fmt.Sprintf("SELECT %s FROM %s WHERE %s IS NOT NULL AND TRIM(%s) <> '' GROUP BY %s HAVING COUNT(*) > 1", v, r.name(t), r.q(c.Name), x, v)
		before := len(k.res.Faults)
		k.find(ctx, Fault{Rule: "duplicate", Table: t.full(), Column: c.Name, Title: "The same " + what + " is there more than once", Severity: sevIf(strings.Contains(what, "payment"), core.SevHigh, core.SevMedium), Sure: false,
			Detail: fmt.Sprintf("{n} of %s share a %s with another row.", t.full(), what),
			Fix:    "Decide which row is the right one, move what belongs to the others there, and add a unique rule to the column."}, t, "", fmt.Sprintf("%s WHERE LOWER(TRIM(%s)) IN (%s)", r.name(t), x, sub))
		if len(k.res.Faults) > before && k.res.Faults[before].Rows*2 > k.res.Faults[before].Of && k.count[t] > 10 {
			k.res.Faults = k.res.Faults[:before] // repeated by design
		}
	}
}

func isPeople(name string) bool {
	n := strings.ToLower(name)
	for _, w := range []string{"user", "customer", "client", "member", "account", "contact", "subscriber", "person", "people", "employee"} {
		if strings.HasPrefix(n, w) || strings.HasSuffix(n, "_"+w) || strings.HasSuffix(n, "_"+w+"s") {
			return true
		}
	}
	return false
}

func sevIf(c bool, a, b core.Severity) core.Severity {
	if c {
		return a
	}
	return b
}

// dates finds moments that cannot be.
func (k *examiner) dates(ctx context.Context, t *table) {
	r := k.r
	lit := func(tm time.Time) string { return "'" + tm.UTC().Format("2006-01-02 15:04:05") + "'" }
	tomorrow, begin := lit(k.now.Add(26*time.Hour)), "'1970-01-02 00:00:00'"
	pairs := [][2]string{{"created_at", "updated_at"}, {"start_at", "end_at"}, {"starts_at", "ends_at"}, {"start_date", "end_date"}, {"started_at", "finished_at"}, {"started_at", "ended_at"},
		{"valid_from", "valid_to"}, {"ordered_at", "shipped_at"}, {"created_at", "shipped_at"}, {"shipped_at", "delivered_at"}, {"check_in", "check_out"}, {"created_at", "paid_at"}}
	ok := func(name string) *column {
		c := t.col(name)
		if c == nil || k.ignored(t, c.Name) || !dated(c.Type) && !(r.engine == rewind.SQLite && (c.Type == "text" || c.Type == "")) {
			return nil
		}
		return c
	}
	for _, c := range t.Cols {
		n := strings.ToLower(c.Name)
		if ok(c.Name) == nil || !dated(c.Type) && !strings.HasSuffix(n, "_at") && !strings.HasSuffix(n, "_date") {
			continue
		}
		q := r.q(c.Name)
		past := false
		for _, w := range []string{"created", "updated", "paid", "shipped", "ordered", "delivered", "birth", "born", "refunded", "registered", "last_login", "completed", "finished"} {
			past = past || strings.Contains(n, w)
		}
		if past {
			k.find(ctx, Fault{Rule: "date-future", Table: t.full(), Column: c.Name, Title: "Something happened in the future", Severity: core.SevMedium, Sure: true,
				Detail: fmt.Sprintf("{n} of %s have a %s that has not come yet.", t.full(), c.Name), Fix: "Look for a program with a wrong clock or time zone, or a day and month that were swapped, and correct the rows."}, t, "", fmt.Sprintf("%s WHERE %s > %s", r.name(t), q, tomorrow))
		}
		if past && !strings.Contains(n, "birth") && !strings.Contains(n, "born") {
			old := fmt.Sprintf("%s < %s", q, begin)
			if r.engine == rewind.SQLite {
				old += " AND " + q + " <> ''"
			}
			k.find(ctx, Fault{Rule: "date-empty", Table: t.full(), Column: c.Name, Title: "A date is empty or before computers", Severity: core.SevLow, Sure: true,
				Detail: fmt.Sprintf("{n} of %s have a %s before 1970.", t.full(), c.Name), Fix: "A program wrote a date it did not know. Correct the rows, or allow the column to be empty."}, t, "", fmt.Sprintf("%s WHERE %s", r.name(t), old))
		}
	}
	for _, p := range pairs {
		a, b := ok(p[0]), ok(p[1])
		if a == nil || b == nil {
			continue
		}
		k.find(ctx, Fault{Rule: "date-order", Table: t.full(), Column: b.Name, Title: "Something ended before it began", Severity: core.SevMedium, Sure: true,
			Detail: fmt.Sprintf("{n} of %s have a %s before their %s.", t.full(), b.Name, a.Name), Fix: "Look for a program that writes the two in the wrong order or time zone, and correct the rows."}, t, "",
			fmt.Sprintf("%s WHERE %s IS NOT NULL AND %s IS NOT NULL AND %s < %s", r.name(t), r.q(a.Name), r.q(b.Name), r.q(b.Name), r.q(a.Name)))
	}
}

// negatives finds amounts below zero where there are none.
func (k *examiner) negatives(ctx context.Context, t *table) {
	for _, c := range t.Cols {
		n := strings.ToLower(c.Name)
		is := false
		for _, w := range []string{"quantity", "qty", "stock", "stock_quantity", "price", "unit_price", "price_cents", "age", "weight", "total", "total_cents"} {
			is = is || n == w
		}
		if !is || !numeric(c.Type) || k.ignored(t, c.Name) {
			continue
		}
		before := len(k.res.Faults)
		k.find(ctx, Fault{Rule: "negative", Table: t.full(), Column: c.Name, Title: "An amount is below zero", Severity: core.SevMedium, Sure: false,
			Detail: fmt.Sprintf("{n} of %s have a %s below zero.", t.full(), c.Name), Fix: "Look at what wrote these rows. If it is meant so, for example for returns, leave the column out of this check."}, t, "", fmt.Sprintf("%s WHERE %s < 0", k.r.name(t), k.r.q(c.Name)))
		if len(k.res.Faults) > before && k.res.Faults[before].Rows*5 > k.res.Faults[before].Of && k.count[t] > 10 {
			k.res.Faults = k.res.Faults[:before] // meant so
		}
	}
}

var (
	totalNames = []string{"total_cents", "total", "total_amount", "amount_cents", "amount", "grand_total", "total_price"}
	subNames   = []string{"subtotal_cents", "subtotal", "items_total", "items_total_cents"}
	addNames   = []string{"tax", "tax_cents", "tax_amount", "shipping", "shipping_cents", "shipping_amount", "fee", "fee_cents", "tip", "tip_cents"}
	lessNames  = []string{"discount", "discount_cents", "discount_amount", "discount_total"}
	qtyNames   = []string{"quantity", "qty", "count", "units"}
	unitNames  = []string{"unit_price_cents", "unit_price", "price_cents", "price", "unit_amount"}
	lineNames  = []string{"line_total_cents", "line_total", "total_cents", "total", "amount_cents", "amount"}
)

func firstOf(t *table, names []string) string {
	for _, n := range names {
		if c := t.col(n); c != nil && numeric(c.Type) {
			return c.Name
		}
	}
	return ""
}

// totals compares a total with the sum of its lines. What belongs in the
// total is learned: when nearly every row follows one sum, the others are
// wrong; when none does, Kestiro does not know the rule and says nothing.
func (k *examiner) totals(ctx context.Context, child *table) {
	r := k.r
	qty, unit, line := firstOf(child, qtyNames), firstOf(child, unitNames), firstOf(child, lineNames)
	links := append([]link{}, child.FKs...)
	for _, c := range child.Cols {
		if n := strings.ToLower(c.Name); strings.HasSuffix(n, "_id") {
			if to := k.pointsAt(child, strings.TrimSuffix(n, "_id"), c.Type); to != nil {
				links = append(links, link{Column: c.Name, Table: to.full(), Ref: to.PK[0]})
			}
		}
	}
	done := map[*table]bool{}
	for _, f := range links {
		p := r.table(f.Table)
		if p == nil || done[p] || len(p.PK) != 1 || p == child {
			continue
		}
		done[p] = true
		total, sub := firstOf(p, totalNames), firstOf(p, subNames)
		if total == "" && sub == "" {
			continue
		}
		var sums []string
		if qty != "" && unit != "" {
			sums = append(sums, "SUM(i."+r.q(qty)+" * i."+r.q(unit)+")")
		}
		if line != "" && line != unit {
			sums = append(sums, "SUM(i."+r.q(line)+")")
		}
		var adds, less string
		for _, n := range addNames {
			if c := p.col(n); c != nil && numeric(c.Type) {
				adds += " + COALESCE(p." + r.q(c.Name) + ",0)"
			}
		}
		for _, n := range lessNames {
			if c := p.col(n); c != nil && numeric(c.Type) {
				less += " - COALESCE(p." + r.q(c.Name) + ",0)"
			}
		}
		join := fmt.Sprintf("%s p JOIN (SELECT %s AS k, {sum} AS s FROM %s i GROUP BY %s) l ON l.k = p.%s", r.name(p), r.q(f.Column), r.name(child), r.q(f.Column), r.q(orElse(f.Ref, p.PK[0])))
		for _, col := range []string{sub, total} {
			if col == "" || k.ignored(p, col) {
				continue
			}
			extra := []string{""}
			if col == total {
				extra = []string{"", adds, adds + less, less}
			}
			best, bestBad, bestAll := "", int64(0), int64(0)
			tried := map[string]bool{}
			for _, sum := range sums {
				from := strings.Replace(join, "{sum}", sum, 1)
				all, err := r.number(ctx, "SELECT COUNT(*) FROM "+from)
				if err != nil || all < 3 {
					continue
				}
				for _, x := range extra {
					cond := fmt.Sprintf("ABS(p.%s - (l.s%s)) > 0.011", r.q(col), x)
					if tried[sum+cond] {
						continue
					}
					tried[sum+cond] = true
					bad, err := r.number(ctx, "SELECT COUNT(*) FROM "+from+" WHERE "+cond)
					if err == nil && (best == "" || bad < bestBad) {
						best, bestBad, bestAll = from+" WHERE "+cond, bad, all
					}
				}
			}
			// At least four of five rows must follow the sum.
			if best == "" || bestBad*5 > bestAll {
				continue
			}
			k.find(ctx, Fault{Rule: "total", Table: p.full(), Column: col, Title: "A total does not add up", Severity: core.SevHigh, Sure: false,
				Detail: fmt.Sprintf("{n} of %s have a %s that is not the sum of their rows in %s. The other %d follow that sum.", p.full(), col, child.full(), bestAll-bestBad),
				Fix:    fmt.Sprintf("Compare these rows with %s. Something changed a line or the total without the other.", child.full())}, p, "p.", best)
		}
	}
}

// own runs a rule of the company.
func (k *examiner) own(ctx context.Context, x Rule) {
	k.res.Checks++
	q := strings.TrimRight(strings.TrimSpace(x.SQL), "; \n")
	cols, rows, err := k.r.rows(ctx, 1000, q)
	if err != nil {
		k.res.Skipped = append(k.res.Skipped, "rule "+x.Name+": "+plain(err))
		return
	}
	if len(rows) == 0 {
		return
	}
	f := Fault{Rule: "own", Table: x.Name, Title: "A rule of yours is broken", Severity: core.SevMedium, Sure: true, Rows: int64(len(rows)), Of: int64(len(rows)), Examples: []string{},
		Detail: fmt.Sprintf("The rule returned %s.", plural(len(rows), "row", "rows")), Fix: "Look at the rows the rule returns and correct them."}
	if len(rows) == 1000 {
		f.Detail = "The rule returned 1000 rows or more."
	}
	for _, r := range rows[:min(len(rows), 5)] {
		f.Examples = append(f.Examples, cols[0]+" "+r[0])
	}
	k.res.Faults = append(k.res.Faults, f)
}
