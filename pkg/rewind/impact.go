// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
)

// MoneyImpact is the money a recovery changes in one currency.
type MoneyImpact struct {
	Currency string `json:"currency"`
	// ChangedMinor is the sum of absolute amount changes, in minor units.
	ChangedMinor int64 `json:"changed_minor"`
	// NetMinor is the net change of all amounts (result minus now).
	NetMinor int64 `json:"net_minor"`
	// AgentMinor is the net change the sessions made (now minus before).
	AgentMinor int64 `json:"agent_minor"`
	Rows       int   `json:"rows"`
}

// Impact is the customer and revenue impact of an incident (REC-011).
type Impact struct {
	Tables    map[string]int `json:"tables"`
	Customers int            `json:"customers"`
	Orders    int            `json:"orders"`
	Money     []MoneyImpact  `json:"money,omitempty"`
}

// OwnerTask is work only a person may do, such as a refund (08 B3).
type OwnerTask struct {
	Kind        string `json:"kind"` // review_payment, refund_or_charge, payment_record_removed
	Table       string `json:"table"`
	Ref         string `json:"ref"`
	AmountMinor int64  `json:"amount_minor"`
	Currency    string `json:"currency"`
	Customer    string `json:"customer,omitempty"`
	Text        string `json:"text"`
}

var (
	amountCols   = []string{"amount_minor", "amount_cents", "total_cents", "price_cents", "amount", "total", "total_amount", "grand_total", "price"}
	currencyCols = []string{"currency", "currency_code"}
	customerCols = []string{"customer_id", "customer", "customer_email", "user_id", "account_id"}
	statusCols   = []string{"payment_status", "financial_status", "status"}
	paidValues   = []string{"paid", "succeeded", "captured", "completed", "complete", "settled"}
	piiCols      = []string{"email", "e_mail", "email_address", "phone", "phone_number", "mobile", "address", "address_line1", "address_line2",
		"street", "postcode", "postal_code", "zip", "zip_code", "ssn", "national_id", "tax_id", "passport", "passport_number",
		"date_of_birth", "dob", "birth_date", "birthdate", "first_name", "last_name", "full_name", "ip_address", "card_number", "iban"}
)

func firstColumn(t *Table, names []string) string {
	for _, n := range names {
		for _, c := range t.Columns {
			if strings.EqualFold(c.Name, n) {
				return c.Name
			}
		}
	}
	return ""
}

// moneySpecFor returns the money columns of t from the settings, or found
// by common column names.
func moneySpecFor(t *Table, s Settings) (MoneySpec, bool) {
	if m, ok := s.Money[t.Name]; ok && m.Amount != "" {
		if m.Unit == "" {
			m.Unit = unitFor(m.Amount)
		}
		if len(m.Paid) == 0 {
			m.Paid = paidValues
		}
		m.Orders = m.Orders || holdsOrders(t.Name)
		return m, true
	}
	amt := firstColumn(t, amountCols)
	if amt == "" {
		return MoneySpec{}, false
	}
	m := MoneySpec{Amount: amt, Unit: unitFor(amt), Currency: firstColumn(t, currencyCols),
		Customer: firstColumn(t, customerCols), Status: firstColumn(t, statusCols), Paid: paidValues}
	m.Orders = holdsOrders(t.Name)
	return m, true
}

// notOrders are parts of the names of tables that belong to orders but do
// not hold one order per row.
var notOrders = []string{"item", "line", "meta", "note", "histor", "status", "detail", "product", "stat", "address", "tax", "log", "event", "coupon", "refund", "payment", "reorder"}

// holdsOrders guesses from its name whether a table has one row per order.
func holdsOrders(table string) bool {
	n := strings.ToLower(displayTable(table))
	if i := strings.LastIndexByte(n, '.'); i >= 0 {
		n = n[i+1:]
	}
	return strings.Contains(n, "order") && !slices.ContainsFunc(notOrders, func(x string) bool { return strings.Contains(n, x) })
}

func unitFor(col string) string {
	c := strings.ToLower(col)
	if strings.HasSuffix(c, "_cents") || strings.HasSuffix(c, "_minor") {
		return "minor"
	}
	return "major"
}

// amountMinor reads the amount of row r in minor units.
func amountMinor(m MoneySpec, r Row) (int64, string, bool) {
	if r == nil {
		return 0, "", false
	}
	cur := m.DefaultCurrency
	if m.Currency != "" {
		if s, ok := r[m.Currency].(string); ok && s != "" {
			cur = strings.ToUpper(s)
		}
	}
	if cur == "" {
		cur = "USD"
	}
	var f float64
	switch v := r[m.Amount].(type) {
	case json.Number:
		x, err := v.Float64()
		if err != nil {
			return 0, cur, false
		}
		f = x
	case string:
		x, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return 0, cur, false
		}
		f = x
	case nil:
		return 0, cur, true
	default:
		return 0, cur, false
	}
	neg := f < 0
	minor, err := policy.ToMinor(math.Abs(f), m.Unit, cur)
	if err != nil {
		if m.Unit == "minor" {
			minor = int64(math.Round(math.Abs(f)))
		} else {
			return 0, cur, false
		}
	}
	if neg {
		minor = -minor
	}
	return minor, cur, true
}

// currencyGuessed reports whether nothing says which currency r's amount is
// in, so amountMinor counts it as US dollars.
func currencyGuessed(m MoneySpec, r Row) bool {
	if m.DefaultCurrency != "" || r == nil || r[m.Amount] == nil {
		return false
	}
	s, _ := r[m.Currency].(string)
	return m.Currency == "" || s == ""
}

func isPaid(m MoneySpec, r Row) (paid, known bool) {
	if m.Status == "" || r == nil {
		return false, false
	}
	s, ok := r[m.Status].(string)
	if !ok {
		return false, true
	}
	for _, p := range m.Paid {
		if strings.EqualFold(s, p) {
			return true, true
		}
	}
	return false, true
}

func isPIIColumn(c string, extra []string) bool {
	lc := strings.ToLower(c)
	for _, x := range extra {
		if strings.EqualFold(x, c) {
			return true
		}
	}
	for _, x := range piiCols {
		if lc == x {
			return true
		}
	}
	return false
}

// touchesPII reports whether writing step s writes personal data.
func touchesPII(s *Step, extra []string) bool {
	var cols []string
	var rows []Row
	switch s.Kind {
	case StepReinsert, StepDelete:
		for _, c := range s.table.Columns {
			cols = append(cols, c.Name)
		}
		rows = []Row{s.Original, s.Current}
	default:
		for c := range s.Set {
			cols = append(cols, c)
		}
		rows = []Row{s.Set}
	}
	for _, c := range cols {
		if isPIIColumn(c, extra) {
			return true
		}
	}
	for _, r := range rows {
		for _, c := range cols {
			if v, ok := r[c].(string); ok && v != "" {
				for _, m := range redact.Find(v, redact.Options{}) {
					if m.Kind == redact.KindEmail || m.Kind == redact.KindCard {
						return true
					}
				}
			}
		}
	}
	return false
}

// computeImpact fills Impact, money and personal data flags, owner tasks
// and the "cannot be undone here" notes (08 B2 step 6, B3). Customers are
// counted once each: a customer row and rows that refer to that customer
// (orders.customer_id) count as one customer.
func computeImpact(p *Plan, s Settings) {
	w := newImpact(p, s)
	for i := range p.Steps {
		w.add(&p.Steps[i])
	}
	w.finish()
}

// impactWork adds up the impact row by row.
type impactWork struct {
	p              *Plan
	s              Settings
	customers      map[string]bool
	money          map[string]*MoneyImpact
	customerTables map[string]bool
	tasks          map[string]*taskCount // by kind and table
	guessed        map[string]string     // amount column by table, where the currency is not known
}

// taskCount counts the owner tasks of one kind for one table. Past taskMost
// they become one task, because nobody works through a hundred thousand.
type taskCount struct {
	rows  int
	more  map[string]int
	total map[string]int64
	table string
	kind  string
}

const taskMost = 200

func newImpact(p *Plan, s Settings) *impactWork {
	p.Impact = Impact{Tables: map[string]int{}}
	w := &impactWork{p: p, s: s, customers: map[string]bool{}, money: map[string]*MoneyImpact{}, customerTables: map[string]bool{}, tasks: map[string]*taskCount{}, guessed: map[string]string{}}
	for _, n := range s.CustomerKey {
		w.customerTables[n] = true
	}
	return w
}

func (w *impactWork) moneyOf(cur string) *MoneyImpact {
	if m := w.money[cur]; m != nil {
		return m
	}
	m := &MoneyImpact{Currency: cur}
	w.money[cur] = m
	return m
}

func (w *impactWork) task(o OwnerTask) {
	k := o.Kind + "\x00" + o.Table
	c := w.tasks[k]
	if c == nil {
		c = &taskCount{table: o.Table, kind: o.Kind, more: map[string]int{}, total: map[string]int64{}}
		w.tasks[k] = c
	}
	if c.rows++; c.rows <= taskMost {
		w.p.OwnerTasks = append(w.p.OwnerTasks, o)
		return
	}
	c.more[o.Currency]++
	c.total[o.Currency] += abs64(o.AmountMinor)
}

// add counts one step.
func (w *impactWork) add(st *Step) {
	p, s := w.p, w.s
	{
		t := st.table
		p.Impact.Tables[displayTable(t.Name)]++
		if st.Write && touchesPII(st, s.PIIColumns) {
			p.TouchesPII = true
		}
		m, ok := moneySpecFor(t, s)
		custCol := firstColumn(t, customerCols)
		if ok && m.Customer != "" {
			custCol = m.Customer
		}
		name := strings.ToLower(displayTable(t.Name))
		isCustomerTable := w.customerTables[t.Name] || w.customerTables[displayTable(t.Name)] ||
			(custCol == "" && strings.Contains(name, "customer"))
		switch {
		case isCustomerTable:
			// A customer row and an order with that customer's id are the
			// same customer: key both by the id when the key is one column.
			if len(t.PK) == 1 && st.Key[t.PK[0]] != nil {
				w.customers["c:"+canonical(st.Key[t.PK[0]])] = true
			} else {
				w.customers[t.Name+":"+canonical(st.Key)] = true
			}
		case custCol != "":
			for _, r := range []Row{st.Original, st.Current} {
				if r != nil && r[custCol] != nil {
					w.customers["c:"+canonical(r[custCol])] = true
				}
			}
		}
		if m.Orders || !ok && holdsOrders(t.Name) {
			p.Impact.Orders++
		}
		if !ok {
			return
		}
		st.Flags = append(st.Flags, FlagMoney)
		if st.Write {
			p.TouchesMoney = true
		}
		nowAmt, cur, okNow := amountMinor(m, st.Current)
		origAmt, curO, okOrig := amountMinor(m, st.Original)
		if !okNow && okOrig {
			cur = curO
		}
		if currencyGuessed(m, st.Current) || currencyGuessed(m, st.Original) {
			w.guessed[displayTable(t.Name)] = m.Amount
		}
		mi := w.moneyOf(cur)
		mi.Rows++
		mi.AgentMinor += nowAmt - origAmt
		if st.Write {
			resAmt, _, _ := amountMinor(m, st.Result)
			d := resAmt - nowAmt
			mi.NetMinor += d
			if d < 0 {
				mi.ChangedMinor -= d
			} else {
				mi.ChangedMinor += d
			}
		}
		customer := ""
		if m.Customer != "" && st.Current != nil {
			customer = displayValue(st.Current[m.Customer])
		}
		paid, known := isPaid(m, st.Current)
		switch {
		case has(st.Flags, FlagInsertedThenChanged) && (paid || !known):
			what := "later marked paid"
			if !known {
				what = "later changed by someone else; it may have been paid"
			}
			w.task(OwnerTask{Kind: "review_payment", Table: displayTable(t.Name), Ref: st.Ref,
				AmountMinor: nowAmt, Currency: cur, Customer: customer,
				Text: fmt.Sprintf("%s was created by the agent and %s (%s). Kestiro did not remove it and will not move money. Check it, and refund through your payment provider if it should not exist.",
					st.Ref, what, policy.FormatMinor(abs64(nowAmt), cur))})
		case st.Write && (st.Kind == StepDelete || st.Kind == StepVoid) && paid:
			w.task(OwnerTask{Kind: "payment_record_removed", Table: displayTable(t.Name), Ref: st.Ref,
				AmountMinor: nowAmt, Currency: cur, Customer: customer,
				Text: fmt.Sprintf("The recovery removes %s, which the agent created as paid (%s). Removing the record does not refund anyone; refund through your payment provider if money was taken.",
					st.Ref, policy.FormatMinor(abs64(nowAmt), cur))})
		case st.Write && st.Result != nil && st.Current != nil && paid:
			resAmt, _, _ := amountMinor(m, st.Result)
			if d := resAmt - nowAmt; d != 0 {
				verb := "charging the customer the difference"
				if d < 0 {
					verb = "refunding the customer the difference"
				}
				w.task(OwnerTask{Kind: "refund_or_charge", Table: displayTable(t.Name), Ref: st.Ref,
					AmountMinor: d, Currency: cur, Customer: customer,
					Text: fmt.Sprintf("The recovery changes the amount of paid %s from %s to %s. Kestiro will not move money; %s (%s) is up to you.",
						st.Ref, policy.FormatMinor(abs64(nowAmt), cur), policy.FormatMinor(abs64(resAmt), cur), verb, policy.FormatMinor(abs64(d), cur))})
			}
		}
	}
}

func (w *impactWork) finish() {
	p := w.p
	for _, c := range w.tasks {
		for cur, sum := range c.total {
			more := c.more[cur]
			p.OwnerTasks = append(p.OwnerTasks, OwnerTask{Kind: c.kind, Table: c.table, Ref: c.table + " (more)", AmountMinor: sum, Currency: cur,
				Text: fmt.Sprintf("%s in %s need the same check, %s in total. Kestiro does not move money; use your payment provider's own report to work through them.", plural(more, "more row", "more rows"), c.table, policy.FormatMinor(sum, cur))})
		}
	}
	var tables []string
	for t := range w.guessed {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	for _, t := range tables {
		p.Warnings = append(p.Warnings, fmt.Sprintf("Nothing in table %s says which currency column %s is in, so Kestiro shows its amounts as US dollars. If that is wrong, name the currency when you start recording, for example: --money \"%s:amount=%s,currency=EUR\"", t, w.guessed[t], t, w.guessed[t]))
	}
	p.Impact.Customers = len(w.customers)
	for _, m := range w.money {
		p.Impact.Money = append(p.Impact.Money, *m)
	}
	sort.Slice(p.Impact.Money, func(i, j int) bool { return p.Impact.Money[i].Currency < p.Impact.Money[j].Currency })
	sort.SliceStable(p.OwnerTasks, func(i, j int) bool { return p.OwnerTasks[i].Ref < p.OwnerTasks[j].Ref })
	if len(p.OwnerTasks) > 0 {
		p.CannotUndo = append(p.CannotUndo, fmt.Sprintf("Payments: Kestiro never refunds or charges anyone. %s for you.", plural(len(p.OwnerTasks), "task was created", "tasks were created")))
	}
	p.CannotUndo = append(p.CannotUndo, "Emails, webhooks, shipments and anything else the agent sent outside this database cannot be recalled by a recovery.")
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
