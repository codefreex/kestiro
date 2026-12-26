// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// Compare puts the payments of Stripe next to the orders of a shop and the
// rows of a database.
type Compare struct {
	// Stripe, Store and Database are recorded places; at least two.
	Stripe   string  `json:"stripe"`
	Store    string  `json:"store"`
	Database string  `json:"database"`
	Table    Columns `json:"table"`
	// Days is how far back it looks (30).
	Days int `json:"days"`
	// WaitMinutes is how long a difference may last before it counts,
	// because messages between systems take a moment (30).
	WaitMinutes int `json:"wait_minutes"`
}

// Columns say where the database keeps its orders. What is empty is worked
// out from the names of the columns.
type Columns struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	Number   string `json:"number"`
	Payment  string `json:"payment"`
	Amount   string `json:"amount"`
	Cents    *bool  `json:"cents"`
	Currency string `json:"currency"`
	Status   string `json:"status"`
	Refunded string `json:"refunded"`
	Created  string `json:"created"`
}

// CompareResult is what a comparison saw.
type CompareResult struct {
	Since     time.Time `json:"since"`
	Payments  int       `json:"payments"`
	Orders    int       `json:"orders"`
	Rows      int       `json:"rows"`
	Matching  int       `json:"matching"`
	Cases     []Case    `json:"cases"`
	Columns   *Columns  `json:"columns"`
	Notes     []string  `json:"notes"`
	Different int       `json:"different"`
}

func (c *Compare) check(ctx context.Context, e *Engine) error {
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	n := 0
	if c.Stripe != "" {
		n++
		if s, err := l.Store(ctx, c.Stripe); err != nil || s.Kind != rewind.StoreStripe {
			return core.Usage("no recorded Stripe account is named %q; add it with kestiro recover store add --kind stripe", c.Stripe)
		}
	}
	if c.Store != "" {
		n++
		if s, err := l.Store(ctx, c.Store); err != nil || !s.Kind.IsShop() {
			return core.Usage("no recorded shop is named %q; add it with kestiro recover store add", c.Store)
		}
	}
	if c.Database != "" {
		n++
		src, err := l.Source(ctx, c.Database)
		if err != nil {
			return core.Usage("no recorded database is named %q; add it with kestiro recover capture", c.Database)
		}
		r, err := openReader(ctx, src)
		if err != nil {
			return core.Usage("%s", plain(err))
		}
		defer r.close()
		if err := r.shape(ctx); err != nil {
			return err
		}
		t := c.Table
		if _, err := t.resolve(r); err != nil {
			return core.Usage("%v", err)
		}
	}
	if n < 2 {
		return core.Usage("a comparison needs two of these: a Stripe account, a shop, a database")
	}
	if c.Days == 0 {
		c.Days = 30
	}
	if c.WaitMinutes == 0 {
		c.WaitMinutes = 30
	}
	if c.Days < 1 || c.Days > 730 || c.WaitMinutes < 0 || c.WaitMinutes > 1440 {
		return core.Usage("a comparison looks 1 to 730 days back and waits at most a day")
	}
	return nil
}

func (c *Columns) resolve(r *reader) (*table, error) {
	var t *table
	if c.Name != "" {
		if t = r.table(c.Name); t == nil {
			return nil, fmt.Errorf("the database has no table %q", c.Name)
		}
	} else {
		best := 0
		for _, x := range r.tables {
			score := 0
			n := strings.ToLower(x.Name)
			for i, w := range []string{"orders", "order", "purchases", "invoices", "payments", "sales", "transactions"} {
				if n == w || strings.HasSuffix(n, "_"+w) {
					score = 20 - i
					break
				}
			}
			if score == 0 || firstOf(x, totalNames) == "" {
				continue
			}
			if named(x, statusNames) != "" {
				score += 5
			}
			if named(x, payNames) != "" {
				score += 5
			}
			if score > best {
				best, t = score, x
			}
		}
		if t == nil {
			return nil, errors.New("Kestiro did not find the table with the orders; name it and its columns")
		}
	}
	c.Name = t.full()
	pick := func(have *string, names []string, must string) error {
		if *have == "" {
			*have = named(t, names)
		} else if x := t.col(*have); x == nil {
			return fmt.Errorf("the table %s has no column %q", c.Name, *have)
		} else {
			*have = x.Name
		}
		if *have == "" && must != "" {
			return fmt.Errorf("Kestiro did not find the column of %s with %s; name it", c.Name, must)
		}
		return nil
	}
	if c.ID == "" {
		c.ID = first(t.PK)
	}
	if c.Amount == "" {
		c.Amount = firstOf(t, totalNames)
	}
	for _, x := range []struct {
		have  *string
		names []string
		must  string
	}{{&c.ID, []string{"id"}, "its key"}, {&c.Amount, totalNames, "the amount"}, {&c.Number, numberNames, ""}, {&c.Payment, payNames, ""}, {&c.Currency, []string{"currency", "currency_code"}, ""},
		{&c.Status, statusNames, ""}, {&c.Refunded, refundNames, ""}, {&c.Created, []string{"created_at", "ordered_at", "paid_at", "order_date", "created", "date", "timestamp"}, ""}} {
		if err := pick(x.have, x.names, x.must); err != nil {
			return nil, err
		}
	}
	if c.Cents == nil {
		a := t.col(c.Amount)
		whole := strings.HasSuffix(strings.ToLower(c.Amount), "_cents") || strings.Contains(a.Type, "int")
		c.Cents = &whole
	}
	return t, nil
}

var (
	statusNames = []string{"payment_status", "status", "financial_status", "state", "order_status"}
	numberNames = []string{"store_order_id", "shop_order_id", "woo_order_id", "woocommerce_order_id", "shopify_order_id", "order_number", "number", "order_ref", "reference", "external_id", "order_id"}
	payNames    = []string{"stripe_payment_intent_id", "stripe_payment_intent", "payment_intent_id", "payment_intent", "stripe_charge_id", "charge_id", "stripe_payment_id", "stripe_id", "payment_reference", "payment_ref", "transaction_id", "payment_id"}
	refundNames = []string{"refunded_cents", "amount_refunded_cents", "refunded_amount", "amount_refunded", "refund_total", "refunded_total", "refunded"}
)

func named(t *table, names []string) string {
	for _, n := range names {
		if c := t.col(n); c != nil && !strings.Contains(c.Type, "bool") {
			return c.Name
		}
	}
	return ""
}

// ------------------------------------------------------------------- sides

type payment struct {
	ID, Intent, Invoice string
	Amount, Refunded    int64
	Currency, Customer  string
	Mail                string
	Disputed, Test      bool
	At                  time.Time
	Refs                []string
}

func (p payment) link() string {
	t := ""
	if p.Test {
		t = "test/"
	}
	return "https://dashboard.stripe.com/" + t + "payments/" + url.PathEscape(orElse(p.Intent, p.ID))
}

// States an order can be in, the same for every place.
const (
	isOpen      = "open"
	isPaid      = "paid"
	isCancelled = "cancelled"
	isRefunded  = "refunded"
	isFailed    = "failed"
	isOther     = ""
)

type order struct {
	ID, Number, Pay  string
	Amount, Refunded int64
	hasRefund        bool
	Currency, Status string
	State            string
	Stripe           bool // the order says it was paid with Stripe
	At               time.Time
	raw              map[string]string
	link             string
}

func stateOf(s string) string {
	switch strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimPrefix(s, "wc-"))) {
	case "paid", "processing", "completed", "complete", "succeeded", "success", "fulfilled", "shipped", "delivered", "settled", "captured", "partially_refunded", "active", "done":
		return isPaid
	case "pending", "unpaid", "open", "new", "draft", "created", "awaiting_payment", "pending_payment", "on_hold", "authorized", "partially_paid", "waiting", "requires_payment":
		return isOpen
	case "cancelled", "canceled", "void", "voided", "expired":
		return isCancelled
	case "refunded", "fully_refunded", "refund":
		return isRefunded
	case "failed", "declined", "error":
		return isFailed
	}
	return isOther
}

// decimals of a currency's smallest unit.
func decimals(cur string) int {
	switch strings.ToUpper(cur) {
	case "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "MGA", "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF":
		return 0
	case "BHD", "JOD", "KWD", "OMR", "TND":
		return 3
	}
	return 2
}

func minor(s, cur string) int64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(strings.ReplaceAll(s, ",", "")), 64)
	if err != nil {
		return 0
	}
	return int64(math.Round(f * math.Pow10(decimals(cur))))
}

func money(n int64, cur string) string {
	d := decimals(cur)
	return strings.TrimSpace(strconv.FormatFloat(float64(n)/math.Pow10(d), 'f', d, 64) + " " + strings.ToUpper(cur))
}

func whole(v any) int64 {
	n, _ := strconv.ParseInt(cell(v), 10, 64)
	return n
}

var orderText = regexp.MustCompile(`(?i)\border\s*(?:no\.?|number|id|#)?\s*[:#]?\s*#?([A-Z]{0,5}-?\d[A-Z0-9-]*)`)

func (e *Engine) payments(ctx context.Context, name string, since time.Time) ([]payment, error) {
	l, err := e.local(ctx)
	if err != nil {
		return nil, err
	}
	src, err := l.Store(ctx, name)
	if err != nil {
		return nil, err
	}
	conn, err := src.Connector(e.HTTP)
	if err != nil {
		return nil, err
	}
	st, ok := conn.(*rewind.Stripe)
	if !ok {
		return nil, fmt.Errorf("%s is not a Stripe account", name)
	}
	var out []payment
	err = st.Each(ctx, "charges", url.Values{"created[gte]": {strconv.FormatInt(since.Unix(), 10)}}, func(m map[string]any) error {
		if cell(m["status"]) != "succeeded" || m["captured"] == false {
			return nil
		}
		p := payment{ID: cell(m["id"]), Intent: ref(m["payment_intent"]), Invoice: ref(m["invoice"]), Amount: whole(m["amount"]), Refunded: whole(m["amount_refunded"]), Currency: strings.ToUpper(cell(m["currency"])),
			Customer: ref(m["customer"]), Mail: strings.ToLower(cell(m["receipt_email"])), Disputed: m["disputed"] == true, Test: m["livemode"] == false, At: time.Unix(whole(m["created"]), 0).UTC()}
		if c := whole(m["amount_captured"]); c > 0 {
			p.Amount = c
		}
		if md, ok := m["metadata"].(map[string]any); ok {
			for _, k := range []string{"order_id", "order_number", "order", "order_ref", "reference", "order_name"} {
				if v := cell(md[k]); v != "" {
					p.Refs = append(p.Refs, v)
				}
			}
		}
		if x := orderText.FindStringSubmatch(cell(m["description"])); x != nil && len(p.Refs) == 0 {
			p.Refs = append(p.Refs, x[1])
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

func ref(v any) string {
	if m, ok := v.(map[string]any); ok {
		return cell(m["id"])
	}
	return cell(v)
}

func storeTime(s string) time.Time {
	for _, f := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999-07", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func (e *Engine) orders(ctx context.Context, name string, since time.Time) ([]order, rewind.StoreSource, error) {
	l, err := e.local(ctx)
	if err != nil {
		return nil, rewind.StoreSource{}, err
	}
	src, err := l.Store(ctx, name)
	if err != nil {
		return nil, src, err
	}
	conn, err := src.Connector(e.HTTP)
	if err != nil {
		return nil, src, err
	}
	base := strings.TrimRight(src.URL, "/")
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	var out []order
	err = conn.List(ctx, rewind.ObjectOrders, func(id string, r rewind.Row) error {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		o := order{ID: id, Currency: strings.ToUpper(cell(r["currency"])), hasRefund: true, raw: map[string]string{}}
		if src.Kind == rewind.StoreShopify {
			o.At, o.Number, o.Status = storeTime(cell(r["created_at"])), cell(r["order_number"]), cell(r["financial_status"])
			o.Amount = minor(cell(r["total_price"]), o.Currency)
			o.State = stateOf(o.Status)
			if cell(r["cancelled_at"]) != "" && o.State != isRefunded {
				o.State, o.Status = isCancelled, "cancelled"
			}
			if refs, ok := r["refunds"].([]any); ok {
				for _, x := range refs {
					m, _ := x.(map[string]any)
					txs, _ := m["transactions"].([]any)
					for _, t := range txs {
						if t, ok := t.(map[string]any); ok && cell(t["kind"]) == "refund" && cell(t["status"]) != "failure" {
							o.Refunded += minor(cell(t["amount"]), o.Currency)
						}
					}
				}
			}
			for _, g := range list(r["payment_gateway_names"]) {
				o.Stripe = o.Stripe || strings.Contains(strings.ToLower(cell(g)), "stripe")
			}
			o.link = base + "/admin/orders/" + url.PathEscape(id)
			if n := cell(r["name"]); n != "" {
				o.raw["name"] = strings.TrimPrefix(n, "#")
			}
		} else {
			o.At, o.Number, o.Status, o.Pay = storeTime(orElse(cell(r["date_created_gmt"]), cell(r["date_created"]))), cell(r["number"]), cell(r["status"]), cell(r["transaction_id"])
			if o.Status == "checkout-draft" || o.Status == "auto-draft" {
				return nil
			}
			o.Amount = minor(cell(r["total"]), o.Currency)
			o.State = stateOf(o.Status)
			for _, x := range list(r["refunds"]) {
				if m, ok := x.(map[string]any); ok {
					if n := minor(cell(m["total"]), o.Currency); n < 0 {
						o.Refunded -= n
					} else {
						o.Refunded += n
					}
				}
			}
			for _, x := range list(r["meta_data"]) {
				if m, ok := x.(map[string]any); ok && o.Pay == "" && cell(m["key"]) == "_stripe_intent_id" {
					o.Pay = cell(m["value"])
				}
			}
			o.Stripe = strings.Contains(strings.ToLower(cell(r["payment_method"])), "stripe")
			o.link = base + "/wp-admin/post.php?action=edit&post=" + url.QueryEscape(id)
		}
		o.Stripe = o.Stripe || stripeRef(o.Pay)
		o.raw["status"], o.raw["transaction_id"] = o.Status, cell(r["transaction_id"])
		if o.At.IsZero() || !o.At.Before(since.Add(-72*time.Hour)) {
			out = append(out, o)
		}
		return nil
	})
	return out, src, err
}

func list(v any) []any { l, _ := v.([]any); return l }

func stripeRef(s string) bool {
	return strings.HasPrefix(s, "ch_") || strings.HasPrefix(s, "pi_") || strings.HasPrefix(s, "py_")
}

func (e *Engine) rowsOf(ctx context.Context, name string, c *Columns, since time.Time) ([]order, error) {
	l, err := e.local(ctx)
	if err != nil {
		return nil, err
	}
	src, err := l.Source(ctx, name)
	if err != nil {
		return nil, err
	}
	r, err := openReader(ctx, src)
	if err != nil {
		return nil, err
	}
	defer r.close()
	if err := r.shape(ctx); err != nil {
		return nil, err
	}
	t, err := c.resolve(r)
	if err != nil {
		return nil, err
	}
	names := []string{c.ID, c.Amount, c.Number, c.Payment, c.Currency, c.Status, c.Refunded, c.Created}
	var cols []string
	for _, n := range names {
		if n == "" {
			cols = append(cols, "NULL")
		} else {
			cols = append(cols, r.text(r.q(n)))
		}
	}
	q := "SELECT " + strings.Join(cols, ", ") + " FROM " + r.name(t)
	if c.Created != "" && dated(t.col(c.Created).Type) {
		q += " WHERE " + r.q(c.Created) + " IS NULL OR " + r.q(c.Created) + " >= '" + since.Add(-72*time.Hour).UTC().Format("2006-01-02 15:04:05") + "'"
	}
	_, rows, err := r.rows(ctx, 500001, q)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", c.Name, err)
	}
	if len(rows) > 500000 {
		return nil, fmt.Errorf("%s has more than 500000 rows in this time; look fewer days back", c.Name)
	}
	var out []order
	for _, x := range rows {
		o := order{ID: x[0], Number: x[2], Pay: x[3], Currency: strings.ToUpper(x[4]), Status: x[5], State: stateOf(x[5]), hasRefund: c.Refunded != "", At: storeTime(x[7]), raw: map[string]string{}}
		amount := func(s string) int64 {
			if *c.Cents {
				n, _ := strconv.ParseFloat(s, 64)
				return int64(n)
			}
			return minor(s, o.Currency)
		}
		o.Amount, o.Refunded, o.Stripe = amount(x[1]), amount(x[6]), stripeRef(x[3])
		for i, n := range names {
			if n != "" {
				o.raw[n] = x[i]
			}
		}
		out = append(out, o)
	}
	return out, nil
}

// ----------------------------------------------------------------- compare

// group is everything about one purchase.
type group struct {
	pays  []payment
	store *order
	row   *order
	more  []order // further rows of the same purchase
}

func (e *Engine) compare(ctx context.Context, it Item, c *Compare) (any, []Issue, string, error) {
	since := e.now().Add(-time.Duration(c.Days) * 24 * time.Hour)
	res := &CompareResult{Since: since, Cases: []Case{}, Notes: []string{}}
	var pays []payment
	var shop, rows []order
	var src rewind.StoreSource
	var err error
	if c.Stripe != "" {
		e.say("Reading payments from Stripe")
		if pays, err = e.payments(ctx, c.Stripe, since); err != nil {
			return nil, nil, "", fmt.Errorf("Stripe could not be read: %w", err)
		}
	}
	if c.Store != "" {
		e.say("Reading orders from %s", c.Store)
		if shop, src, err = e.orders(ctx, c.Store, since); err != nil {
			return nil, nil, "", fmt.Errorf("the shop could not be read: %w", err)
		}
	}
	cols := c.Table
	if c.Database != "" {
		e.say("Reading %s", c.Database)
		if rows, err = e.rowsOf(ctx, c.Database, &cols, since); err != nil {
			return nil, nil, "", err
		}
		res.Columns = &cols
	}
	res.Payments, res.Orders, res.Rows = len(pays), len(shop), len(rows)
	groups := e.groups(c, pays, shop, rows, res)
	j := &judge{c: c, src: src, cols: cols, now: e.now(), wait: time.Duration(c.WaitMinutes) * time.Minute, since: since, res: res, paid: common(rows, isPaid), back: common(rows, isRefunded)}
	j.twice = near(groups)
	for _, g := range groups {
		before := len(res.Cases)
		j.look(g)
		if len(res.Cases) == before {
			res.Matching++
		} else {
			res.Different++
		}
	}
	sortCases(res.Cases)
	var issues []Issue
	for i := range res.Cases {
		k := &res.Cases[i]
		issues = append(issues, Issue{Rule: "payment-" + k.Rule, Title: k.Title, On: k.ID, Why: k.Explain, Fix: "Open the comparison in Kestiro: it has a repair for this, which runs after you approve it.", Severity: k.Severity, CWE: "CWE-840", Money: true})
	}
	sum := fmt.Sprintf("%s compared, all the same.", plural(len(groups), "purchase", "purchases"))
	if len(res.Cases) > 0 {
		sum = fmt.Sprintf("%s compared: %s in %d of them.", plural(len(groups), "purchase", "purchases"), plural(len(res.Cases), "difference", "differences"), res.Different)
	}
	return res, issues, sum, nil
}

func common(l []order, state string) string {
	n := map[string]int{}
	best := ""
	for _, o := range l {
		if o.State == state {
			n[o.Status]++
		}
	}
	for _, s := range sortedKeys(n) {
		if best == "" || n[s] > n[best] {
			best = s
		}
	}
	return best
}

func (e *Engine) groups(c *Compare, pays []payment, shop, rows []order, res *CompareResult) []*group {
	var out []*group
	byPay, byNumber := map[string]*group{}, map[string]*group{}
	for i := range shop {
		o := &shop[i]
		g := &group{store: o}
		out = append(out, g)
		if o.Pay != "" {
			byPay[o.Pay] = g
		}
		for _, n := range []string{o.ID, o.Number, o.raw["name"]} {
			if n != "" && byNumber[n] == nil {
				byNumber[n] = g
			}
		}
	}
	// Does the key of the table mean the number of the shop's order? Only
	// when it leads to an order of the same amount most of the time.
	keyed := 0
	if cols := c.Table; len(shop) > 0 && cols.Number == "" {
		for i := range rows {
			if g := byNumber[rows[i].ID]; g != nil && g.store.Amount == rows[i].Amount {
				keyed++
			}
		}
	}
	useID := keyed*10 > 6*len(rows)
	rowByNumber := map[string]*group{}
	for i := range rows {
		o := &rows[i]
		var g *group
		if o.Pay != "" {
			g = byPay[o.Pay]
		}
		if g == nil && o.Number != "" && len(shop) > 0 {
			g = byNumber[o.Number]
		}
		if g == nil && useID {
			g = byNumber[o.ID]
		}
		if g != nil && g.row != nil {
			g.more = append(g.more, *o)
			continue
		}
		if g == nil {
			g = &group{}
			out = append(out, g)
		}
		g.row = o
		if o.Pay != "" && byPay[o.Pay] == nil {
			byPay[o.Pay] = g
		}
		for _, n := range []string{o.ID, o.Number} {
			if n != "" && rowByNumber[n] == nil {
				rowByNumber[n] = g
			}
		}
	}
	sort.SliceStable(pays, func(i, j int) bool { return pays[i].At.Before(pays[j].At) })
	for _, p := range pays {
		g := byPay[p.ID]
		if g == nil && p.Intent != "" {
			g = byPay[p.Intent]
		}
		for _, r := range p.Refs {
			r = strings.TrimPrefix(r, "#")
			if g == nil {
				g = byNumber[r]
			}
			if g == nil {
				g = rowByNumber[r]
			}
		}
		if g == nil {
			g = &group{}
			out = append(out, g)
			byPay[p.ID] = g
			if p.Intent != "" {
				byPay[p.Intent] = g
			}
		}
		g.pays = append(g.pays, p)
	}
	return out
}

// near finds payments without an order that look like a second payment of
// somebody who paid the same a moment before.
func near(groups []*group) map[string]payment {
	out := map[string]payment{}
	by := map[string][]payment{}
	alone := map[string]bool{}
	for _, g := range groups {
		for _, p := range g.pays {
			who := orElse(p.Customer, p.Mail)
			if who == "" || p.Refunded >= p.Amount {
				continue
			}
			by[fmt.Sprintf("%s|%d|%s", who, p.Amount, p.Currency)] = append(by[fmt.Sprintf("%s|%d|%s", who, p.Amount, p.Currency)], p)
			alone[p.ID] = g.store == nil && g.row == nil
		}
	}
	for _, l := range by {
		sort.Slice(l, func(i, j int) bool { return l[i].At.Before(l[j].At) })
		for i := range l {
			for k := range l {
				if d := l[i].At.Sub(l[k].At); i != k && alone[l[i].ID] && d.Abs() <= 15*time.Minute && (!alone[l[k].ID] || k < i) {
					out[l[i].ID] = l[k]
				}
			}
		}
	}
	return out
}

type judge struct {
	c          *Compare
	src        rewind.StoreSource
	cols       Columns
	now, since time.Time
	wait       time.Duration
	res        *CompareResult
	paid, back string // the words of the database for paid and refunded
	twice      map[string]payment
}

func (j *judge) at(t time.Time) string { return t.Format("2 January 15:04") + " UTC" }

func (j *judge) add(g *group, rule, title, explain string, sev core.Severity, amount string, opts ...Option) {
	k := Case{Rule: rule, Title: title, Explain: explain, Severity: sev, Amount: amount, Refs: []Ref{}, Options: []Option{}}
	var key string
	for _, p := range g.pays {
		k.Refs = append(k.Refs, Ref{Where: "Stripe", ID: p.ID, Link: p.link()})
		if k.At == nil {
			at := p.At
			k.At = &at
		}
		key = orElse(key, p.ID)
	}
	if g.store != nil {
		k.Refs = append(k.Refs, Ref{Where: j.src.Kind.Label(), ID: "order " + orElse(g.store.Number, g.store.ID), Link: g.store.link})
		if k.At == nil && !g.store.At.IsZero() {
			at := g.store.At
			k.At = &at
		}
		key = "order-" + g.store.ID
	}
	if g.row != nil {
		k.Refs = append(k.Refs, Ref{Where: "database " + j.c.Database, ID: j.cols.Name + " " + g.row.ID})
		if k.At == nil && !g.row.At.IsZero() {
			at := g.row.At
			k.At = &at
		}
		if g.store == nil {
			key = "row-" + g.row.ID
		}
	}
	k.ID = rule + "-" + key
	for _, o := range opts {
		if len(o.Steps) > 0 {
			k.Options = append(k.Options, o)
		}
	}
	j.res.Cases = append(j.res.Cases, k)
}

func task(text, link string) RepairStep { return RepairStep{Kind: StepTask, Text: text, Link: link} }

// setStore is the step that gives the order in the shop a new state.
func (j *judge) setStore(o *order, status, pay, text string) []RepairStep {
	if j.src.Kind != rewind.StoreWooCommerce {
		return []RepairStep{task(text+" Shopify lets only a person do this.", o.link)}
	}
	s := RepairStep{Kind: StepWrite, Text: text, Place: j.c.Store, Store: true, Table: rewind.ObjectOrders, Row: o.ID, From: map[string]string{"status": o.Status}, To: map[string]string{"status": status}}
	if pay != "" && o.raw["transaction_id"] == "" {
		s.From["transaction_id"], s.To["transaction_id"] = nullText, pay
	}
	return []RepairStep{s}
}

// setRow is the step that corrects the database.
func (j *judge) setRow(o *order, to map[string]string, text string) []RepairStep {
	s := RepairStep{Kind: StepWrite, Text: text, Place: j.c.Database, Table: j.cols.Name, Key: j.cols.ID, Row: o.ID, From: map[string]string{}, To: map[string]string{}}
	for c, v := range to {
		if c == "" || v == "" || o.raw[c] == v {
			continue
		}
		s.From[c], s.To[c] = orElse(o.raw[c], nullText), v
	}
	if len(s.To) == 0 {
		return nil
	}
	return []RepairStep{s}
}

func (j *judge) cents(n int64, cur string) string {
	if *j.cols.Cents {
		return strconv.FormatInt(n, 10)
	}
	return strings.Fields(money(n, cur))[0]
}

func (j *judge) look(g *group) {
	var got, back int64
	var kept []payment
	for _, p := range g.pays {
		got += p.Amount
		back += p.Refunded
		if p.Refunded < p.Amount {
			kept = append(kept, p)
		}
	}
	if j.c.Stripe == "" {
		j.both(g)
		return
	}
	shopName := j.src.Kind.Label()
	if len(g.pays) == 0 {
		// An order that says it was paid with Stripe, without a payment.
		for _, x := range []struct {
			o     *order
			where string
		}{{g.store, shopName}, {g.row, "the database"}} {
			o := x.o
			if o == nil || !o.Stripe || o.Amount == 0 || o.State != isPaid && o.State != isRefunded || o.At.Before(j.since) || o.At.IsZero() && !stripeRef(o.Pay) || j.now.Sub(o.At) < j.wait {
				continue
			}
			why := fmt.Sprintf("Order %s in %s says %s and names Stripe payment %s, but Stripe has no such payment that went through.", orElse(o.Number, o.ID), x.where, o.Status, orElse(o.Pay, "(none)"))
			j.add(g, "no-payment", "An order is marked paid, but no money came in", why+" The payment may have failed after the order was marked, or somebody set the state by hand.", core.SevHigh, money(o.Amount, o.Currency),
				Option{ID: "ask", Label: "Look at the order before anything is sent", Steps: []RepairStep{task(fmt.Sprintf("Do not send order %s before the payment is clear. Ask the customer to pay again, or cancel the order.", orElse(o.Number, o.ID)), o.link)}})
			return
		}
		j.both(g)
		return
	}
	p := g.pays[0]
	cur := p.Currency
	if j.now.Sub(g.pays[len(g.pays)-1].At) < j.wait {
		return // still on its way
	}
	refund := func(p payment) []RepairStep {
		return []RepairStep{task(fmt.Sprintf("Refund %s of payment %s in Stripe.", money(p.Amount-p.Refunded, cur), p.ID), p.link())}
	}
	// Money without an order.
	if g.store == nil && g.row == nil {
		if back >= got {
			return // given back already
		}
		if other, ok := j.twice[p.ID]; ok {
			j.add(g, "paid-twice", "A customer paid twice", fmt.Sprintf("Stripe took %s on %s, and the same customer had paid the same amount as payment %s within a few minutes. This second payment belongs to no order. A double click or a repeated request usually causes this.", money(p.Amount, cur), j.at(p.At), other.ID),
				core.SevHigh, money(p.Amount, cur), Option{ID: "refund", Label: "Give the second payment back", Steps: refund(p)})
			return
		}
		if p.Invoice != "" && j.c.Database == "" {
			return // a subscription: the shop does not know those
		}
		j.add(g, "no-order", "Money came in without an order", fmt.Sprintf("Stripe took %s on %s, but no order names payment %s. The message from Stripe that creates or completes the order probably never arrived.", money(p.Amount, cur), j.at(p.At), p.ID),
			core.SevHigh, money(p.Amount, cur), Option{ID: "order", Label: "Create the order", Steps: []RepairStep{task(fmt.Sprintf("Create the order for payment %s by hand, or tell the customer.", p.ID), p.link())}}, Option{ID: "refund", Label: "Give the money back", Steps: refund(p)})
		return
	}
	// Known in one place only.
	if j.c.Store != "" && g.store == nil && g.row != nil {
		j.add(g, "not-in-store", "The shop does not know a paid order", fmt.Sprintf("Stripe took %s on %s and the database has it as %s %s, but %s has no order for it.", money(got, cur), j.at(p.At), j.cols.Name, g.row.ID, shopName), core.SevMedium, money(got, cur),
			Option{ID: "order", Label: "Create the order in the shop", Steps: []RepairStep{task("Create the order in the shop by hand, so that it is sent and counted.", "")}})
	}
	if j.c.Database != "" && g.row == nil && g.store != nil {
		j.add(g, "not-in-database", "The database does not know a paid order", fmt.Sprintf("Stripe took %s on %s for order %s, but %s has no row for it. The message from the shop to your database was probably lost.", money(got, cur), j.at(p.At), orElse(g.store.Number, g.store.ID), j.cols.Name), core.SevMedium, money(got, cur),
			Option{ID: "row", Label: "Add it to the database", Steps: []RepairStep{task(fmt.Sprintf("Send order %s to your database again from the program that does this.", orElse(g.store.Number, g.store.ID)), g.store.link)}})
	}
	total := got
	if o := orOrder(g.store, g.row); len(kept) > 1 && o.Amount > 0 && got > o.Amount {
		last := kept[len(kept)-1]
		var ids []string
		for _, x := range kept {
			ids = append(ids, x.ID)
		}
		j.add(g, "paid-twice", "An order was paid more than once", fmt.Sprintf("Order %s costs %s, but Stripe took %s in %d payments (%s).", orElse(o.Number, o.ID), money(o.Amount, cur), money(got, cur), len(kept), strings.Join(ids, ", ")), core.SevHigh, money(got-o.Amount, cur),
			Option{ID: "refund", Label: "Give the last payment back", Steps: refund(last)})
		total, back = o.Amount, 0
		for _, x := range g.pays[:len(g.pays)-1] {
			back += x.Refunded
		}
	}
	for _, x := range []struct {
		o     *order
		where string
		db    bool
	}{{g.store, shopName, false}, {g.row, "the database", true}} {
		o := x.o
		if o == nil {
			continue
		}
		name := "Order " + orElse(o.Number, o.ID)
		if x.db {
			name = j.cols.Name + " " + o.ID
		}
		if o.Currency != "" && o.Currency != cur {
			j.add(g, "currency"+suffix(x.db), "The currency is different", fmt.Sprintf("Stripe took %s; %s in %s says %s.", money(got, cur), name, x.where, money(o.Amount, o.Currency)), core.SevHigh, money(got, cur),
				Option{ID: "look", Label: "Correct it by hand", Steps: []RepairStep{task("Find out which currency the customer agreed to, and correct the other side.", o.link)}})
			continue
		}
		if o.Amount != total && o.Amount != total-back {
			opt := Option{ID: "look", Label: "Correct it by hand", Steps: []RepairStep{task(fmt.Sprintf("Compare %s with payment %s and correct the wrong one.", name, p.ID), p.link())}}
			opts := []Option{opt}
			if x.db && (g.store == nil || g.store.Amount == total) {
				if s := j.setRow(o, map[string]string{j.cols.Amount: j.cents(total, cur)}, fmt.Sprintf("Set the amount of %s to %s.", name, money(total, cur))); s != nil {
					opts = []Option{{ID: "amount", Label: "Take over what was paid", Steps: s}, opt}
				}
			}
			j.add(g, "amount"+suffix(x.db), "The amounts are different", fmt.Sprintf("Stripe took %s on %s; %s in %s says %s. That is %s %s.", money(total, cur), j.at(p.At), name, x.where, money(o.Amount, cur), money(abs(total-o.Amount), cur), less(total < o.Amount)),
				core.SevHigh, money(abs(total-o.Amount), cur), opts...)
		}
		full := back >= total && back > 0
		if o.hasRefund && o.Refunded != back || !o.hasRefund && full && o.State == isPaid || o.State == isRefunded && !full {
			said := o.Refunded
			if o.State == isRefunded && (!o.hasRefund || said == 0) {
				said = o.Amount
			}
			switch {
			case said == back:
			case back > said:
				var steps []RepairStep
				text := fmt.Sprintf("Note the refund of %s on %s.", money(back, cur), name)
				if x.db {
					to := map[string]string{}
					if j.cols.Refunded != "" {
						to[j.cols.Refunded] = j.cents(back, cur)
					}
					if full && j.back != "" {
						to[j.cols.Status] = j.back
					}
					steps = j.setRow(o, to, text)
				} else if full && o.Refunded == 0 {
					steps = j.setStore(o, "refunded", "", fmt.Sprintf("Set %s to refunded. The shop notes the refund and moves no money.", strings.ToLower(name[:1])+name[1:]))
				}
				if steps == nil {
					steps = []RepairStep{task(text+" Do it as a manual refund, so that no money moves again.", o.link)}
				}
				j.add(g, "refund-unknown"+suffix(x.db), "A refund is missing in the order", fmt.Sprintf("Stripe gave %s back, but %s in %s knows of %s. The refund was probably made in Stripe itself.", money(back, cur), name, x.where, money(o.Refunded, cur)), core.SevMedium, money(back-said, cur),
					Option{ID: "note", Label: "Note the refund", Steps: steps})
				continue
			default:
				j.add(g, "refund-not-paid"+suffix(x.db), "A refund never reached the customer", fmt.Sprintf("%s in %s says %s was refunded, but Stripe gave back %s.", name, x.where, money(said, cur), money(back, cur)), core.SevHigh, money(said-back, cur),
					Option{ID: "refund", Label: "Pay the refund", Steps: []RepairStep{task(fmt.Sprintf("Refund %s of payment %s in Stripe.", money(said-back, cur), p.ID), p.link())}})
				continue
			}
		}
		if back < total && (o.State == isOpen || o.State == isFailed || o.State == isCancelled) {
			text := fmt.Sprintf("Set %s to paid.", strings.ToLower(name[:1])+name[1:])
			var steps []RepairStep
			if x.db {
				steps = j.setRow(o, map[string]string{j.cols.Status: j.paid, j.cols.Payment: orElse(p.Intent, p.ID)}, text)
				if j.paid == "" {
					steps = []RepairStep{task(text, "")}
				}
			} else {
				steps = j.setStore(o, "processing", p.ID, text)
			}
			opts := []Option{{ID: "paid", Label: "Mark the order as paid", Steps: steps}}
			title, why := "A paid order is not marked as paid", "The message from Stripe that says so probably never arrived."
			if o.State == isCancelled {
				title, why = "A cancelled order was paid", "The customer paid, and the order was cancelled before or after."
				opts = []Option{{ID: "refund", Label: "Give the money back", Steps: refund(p)}, opts[0]}
			}
			j.add(g, "not-marked"+suffix(x.db), title, fmt.Sprintf("Stripe took %s on %s, but %s in %s is still %q. %s", money(total, cur), j.at(p.At), name, x.where, o.Status, why), core.SevHigh, money(total, cur), opts...)
		}
	}
	for _, x := range g.more {
		j.add(&group{row: &x, pays: g.pays[:1]}, "row-twice", "The database has a purchase twice", fmt.Sprintf("Rows %s and %s of %s are about the same payment %s.", g.row.ID, x.ID, j.cols.Name, p.ID), core.SevHigh, money(x.Amount, cur),
			Option{ID: "look", Label: "Remove one by hand", Steps: []RepairStep{task(fmt.Sprintf("Keep one of the rows %s and %s, and remove the other.", g.row.ID, x.ID), "")}})
	}
}

func suffix(db bool) string {
	if db {
		return "-database"
	}
	return ""
}

func less(l bool) string {
	if l {
		return "too little"
	}
	return "too much"
}

func abs(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

func orOrder(a, b *order) *order {
	if a != nil {
		return a
	}
	return b
}

// both compares the shop with the database where Stripe has nothing to say.
func (j *judge) both(g *group) {
	if j.c.Store == "" || j.c.Database == "" {
		return
	}
	s, d := g.store, g.row
	old := func(o *order) bool { return o.At.IsZero() || j.now.Sub(o.At) >= j.wait && !o.At.Before(j.since) }
	switch {
	case s != nil && d == nil:
		if s.State == isPaid && old(s) {
			j.add(g, "not-in-database", "The database does not know an order", fmt.Sprintf("Order %s (%s, %s) is in the shop, but %s has no row for it.", orElse(s.Number, s.ID), money(s.Amount, s.Currency), s.Status, j.cols.Name), core.SevMedium, money(s.Amount, s.Currency),
				Option{ID: "row", Label: "Add it to the database", Steps: []RepairStep{task(fmt.Sprintf("Send order %s to your database again from the program that does this.", orElse(s.Number, s.ID)), s.link)}})
		}
	case d != nil && s == nil:
		if d.State == isPaid && old(d) && d.Number != "" {
			j.add(g, "not-in-store", "The shop does not know an order", fmt.Sprintf("%s %s (%s) names order %s, but the shop has no such order. It may have been deleted there.", j.cols.Name, d.ID, money(d.Amount, d.Currency), d.Number), core.SevMedium, money(d.Amount, d.Currency),
				Option{ID: "look", Label: "Look at it by hand", Steps: []RepairStep{task("Find out who removed the order from the shop, and bring it back or cancel the row.", "")}})
		}
	case s != nil && d != nil:
		if !old(s) {
			return
		}
		name := j.cols.Name + " " + d.ID
		if s.Amount != d.Amount {
			steps := j.setRow(d, map[string]string{j.cols.Amount: j.cents(s.Amount, s.Currency)}, fmt.Sprintf("Set the amount of %s to %s.", name, money(s.Amount, s.Currency)))
			j.add(g, "amount-database", "The amounts are different", fmt.Sprintf("Order %s costs %s in the shop and %s in the database.", orElse(s.Number, s.ID), money(s.Amount, s.Currency), money(d.Amount, orElse(d.Currency, s.Currency))), core.SevHigh, money(abs(s.Amount-d.Amount), s.Currency),
				Option{ID: "amount", Label: "Take over the amount of the shop", Steps: steps})
		}
		if s.State != d.State && s.State != isOther && d.State != isOther {
			var steps []RepairStep
			if w := map[string]string{isPaid: j.paid, isRefunded: j.back}[s.State]; w != "" {
				steps = j.setRow(d, map[string]string{j.cols.Status: w}, fmt.Sprintf("Set %s to %s.", name, w))
			}
			if steps == nil {
				steps = []RepairStep{task(fmt.Sprintf("Correct the state of %s by hand.", name), "")}
			}
			j.add(g, "state-database", "The state is different", fmt.Sprintf("Order %s is %q in the shop and %q in the database.", orElse(s.Number, s.ID), s.Status, d.Status), core.SevMedium, money(s.Amount, s.Currency),
				Option{ID: "state", Label: "Take over the state of the shop", Steps: steps})
		}
	}
}
