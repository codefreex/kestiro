// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// GrantRow is a supplier's access with what happened to it.
type GrantRow struct {
	Grant
	AccountID   string    `json:"account_id"`
	AccountName string    `json:"account_name"`
	Provider    Provider  `json:"provider"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	RemovedAt   time.Time `json:"removed_at,omitzero"`
	// Broad says in words what makes the access wide, or is empty.
	Broad string `json:"broad"`
}

// GrantChange is one change of a supplier's access.
type GrantChange struct {
	At        time.Time `json:"at"`
	AccountID string    `json:"account_id"`
	Supplier  string    `json:"supplier"`
	App       string    `json:"app"`
	Kind      string    `json:"kind"` // added, changed, removed
	Detail    string    `json:"detail"`
}

// Breach is a break-in at a supplier.
type Breach struct {
	ID       string    `json:"id"`
	Supplier string    `json:"supplier"`
	Domain   string    `json:"domain"`
	Title    string    `json:"title"`
	Happened time.Time `json:"happened,omitzero"`
	Source   string    `json:"source"`
	URL      string    `json:"url"`
	Detail   string    `json:"detail"`
	AddedAt  time.Time `json:"added_at"`
	AddedBy  string    `json:"added_by"`
	ClosedAt time.Time `json:"closed_at,omitzero"`
	ClosedBy string    `json:"closed_by"`
}

// Supplier is another company with all the access it has.
type Supplier struct {
	Name     string     `json:"name"`
	Level    string     `json:"level"`
	Grants   []GrantRow `json:"grants"`
	Breaches []Breach   `json:"breaches"`
	Accounts int        `json:"accounts"`
	// NextEnd is when the first of its rights ends.
	NextEnd time.Time `json:"next_end,omitzero"`
}

// names maps what a person said about unknown suppliers.
func (s *Store) supplierNames(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT match, name FROM posture_supplier_names`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

// NameSupplier says who is behind a name the vendor gave, for example an
// account number.
func (s *Store) NameSupplier(ctx context.Context, was, name string) error {
	was, name = strings.TrimSpace(was), strings.TrimSpace(name)
	if was == "" || name == "" || len(name) > 200 {
		return core.Usage("give the supplier as it is shown now and its real name")
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO posture_supplier_names(match, name, at) VALUES(?,?,?) ON CONFLICT(match) DO UPDATE SET name=excluded.name, at=excluded.at`, strings.ToLower(was), name, ts(s.now())); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE posture_grants SET supplier=? WHERE lower(supplier)=?`, name, strings.ToLower(was))
	return err
}

// saveGrants stores the access of suppliers and records what changed.
func (s *Store) saveGrants(ctx context.Context, sn *Snapshot) error {
	names, err := s.supplierNames(ctx)
	if err != nil {
		return err
	}
	for i := range sn.Grants {
		if n := names[strings.ToLower(sn.Grants[i].Supplier)]; n != "" {
			sn.Grants[i].Supplier = n
		}
	}
	old, err := s.grants(ctx, sn.AccountID, true)
	if err != nil {
		return err
	}
	was := map[string]GrantRow{}
	for _, g := range old {
		was[g.Key] = g
	}
	first := len(old) == 0 // nothing to compare with yet
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	at := ts(sn.TakenAt)
	change := func(g Grant, kind, detail string) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO posture_grant_changes(account_id, grant_key, supplier, app, at, kind, detail) VALUES(?,?,?,?,?,?,?)`, sn.AccountID, g.Key, g.Supplier, g.App, at, kind, detail)
		return err
	}
	seen := map[string]bool{}
	for _, g := range sn.Grants {
		seen[g.Key] = true
		b, err := json.Marshal(g)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO posture_grants(account_id, grant_key, supplier, first_seen, last_seen, removed_at, data) VALUES(?,?,?,?,?,'',?)
ON CONFLICT(account_id, grant_key) DO UPDATE SET supplier=excluded.supplier, last_seen=excluded.last_seen, removed_at='', data=excluded.data`, sn.AccountID, g.Key, g.Supplier, at, at, string(b)); err != nil {
			return err
		}
		w, ok := was[g.Key]
		switch {
		case first:
		case !ok || !w.RemovedAt.IsZero():
			if err := change(g, "added", "may "+orElse(joinAnd(g.Scopes, 5), g.Level)); err != nil {
				return err
			}
		default:
			var more, less []string
			for _, x := range g.Scopes {
				if !slices.Contains(w.Scopes, x) {
					more = append(more, x)
				}
			}
			for _, x := range w.Scopes {
				if !slices.Contains(g.Scopes, x) {
					less = append(less, x)
				}
			}
			var d []string
			if len(more) > 0 {
				d = append(d, "new rights: "+joinAnd(more, 5))
			}
			if len(less) > 0 {
				d = append(d, "no longer: "+joinAnd(less, 5))
			}
			if len(d) > 0 {
				if err := change(g, "changed", strings.Join(d, "; ")); err != nil {
					return err
				}
			}
		}
	}
	if sn.Read["suppliers"] || sn.Read["rights"] && isCloud(sn.Provider) {
		for k, w := range was {
			if seen[k] || !w.RemovedAt.IsZero() {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE posture_grants SET removed_at=? WHERE account_id=? AND grant_key=?`, at, sn.AccountID, k); err != nil {
				return err
			}
			if err := change(w.Grant, "removed", "its access is gone"); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// grants reads stored access; accountID "" is every account.
func (s *Store) grants(ctx context.Context, accountID string, removed bool) ([]GrantRow, error) {
	q := `SELECT g.account_id, a.name, a.provider, g.supplier, g.first_seen, g.last_seen, g.removed_at, g.data FROM posture_grants g JOIN posture_accounts a ON a.id=g.account_id WHERE 1=1`
	var args []any
	if accountID != "" {
		q += ` AND g.account_id=?`
		args = append(args, accountID)
	}
	if !removed {
		q += ` AND g.removed_at=''`
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY g.supplier, g.account_id, g.grant_key`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GrantRow{}
	for rows.Next() {
		var g GrantRow
		var supplier, first, last, gone, data string
		if err := rows.Scan(&g.AccountID, &g.AccountName, &g.Provider, &supplier, &first, &last, &gone, &data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &g.Grant); err != nil {
			return nil, err
		}
		g.Supplier = supplier
		g.FirstSeen, g.LastSeen, g.RemovedAt = parseTime(first), parseTime(last), parseTime(gone)
		if g.Level == LevelAdmin || g.Level == LevelWrite && g.Admin {
			_, why := scopesLevel(g.Scopes)
			g.Broad = orElse(joinAnd(why, 4), "it can change things")
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Changes lists changes of suppliers' access, newest first.
func (s *Store) Changes(ctx context.Context, limit int) ([]GrantChange, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT at, account_id, supplier, app, kind, detail FROM posture_grant_changes ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GrantChange{}
	for rows.Next() {
		var g GrantChange
		var at string
		if err := rows.Scan(&at, &g.AccountID, &g.Supplier, &g.App, &g.Kind, &g.Detail); err != nil {
			return nil, err
		}
		g.At = parseTime(at)
		out = append(out, g)
	}
	return out, rows.Err()
}

// Suppliers lists every company that has access, the widest access first.
func (s *Store) Suppliers(ctx context.Context) ([]Supplier, error) {
	gs, err := s.grants(ctx, "", false)
	if err != nil {
		return nil, err
	}
	bs, err := s.Breaches(ctx, false)
	if err != nil {
		return nil, err
	}
	by := map[string]*Supplier{}
	rank := map[string]int{LevelRead: 1, LevelWrite: 2, LevelAdmin: 3}
	accounts := map[string]map[string]bool{}
	for _, g := range gs {
		k := supplierKey(g.Supplier)
		p := by[k]
		if p == nil {
			p = &Supplier{Name: g.Supplier, Breaches: []Breach{}}
			by[k], accounts[k] = p, map[string]bool{}
		}
		p.Grants = append(p.Grants, g)
		accounts[k][g.AccountID] = true
		if rank[g.Level] > rank[p.Level] {
			p.Level = g.Level
		}
		if !g.Expires.IsZero() && (p.NextEnd.IsZero() || g.Expires.Before(p.NextEnd)) {
			p.NextEnd = g.Expires
		}
	}
	out := []Supplier{}
	for k, p := range by {
		p.Accounts = len(accounts[k])
		for _, b := range bs {
			for _, g := range p.Grants {
				if breachHits(b, g.Grant) {
					p.Breaches = append(p.Breaches, b)
					break
				}
			}
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (len(a.Breaches) > 0) != (len(b.Breaches) > 0) {
			return len(a.Breaches) > 0
		}
		if rank[a.Level] != rank[b.Level] {
			return rank[a.Level] > rank[b.Level]
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
	return out, nil
}

// supplierKey makes "Example, Inc." and "example" the same company.
func supplierKey(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127 {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	f := strings.Fields(b.String())
	for len(f) > 1 {
		switch f[len(f)-1] {
		case "inc", "llc", "ltd", "gmbh", "corp", "corporation", "co", "limited", "ag", "bv", "sa", "sas", "com", "io", "app", "hq":
			f = f[:len(f)-1]
			continue
		}
		break
	}
	return strings.Join(f, " ")
}

// siteOf is the registered part of a host name: app.example.com is
// example.com.
func siteOf(h string) string {
	h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "www.")
	f := strings.Split(h, ".")
	if len(f) > 3 && len(f[len(f)-2]) <= 3 && len(f[len(f)-1]) == 2 {
		return strings.Join(f[len(f)-3:], ".")
	}
	if len(f) > 2 && !(len(f[len(f)-2]) <= 3 && len(f[len(f)-1]) == 2) {
		return strings.Join(f[len(f)-2:], ".")
	}
	return h
}

// breachHits decides whether a breach is about the company behind a grant.
// Names must match as a whole, so "Box" does not match "Dropbox".
func breachHits(b Breach, g Grant) bool {
	want := supplierKey(b.Supplier)
	if want != "" && (supplierKey(g.Supplier) == want || supplierKey(g.App) == want) {
		return true
	}
	if b.Domain != "" {
		d := siteOf(b.Domain)
		for _, x := range g.Domains {
			if siteOf(x) == d {
				return true
			}
		}
		if name, _, _ := strings.Cut(d, "."); len(name) > 3 && (supplierKey(g.Supplier) == name || supplierKey(g.App) == name) {
			return true
		}
	}
	return false
}

// AddBreach records a break-in at a supplier.
func (s *Store) AddBreach(ctx context.Context, b Breach) (Breach, error) {
	b.Supplier, b.Title = strings.TrimSpace(b.Supplier), strings.TrimSpace(b.Title)
	if b.Supplier == "" || len(b.Supplier) > 200 || len(b.Title) > 500 || len(b.Detail) > 5000 {
		return b, core.Usage("say which supplier was broken into")
	}
	b.Title = orElse(b.Title, "Break-in at "+b.Supplier)
	if b.URL != "" && !strings.HasPrefix(b.URL, "https://") {
		return b, core.Usage("the link must start with https://")
	}
	if b.ID == "" {
		b.ID = core.NewID("brc")
	}
	b.AddedAt = s.now()
	b.Source = orElse(b.Source, "added by a person")
	res, err := s.DB.ExecContext(ctx, `INSERT INTO posture_breaches(id, supplier, domain, title, happened, source, url, detail, added_at, added_by) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		b.ID, b.Supplier, b.Domain, b.Title, ts(b.Happened), b.Source, b.URL, b.Detail, ts(b.AddedAt), b.AddedBy)
	if err != nil {
		return b, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return b, errKnown
	}
	return b, nil
}

var errKnown = errors.New("already known")

// Breaches lists known break-ins, open ones or all.
func (s *Store) Breaches(ctx context.Context, all bool) ([]Breach, error) {
	q := `SELECT id, supplier, domain, title, happened, source, url, detail, added_at, added_by, closed_at, closed_by FROM posture_breaches`
	if !all {
		q += ` WHERE closed_at=''`
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY added_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Breach{}
	for rows.Next() {
		var b Breach
		var hap, add, cl string
		if err := rows.Scan(&b.ID, &b.Supplier, &b.Domain, &b.Title, &hap, &b.Source, &b.URL, &b.Detail, &add, &b.AddedBy, &cl, &b.ClosedBy); err != nil {
			return nil, err
		}
		b.Happened, b.AddedAt, b.ClosedAt = parseTime(hap), parseTime(add), parseTime(cl)
		out = append(out, b)
	}
	return out, rows.Err()
}

// ErrNoBreach means that no break-in has that id.
var ErrNoBreach = errors.New("no break-in has that id")

// CloseBreach says that a break-in was dealt with.
func (s *Store) CloseBreach(ctx context.Context, id, who string) error {
	r, err := s.DB.ExecContext(ctx, `UPDATE posture_breaches SET closed_at=?, closed_by=? WHERE id=? AND closed_at=''`, ts(s.now()), who, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNoBreach
	}
	return nil
}

// BreachFeed is the public list of known break-ins. Nothing about you is sent:
// the whole list is read, and compared on this computer.
const BreachFeed = "https://haveibeenpwned.com/api/v3/breaches"

// BreachFeedCredit is shown wherever entries of the list are shown, as its
// licence (CC BY 4.0) asks.
const BreachFeedCredit = "Have I Been Pwned (haveibeenpwned.com), CC BY 4.0"

// UpdateBreaches reads the public list and keeps the entries about suppliers
// that have access to a connected account. It returns the new ones.
func (s *Store) UpdateBreaches(ctx context.Context, o Options, feed string) ([]Breach, error) {
	gs, err := s.grants(ctx, "", false)
	if err != nil {
		return nil, err
	}
	base, err := checkBase(orElse(feed, BreachFeed))
	if err != nil {
		return nil, err
	}
	c := &Client{HTTP: o.http(), Allow: func(r *http.Request, _ []byte) error {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" {
			return ErrNotARead
		}
		return nil
	}}
	v, err := c.Get(ctx, base)
	if err != nil {
		return nil, err
	}
	var out []Breach
	for _, e := range v.list("") {
		if e.b("IsFabricated") || e.b("IsSpamList") || e.b("IsRetired") {
			continue
		}
		b := Breach{ID: "hibp-" + strings.ToLower(e.s("Name")), Supplier: orElse(e.s("Title"), e.s("Name")), Domain: e.s("Domain"), Happened: e.t("BreachDate"), Source: BreachFeedCredit,
			URL: "https://haveibeenpwned.com/Breach/" + e.s("Name"), Detail: "What was taken: " + joinAnd(e.strs("DataClasses"), 8), AddedBy: "breach list"}
		b.Title = "Break-in at " + b.Supplier
		// A break-in counts for a grant only when the access existed at the
		// time or the list learned of it afterwards.
		known := orTime(e.t("AddedDate"), b.Happened)
		hit := false
		for _, g := range gs {
			start := orTime(g.Created, g.FirstSeen)
			if breachHits(b, g.Grant) && known.After(start.AddDate(-1, 0, 0)) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		nb, err := s.AddBreach(ctx, b)
		if errors.Is(err, errKnown) {
			continue
		}
		if err != nil {
			return out, err
		}
		out = append(out, nb)
	}
	return out, nil
}

// breachIssues turns open break-ins into findings on every grant to revoke.
func breachIssues(sn *Snapshot, a Account, bs []Breach) []Issue {
	c := &checker{s: sn, a: a, now: sn.TakenAt}
	for _, b := range bs {
		for _, g := range sn.Grants {
			if !breachHits(b, g) {
				continue
			}
			i := c.add("supplier-breach", "grant:"+g.Key+"@"+b.ID, b.Title, "it still has: "+g.App+", "+levelWord(g.Level)+", "+orElse(joinAnd(g.Scopes, 6), "no list of rights"), "source: "+b.Source, b.URL)
			i.Name = g.App
			i.Fix = []string{g.Revoke, "Look in the logs for what " + g.Supplier + " did since " + sinceText(b.Happened) + ".", "Close the break-in in Kestiro when you are done."}
		}
	}
	return c.out
}

func sinceText(t time.Time) string {
	if t.IsZero() {
		return "the break-in"
	}
	return t.Format("2 Jan 2006")
}

// LevelWord says in words what a level of access allows.
func LevelWord(l string) string { return levelWord(l) }

func levelWord(l string) string {
	switch l {
	case LevelAdmin:
		return "full control"
	case LevelWrite:
		return "read and change"
	}
	return "read"
}
