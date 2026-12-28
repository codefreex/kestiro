// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Facts are what conditions are evaluated against. The engine fills them
// once per call; conditions only read them.
type Facts struct {
	Agent string
	Team  string
	// User is the person the agent works for, when known.
	User   string
	Server string
	Tool   string
	Kind   ToolKind
	Env    string
	Args   map[string]any

	// SQL, when HasSQL is set, describes a database statement.
	HasSQL  bool
	SQLOp   string
	SQLRows int64

	// DLP lists the sensitive-data categories and kinds found in the input.
	DLP func(name string) bool

	// Recipients are email addresses or host names the call sends to.
	Recipients []string

	// Money, when HasMoney is set, is the amount the call moves, in minor
	// units of Currency (upper case ISO 4217).
	HasMoney    bool
	AmountMinor int64
	Currency    string

	InjectionScore float64
	// CommandSignals are the dangerous-command rule ids that fired.
	CommandSignals []string
	CommandScore   float64
	// SensitivePath is set when the call reads or writes a credential file.
	SensitivePath bool

	// BrowserAction and BrowserSite describe a step in a browser: what it
	// does (BrowserActions) and the site it is about.
	BrowserAction string
	BrowserSite   string

	Time time.Time
}

// cond is one compiled condition.
type cond interface {
	match(f *Facts) bool
}

type allOf []cond

func (a allOf) match(f *Facts) bool {
	for _, c := range a {
		if !c.match(f) {
			return false
		}
	}
	return true
}

type anyOf []cond

func (a anyOf) match(f *Facts) bool {
	for _, c := range a {
		if c.match(f) {
			return true
		}
	}
	return false
}

type notCond struct{ c cond }

func (n notCond) match(f *Facts) bool { return !n.c.match(f) }

type funcCond func(f *Facts) bool

func (fc funcCond) match(f *Facts) bool { return fc(f) }

// Operators accepted as suffixes (args.amount_lte) or map keys
// (args.amount: {lte: 5000}).
var argOps = []string{"not_in", "regex", "contains", "exists", "lte", "gte", "eq", "ne", "lt", "gt", "in"}

// conditionKeys documents every top-level key a "when" block accepts. The
// linter and the JSON Schema use the same list.
var conditionKeys = []string{
	"tool", "tool_in", "server", "agent", "team", "user", "kind", "env",
	"args.<path>[_eq|_ne|_lt|_lte|_gt|_gte|_in|_not_in|_regex|_contains|_exists]",
	"sql.op", "sql.rows_estimate_gt", "sql.rows_estimate_gte", "sql.rows_estimate_lt", "sql.rows_estimate_lte",
	"dlp.contains", "recipient.domain_in", "recipient.domain_not_in",
	"money", "money.amount_gt", "money.amount_gte", "money.amount_lt", "money.amount_lte", "money.currency",
	"injection.score_gte", "command.dangerous", "command.signal", "path.sensitive",
	"browser.action", "browser.site_in", "browser.site_not_in",
	"time.between", "time.outside", "time.days", "any", "not",
}

// ConditionKeys returns the documented condition keys.
func ConditionKeys() []string { return append([]string(nil), conditionKeys...) }

func compileWhen(w map[string]any) (cond, error) {
	if len(w) == 0 {
		return allOf(nil), nil // matches every call
	}
	keys := make([]string, 0, len(w))
	for k := range w {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out allOf
	for _, k := range keys {
		c, err := compileKey(k, w[k])
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	// Cheap exact checks first.
	sort.SliceStable(out, func(i, j int) bool { return costOf(out[i]) < costOf(out[j]) })
	return out, nil
}

func costOf(c cond) int {
	switch c.(type) {
	case toolCond:
		return 0
	case regexArg:
		return 3
	case anyOf, notCond:
		return 2
	}
	return 1
}

type toolCond struct {
	exact map[string]bool
	globs []string
}

func (t toolCond) match(f *Facts) bool {
	if t.exact[f.Tool] {
		return true
	}
	for _, g := range t.globs {
		if ok, _ := path.Match(g, f.Tool); ok {
			return true
		}
	}
	return false
}

func newToolCond(v any) (cond, error) {
	vals, err := stringList(v)
	if err != nil {
		return nil, fmt.Errorf("tool: %w", err)
	}
	t := toolCond{exact: map[string]bool{}}
	for _, s := range vals {
		if strings.ContainsAny(s, "*?[") {
			if _, err := path.Match(s, "x"); err != nil {
				return nil, fmt.Errorf("tool pattern %q is not valid", s)
			}
			t.globs = append(t.globs, s)
		} else {
			t.exact[s] = true
		}
	}
	return t, nil
}

func stringMatcher(field string, v any, get func(f *Facts) string) (cond, error) {
	vals, err := stringList(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	set := map[string]bool{}
	var globs []string
	for _, s := range vals {
		if strings.ContainsAny(s, "*?[") {
			if _, err := path.Match(s, "x"); err != nil {
				return nil, fmt.Errorf("%s pattern %q is not valid", field, s)
			}
			globs = append(globs, s)
		}
		set[s] = true
	}
	return funcCond(func(f *Facts) bool {
		x := get(f)
		if set[x] {
			return true
		}
		for _, g := range globs {
			if ok, _ := path.Match(g, x); ok {
				return true
			}
		}
		return false
	}), nil
}

// userMatcher compares people's names and addresses without regard to upper
// and lower case. A call without a known person never matches.
func userMatcher(v any) (cond, error) {
	vals, err := stringList(v)
	if err != nil {
		return nil, fmt.Errorf("user: %w", err)
	}
	low := make([]any, len(vals))
	for i, s := range vals {
		low[i] = strings.ToLower(strings.TrimSpace(s))
	}
	c, err := stringMatcher("user", low, func(f *Facts) string { return strings.ToLower(strings.TrimSpace(f.User)) })
	if err != nil {
		return nil, err
	}
	return allOf{funcCond(func(f *Facts) bool { return strings.TrimSpace(f.User) != "" }), c}, nil
}

func compileKey(k string, v any) (cond, error) {
	switch k {
	case "tool", "tool_in":
		return newToolCond(v)
	case "server":
		return stringMatcher(k, v, func(f *Facts) string { return f.Server })
	case "agent":
		return stringMatcher(k, v, func(f *Facts) string { return f.Agent })
	case "team":
		return stringMatcher(k, v, func(f *Facts) string { return f.Team })
	case "user":
		return userMatcher(v)
	case "browser.action":
		vals, err := stringList(v)
		if err != nil {
			return nil, fmt.Errorf("browser.action: %w", err)
		}
		for _, a := range vals {
			if !slices.Contains(BrowserActions, a) {
				return nil, fmt.Errorf("browser.action: %q is not known (use %s)", a, strings.Join(BrowserActions, ", "))
			}
		}
		return funcCond(func(f *Facts) bool { return f.BrowserAction != "" && slices.Contains(vals, f.BrowserAction) }), nil
	case "browser.site_in", "browser.site_not_in":
		vals, err := stringList(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		for _, s := range vals {
			if err := checkSite(s); err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
		}
		want := k == "browser.site_in"
		return funcCond(func(f *Facts) bool { return f.BrowserSite != "" && SiteIn(f.BrowserSite, vals) == want }), nil
	case "env":
		return stringMatcher(k, v, func(f *Facts) string { return f.Env })
	case "kind":
		s, ok := v.(string)
		if !ok || (s != string(KindRead) && s != string(KindWrite)) {
			return nil, fmt.Errorf("kind must be read or write")
		}
		kind := ToolKind(s)
		return funcCond(func(f *Facts) bool { return f.Kind == kind }), nil
	case "sql.op":
		vals, err := stringList(v)
		if err != nil {
			return nil, fmt.Errorf("sql.op: %w", err)
		}
		set := map[string]bool{}
		for _, s := range vals {
			set[strings.ToLower(s)] = true
		}
		return funcCond(func(f *Facts) bool { return f.HasSQL && set[strings.ToLower(f.SQLOp)] }), nil
	case "dlp.contains":
		vals, err := stringList(v)
		if err != nil {
			return nil, fmt.Errorf("dlp.contains: %w", err)
		}
		return funcCond(func(f *Facts) bool {
			if f.DLP == nil {
				return false
			}
			for _, n := range vals {
				if f.DLP(n) {
					return true
				}
			}
			return false
		}), nil
	case "recipient.domain_in", "recipient.domain_not_in":
		vals, err := stringList(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		want := k == "recipient.domain_in"
		return funcCond(func(f *Facts) bool {
			for _, r := range f.Recipients {
				if domainIn(domainOf(r), vals) == want {
					return true
				}
			}
			return false
		}), nil
	case "money":
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("money must be true or false")
		}
		return funcCond(func(f *Facts) bool { return f.HasMoney == b }), nil
	case "money.currency":
		vals, err := stringList(v)
		if err != nil {
			return nil, fmt.Errorf("money.currency: %w", err)
		}
		set := map[string]bool{}
		for _, s := range vals {
			set[strings.ToUpper(s)] = true
		}
		return funcCond(func(f *Facts) bool { return f.HasMoney && set[f.Currency] }), nil
	case "injection.score_gte":
		n, ok := toFloat(v)
		if !ok {
			return nil, fmt.Errorf("injection.score_gte must be a number")
		}
		return funcCond(func(f *Facts) bool { return f.InjectionScore >= n }), nil
	case "command.dangerous":
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("command.dangerous must be true or false")
		}
		return funcCond(func(f *Facts) bool { return (f.CommandScore >= 0.8) == b }), nil
	case "command.signal":
		vals, err := stringList(v)
		if err != nil {
			return nil, fmt.Errorf("command.signal: %w", err)
		}
		return funcCond(func(f *Facts) bool {
			for _, s := range f.CommandSignals {
				for _, w := range vals {
					if s == w {
						return true
					}
				}
			}
			return false
		}), nil
	case "path.sensitive":
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("path.sensitive must be true or false")
		}
		return funcCond(func(f *Facts) bool { return f.SensitivePath == b }), nil
	case "time.between", "time.outside":
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a range like \"09:00-17:00\"", k)
		}
		from, to, err := parseClockRange(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		inside := k == "time.between"
		return funcCond(func(f *Facts) bool { return inClock(f.Time, from, to) == inside }), nil
	case "time.days":
		vals, err := stringList(v)
		if err != nil {
			return nil, fmt.Errorf("time.days: %w", err)
		}
		days := map[time.Weekday]bool{}
		for _, d := range vals {
			wd, ok := weekday(d)
			if !ok {
				return nil, fmt.Errorf("time.days: %q is not a day (use mon, tue, ...)", d)
			}
			days[wd] = true
		}
		return funcCond(func(f *Facts) bool { return days[f.Time.Weekday()] }), nil
	case "any":
		list, ok := v.([]any)
		if !ok || len(list) == 0 {
			return nil, fmt.Errorf("any must be a list of condition blocks")
		}
		var out anyOf
		for i, e := range list {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("any[%d] must be a condition block", i)
			}
			c, err := compileWhen(m)
			if err != nil {
				return nil, fmt.Errorf("any[%d]: %w", i, err)
			}
			out = append(out, c)
		}
		return out, nil
	case "not":
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("not must be a condition block")
		}
		c, err := compileWhen(m)
		if err != nil {
			return nil, fmt.Errorf("not: %w", err)
		}
		return notCond{c}, nil
	}
	if strings.HasPrefix(k, "sql.rows_estimate") {
		op := strings.TrimPrefix(strings.TrimPrefix(k, "sql.rows_estimate"), "_")
		n, ok := toFloat(v)
		if !ok {
			return nil, fmt.Errorf("%s must be a number", k)
		}
		cmp, err := numCompare(op)
		if err != nil || op == "" {
			return nil, fmt.Errorf("unknown condition %q", k)
		}
		return funcCond(func(f *Facts) bool { return f.HasSQL && cmp(float64(f.SQLRows), n) }), nil
	}
	if strings.HasPrefix(k, "money.amount") {
		op := strings.TrimPrefix(strings.TrimPrefix(k, "money.amount"), "_")
		n, ok := toFloat(v)
		if !ok {
			return nil, fmt.Errorf("%s must be a number in major units, e.g. 50 for $50", k)
		}
		cmp, err := numCompare(op)
		if err != nil || op == "" {
			return nil, fmt.Errorf("unknown condition %q", k)
		}
		return funcCond(func(f *Facts) bool {
			if !f.HasMoney {
				return false
			}
			exp, _ := currencyExponent(f.Currency)
			return cmp(float64(f.AmountMinor)/math.Pow10(exp), n)
		}), nil
	}
	if strings.HasPrefix(k, "args.") {
		return compileArg(strings.TrimPrefix(k, "args."), v)
	}
	return nil, fmt.Errorf("unknown condition %q", k)
}

// splitArgOp turns "amount_lte" into ("amount", "lte").
func splitArgOp(key string) (string, string) {
	for _, op := range argOps {
		if strings.HasSuffix(key, "_"+op) && len(key) > len(op)+1 {
			return strings.TrimSuffix(key, "_"+op), op
		}
	}
	return key, "eq"
}

func compileArg(key string, v any) (cond, error) {
	if m, ok := v.(map[string]any); ok && len(m) > 0 && allOps(m) {
		var out allOf
		ops := make([]string, 0, len(m))
		for op := range m {
			ops = append(ops, op)
		}
		sort.Strings(ops)
		for _, op := range ops {
			c, err := argCond(key, op, m[op])
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, nil
	}
	p, op := splitArgOp(key)
	return argCond(p, op, v)
}

func allOps(m map[string]any) bool {
	for k := range m {
		found := false
		for _, op := range argOps {
			if k == op {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

type regexArg struct {
	path []string
	re   *regexp.Regexp
}

func (r regexArg) match(f *Facts) bool {
	v, ok := lookup(f.Args, r.path)
	if !ok {
		return false
	}
	return r.re.MatchString(scalarString(v))
}

func argCond(key, op string, want any) (cond, error) {
	if key == "" {
		return nil, fmt.Errorf("args condition needs an argument name")
	}
	p := splitPath(key)
	name := "args." + key + "_" + op
	switch op {
	case "exists":
		b, ok := want.(bool)
		if !ok {
			return nil, fmt.Errorf("%s must be true or false", name)
		}
		return funcCond(func(f *Facts) bool { _, ok := lookup(f.Args, p); return ok == b }), nil
	case "regex":
		s, ok := want.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a regular expression string", name)
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, fmt.Errorf("%s: regular expression does not compile: %v", name, err)
		}
		return regexArg{path: p, re: re}, nil
	case "in", "not_in":
		list, ok := want.([]any)
		if !ok {
			return nil, fmt.Errorf("%s must be a list (if the argument name itself ends in _%s, write args.%s: {eq: ...})", name, op, key+"_"+op)
		}
		in := op == "in"
		return funcCond(func(f *Facts) bool {
			v, ok := lookup(f.Args, p)
			if !ok {
				return !in
			}
			for _, w := range list {
				if equalValues(v, w) {
					return in
				}
			}
			return !in
		}), nil
	case "contains":
		s, ok := want.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a string", name)
		}
		ls := strings.ToLower(s)
		return funcCond(func(f *Facts) bool {
			v, ok := lookup(f.Args, p)
			if !ok {
				return false
			}
			if arr, isArr := v.([]any); isArr {
				for _, e := range arr {
					if strings.EqualFold(scalarString(e), s) {
						return true
					}
				}
				return false
			}
			return strings.Contains(strings.ToLower(scalarString(v)), ls)
		}), nil
	case "eq", "ne":
		eq := op == "eq"
		return funcCond(func(f *Facts) bool {
			v, ok := lookup(f.Args, p)
			if !ok {
				return !eq
			}
			return equalValues(v, want) == eq
		}), nil
	case "lt", "lte", "gt", "gte":
		n, ok := toFloat(want)
		if !ok {
			return nil, fmt.Errorf("%s must be a number", name)
		}
		cmp, _ := numCompare(op)
		return funcCond(func(f *Facts) bool {
			v, ok := lookup(f.Args, p)
			if !ok {
				return false
			}
			x, ok := toFloat(v)
			return ok && cmp(x, n)
		}), nil
	}
	return nil, fmt.Errorf("unknown operator %q", op)
}

func numCompare(op string) (func(a, b float64) bool, error) {
	switch op {
	case "lt":
		return func(a, b float64) bool { return a < b }, nil
	case "lte":
		return func(a, b float64) bool { return a <= b }, nil
	case "gt":
		return func(a, b float64) bool { return a > b }, nil
	case "gte":
		return func(a, b float64) bool { return a >= b }, nil
	}
	return nil, fmt.Errorf("unknown comparison %q", op)
}

// splitPath splits "customer.address.city" or "items[0].sku".
func splitPath(key string) []string {
	key = strings.ReplaceAll(key, "[", ".")
	key = strings.ReplaceAll(key, "]", "")
	parts := strings.Split(key, ".")
	out := parts[:0]
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Lookup reads a value at a dotted path from decoded JSON arguments.
func Lookup(args map[string]any, dotted string) (any, bool) {
	return lookup(args, splitPath(dotted))
}

func lookup(args map[string]any, p []string) (any, bool) {
	var cur any = args
	for _, seg := range p {
		switch t := cur.(type) {
		case map[string]any:
			v, ok := t[seg]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(t) {
				return nil, false
			}
			cur = t[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	}
	return 0, false
}

func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	case bool:
		return strconv.FormatBool(t)
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func equalValues(a, b any) bool {
	if fa, ok := toFloat(a); ok {
		if _, isStr := a.(string); !isStr {
			if fb, ok := toFloat(b); ok {
				return fa == fb
			}
		}
	}
	if ba, ok := a.(bool); ok {
		bb, ok := b.(bool)
		return ok && ba == bb
	}
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return scalarString(a) == scalarString(b)
}

func stringList(v any) ([]string, error) {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil, fmt.Errorf("value is empty")
		}
		return []string{t}, nil
	case []any:
		if len(t) == 0 {
			return nil, fmt.Errorf("list is empty")
		}
		out := make([]string, 0, len(t))
		for _, e := range t {
			s, ok := e.(string)
			if !ok || s == "" {
				return nil, fmt.Errorf("list must hold non-empty text values")
			}
			out = append(out, s)
		}
		return out, nil
	case []string:
		return t, nil
	}
	return nil, fmt.Errorf("must be text or a list of text values")
}

// domainOf returns the lower-case domain of an email address, URL or host.
func domainOf(r string) string {
	r = strings.ToLower(strings.TrimSpace(r))
	// In an address, only what stands before the path can name the host:
	// https://a.example/@b.example is on a.example.
	if i := strings.Index(r, "://"); i >= 0 {
		r = r[i+3:]
		if j := strings.IndexAny(r, "/?#\\"); j >= 0 {
			r = r[:j]
		}
	}
	if i := strings.LastIndex(r, "@"); i >= 0 {
		r = r[i+1:]
	}
	if i := strings.IndexAny(r, "/?#:>"); i >= 0 {
		r = r[:i]
	}
	return strings.TrimSuffix(r, ".")
}

// domainIn matches exact domains and their subdomains.
func domainIn(d string, list []string) bool {
	for _, x := range list {
		x = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(x), "*."))
		if d == x || strings.HasSuffix(d, "."+x) {
			return true
		}
	}
	return false
}

func parseClockRange(s string) (int, int, error) {
	parts := strings.Split(strings.ReplaceAll(s, " ", ""), "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("%q is not a range like 09:00-17:00", s)
	}
	from, err := parseClock(parts[0])
	if err != nil {
		return 0, 0, err
	}
	to, err := parseClock(parts[1])
	if err != nil {
		return 0, 0, err
	}
	return from, to, nil
}

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a time like 09:00", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

// inClock handles ranges that cross midnight (22:00-06:00).
func inClock(t time.Time, from, to int) bool {
	m := t.Hour()*60 + t.Minute()
	if from <= to {
		return m >= from && m < to
	}
	return m >= from || m < to
}

func weekday(s string) (time.Weekday, bool) {
	switch strings.ToLower(s) {
	case "sun", "sunday":
		return time.Sunday, true
	case "mon", "monday":
		return time.Monday, true
	case "tue", "tues", "tuesday":
		return time.Tuesday, true
	case "wed", "wednesday":
		return time.Wednesday, true
	case "thu", "thur", "thurs", "thursday":
		return time.Thursday, true
	case "fri", "friday":
		return time.Friday, true
	case "sat", "saturday":
		return time.Saturday, true
	}
	return 0, false
}

const thenActions = "allow, deny, require_approval, quarantine, rate_limit or redact"

func compileThen(v any) (Then, error) {
	switch t := v.(type) {
	case string:
		a := Action(t)
		if !a.Valid() {
			return Then{}, fmt.Errorf("then %q is not valid (use %s)", t, thenActions)
		}
		return thenFor(a), nil
	case map[string]any:
		if len(t) != 1 {
			return Then{}, fmt.Errorf("then must name exactly one action")
		}
		for k, body := range t {
			// Two actions let the call run with a condition of their own.
			switch k {
			case "rate_limit":
				r, msg, err := compileRate(body)
				if err != nil {
					return Then{}, err
				}
				return Then{Action: Allow, Message: msg, Rate: r}, nil
			case "redact":
				names, err := compileRedact(body)
				if err != nil {
					return Then{}, err
				}
				return Then{Action: Allow, Redact: names}, nil
			}
			a := Action(k)
			if !a.Valid() {
				return Then{}, fmt.Errorf("then %q is not valid (use %s)", k, thenActions)
			}
			out := thenFor(a)
			switch b := body.(type) {
			case nil:
			case string:
				out.Message = b
			case map[string]any:
				rest := make(map[string]any, len(b))
				for key, val := range b {
					switch {
					case key == "message":
						if msg, ok := val.(string); ok {
							out.Message = msg
						}
					case key == "rate_limit" && a == Allow:
						r, msg, err := compileRate(val)
						if err != nil {
							return Then{}, err
						}
						out.Rate = r
						if msg != "" && out.Message == "" {
							out.Message = msg
						}
					case key == "redact" && (a == Allow || a == RequireApproval):
						names, err := compileRedact(val)
						if err != nil {
							return Then{}, err
						}
						out.Redact = names
					default:
						rest[key] = val
					}
				}
				if a == RequireApproval {
					spec, err := compileApproval(rest)
					if err != nil {
						return Then{}, err
					}
					out.Approval = spec
				} else {
					for key := range rest {
						return Then{}, fmt.Errorf("%s does not take %q", k, key)
					}
				}
			default:
				return Then{}, fmt.Errorf("%s settings must be a block", k)
			}
			return out, nil
		}
	case nil:
		return Then{}, fmt.Errorf("rule has no then")
	}
	return Then{}, fmt.Errorf("then must be an action name or a block")
}

func compileApproval(b map[string]any) (*ApprovalSpec, error) {
	spec := &ApprovalSpec{Timeout: DefaultApprovalTimeout, OnTimeout: Deny}
	for k, v := range b {
		switch k {
		case "message":
		case "approvers":
			list, err := stringList(v)
			if err != nil {
				return nil, fmt.Errorf("approvers: %w", err)
			}
			spec.Approvers = list
		case "timeout":
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("timeout must be a duration like 15m")
			}
			d, err := time.ParseDuration(s)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("timeout %q is not a duration like 15m", s)
			}
			if d > MaxApprovalTimeout {
				return nil, fmt.Errorf("timeout %s is longer than the 24h maximum", s)
			}
			spec.Timeout = d
		case "on_timeout":
			s, _ := v.(string)
			if Action(s) != Deny {
				return nil, fmt.Errorf("on_timeout must be deny: an unanswered approval never allows a call")
			}
		default:
			return nil, fmt.Errorf("require_approval does not take %q", k)
		}
	}
	return spec, nil
}
