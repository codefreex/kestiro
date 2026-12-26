// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Databases that browsers talk to directly: Supabase, where Postgres row
// rules are the only check, and Firebase with its rules files.

var (
	rlsOn       = regexp.MustCompile(`(?is)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w."]+)\s+(enable|disable|force)\s+row\s+level\s+security`)
	createPol   = regexp.MustCompile(`(?is)create\s+policy\s+("[^"]*"|[\w-]+)\s+on\s+([\w."]+)([^;]*);`)
	dropTable   = regexp.MustCompile(`(?is)drop\s+table\s+(?:if\s+exists\s+)?([\w."]+)`)
	dropPol     = regexp.MustCompile(`(?is)drop\s+policy\s+(?:if\s+exists\s+)?("[^"]*"|[\w-]+)\s+on\s+([\w."]+)`)
	revokeAll   = regexp.MustCompile(`(?is)revoke\s+all\s+(?:privileges\s+)?on\s+(?:table\s+)?([\w."]+)[^;]*from[^;]*\banon\b`)
	polFor      = regexp.MustCompile(`(?i)\bfor\s+(all|select|insert|update|delete)\b`)
	polTo       = regexp.MustCompile(`(?i)\bto\s+([\w\s,]+?)\s*(?:using|with\s+check|$)`)
	sqlNote     = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?\*/`)
	rulesNote   = regexp.MustCompile(`(?s)//[^\n]*|/\*.*?\*/`)
	matchOpen   = regexp.MustCompile(`match\s+(/[^\s{]*(?:\{[^}]*\}[^\s{]*)*)\s*\{`)
	allowRule   = regexp.MustCompile(`allow\s+([\w\s,]+?)\s*(?::\s*if\s+([^;]*))?;`)
	untilDate   = regexp.MustCompile(`request\.time\s*<\s*timestamp\.date`)
	rulesSignIn = regexp.MustCompile(`^\(?\s*(?:request\.)?auth\s*!=\s*null\s*\)?$|^\(?\s*request\.auth\.uid\s*!=\s*null\s*\)?$`)
)

// blank replaces comments with spaces, so that positions stay the same.
func blankOut(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string {
		b := []byte(m)
		for i := range b {
			if b[i] != '\n' {
				b[i] = ' '
			}
		}
		return string(b)
	})
}

func lineAt(s string, i int) int { return strings.Count(s[:i], "\n") + 1 }

func (d *detector) rows() {
	d.rowLevel()
	for _, x := range d.p.texts {
		switch {
		case strings.HasSuffix(x.Path, ".rules"):
			d.firebase(x)
		case strings.HasSuffix(x.Path, "database.rules.json"):
			d.realtime(x)
		}
	}
}

func (d *detector) add(f Finding) {
	k := fmt.Sprintf("%s|%s|%d", f.Rule, f.File, f.Line)
	if _, ok := d.seen[k]; ok {
		return
	}
	d.seen[k] = len(d.p.finds)
	d.p.finds = append(d.p.finds, f)
}

type sqlTable struct {
	name string
	file string
	line int
	on   bool
	off  string // where the rules are switched off
	offN int
	pol  int
	shut bool
}

// public returns the table name when it is in the part of the database that
// Supabase opens to browsers.
func exposed(n string) (string, bool) {
	n = strings.ToLower(strings.ReplaceAll(n, `"`, ""))
	if i := strings.IndexByte(n, '.'); i >= 0 {
		return n[i+1:], n[:i] == "public"
	}
	return n, true
}

// rowLevel reads the SQL files of a Supabase project in order.
func (d *detector) rowLevel() {
	supa := false
	for m := range d.p.used {
		supa = supa || strings.HasPrefix(m, "@supabase/") || m == "supabase" || strings.HasPrefix(m, "supabase")
	}
	var in []Input
	for _, x := range d.p.texts {
		if strings.HasSuffix(x.Path, ".sql") {
			in = append(in, x)
			supa = supa || strings.Contains(x.Path, "supabase/") || strings.Contains(x.Text, "auth.uid()")
		}
	}
	if !supa || len(in) == 0 {
		return
	}
	sort.SliceStable(in, func(i, j int) bool { return in[i].Path < in[j].Path })
	tables := map[string]*sqlTable{}
	var order []string
	type policy struct {
		name, table, body string
		file              string
		line              int
	}
	pols := map[string]policy{}
	var polOrder []string
	for _, x := range in {
		if len(x.Text) > 1<<20 {
			continue
		}
		t := blankOut(sqlNote, x.Text)
		type stmtAt struct {
			at int
			do func()
		}
		var ss []stmtAt
		for _, m := range createTable.FindAllStringSubmatchIndex(t, -1) {
			n, ok := exposed(t[m[2]:m[3]])
			if !ok {
				continue
			}
			ln := lineAt(t, m[0])
			ss = append(ss, stmtAt{m[0], func() {
				if tables[n] == nil {
					order = append(order, n)
				}
				if old := tables[n]; old == nil {
					tables[n] = &sqlTable{name: n, file: x.Path, line: ln}
				}
			}})
		}
		for _, m := range dropTable.FindAllStringSubmatchIndex(t, -1) {
			n, _ := exposed(t[m[2]:m[3]])
			ss = append(ss, stmtAt{m[0], func() {
				if s := tables[n]; s != nil {
					delete(tables, n)
				}
			}})
		}
		for _, m := range rlsOn.FindAllStringSubmatchIndex(t, -1) {
			n, ok := exposed(t[m[2]:m[3]])
			how, ln := strings.ToLower(t[m[4]:m[5]]), lineAt(t, m[0])
			ss = append(ss, stmtAt{m[0], func() {
				if !ok {
					return
				}
				if tables[n] == nil {
					tables[n] = &sqlTable{name: n, file: x.Path, line: ln}
					order = append(order, n)
				}
				s := tables[n]
				switch how {
				case "enable":
					s.on, s.off = true, ""
				case "disable":
					s.on, s.off, s.offN = false, x.Path, ln
				}
			}})
		}
		for _, m := range createPol.FindAllStringSubmatchIndex(t, -1) {
			n, ok := exposed(t[m[4]:m[5]])
			if !ok {
				continue
			}
			pl := policy{strings.Trim(t[m[2]:m[3]], `"`), n, t[m[6]:m[7]], x.Path, lineAt(t, m[0])}
			ss = append(ss, stmtAt{m[0], func() {
				k := pl.table + "|" + pl.name
				if _, ok := pols[k]; !ok {
					polOrder = append(polOrder, k)
				}
				pols[k] = pl
			}})
		}
		for _, m := range dropPol.FindAllStringSubmatchIndex(t, -1) {
			n, _ := exposed(t[m[4]:m[5]])
			k := n + "|" + strings.Trim(t[m[2]:m[3]], `"`)
			ss = append(ss, stmtAt{m[0], func() { delete(pols, k) }})
		}
		for _, m := range revokeAll.FindAllStringSubmatchIndex(t, -1) {
			n, _ := exposed(t[m[2]:m[3]])
			ss = append(ss, stmtAt{m[0], func() {
				if s := tables[n]; s != nil {
					s.shut = true
				}
			}})
		}
		sort.SliceStable(ss, func(i, j int) bool { return ss[i].at < ss[j].at })
		for _, s := range ss {
			s.do()
		}
		// Rules switched on for all tables in one go.
		if low := strings.ToLower(t); strings.Contains(low, "execute") && strings.Contains(low, "enable row level security") && strings.Contains(low, "loop") {
			for _, s := range tables {
				s.on = true
			}
		}
	}
	for _, n := range order {
		s := tables[n]
		if s == nil || s.on || s.shut {
			continue
		}
		res := resource(n)
		f := Finding{Rule: RuleOpenRows, File: s.file, Line: s.line, Likely: true, Severity: "high", Private: d.private(res), Open: true,
			Title:  "Anyone can read and change the table " + quote(n),
			Detail: fmt.Sprintf("Anyone who opens the application can read, change and delete every row of %s with the public key that every browser gets: the table has no row rules.", quote(n)),
			Fix:    fmt.Sprintf("Switch row level security on for %s and add policies that compare the owner of a row with auth.uid().", quote(n)),
			Flow:   []string{"The browser gets the public key of the database", "The caller asks for any row of " + quote(n)},
		}
		if s.off != "" {
			f.File, f.Line = s.off, s.offN
			f.Detail = fmt.Sprintf("Anyone who opens the application can read, change and delete every row of %s with the public key that every browser gets: the row rules of the table are switched off here.", quote(n))
		}
		if s := siblingTable(tables, n); s != "" {
			f.Sibling = s
			f.Detail += " The table " + quote(s) + " has row rules."
		}
		d.add(f)
	}
	for _, k := range polOrder {
		pl, ok := pols[k]
		if !ok || tables[pl.table] == nil && len(tables) > 0 {
			continue
		}
		low := strings.ToLower(strings.Join(strings.Fields(pl.body), " "))
		kind := "all"
		if m := polFor.FindStringSubmatch(low); m != nil {
			kind = m[1]
		}
		to := "public"
		if m := polTo.FindStringSubmatch(low); m != nil {
			to = strings.TrimSpace(m[1])
		}
		if strings.Contains(to, "service_role") || strings.Contains(low, "as restrictive") {
			continue
		}
		using, check := clause(low, "using"), clause(low, "with check")
		cond := using
		if kind == "insert" || cond == "" {
			cond = check
		}
		res := resource(pl.table)
		private := d.private(res)
		signed := to == "authenticated"
		open := cond == "true" || cond == "1 = 1" || cond == "1=1"
		if cond == "auth.role() = 'authenticated'" || cond == "auth.uid() is not null" || cond == "(select auth.uid()) is not null" {
			open, signed = true, true
		}
		if strings.Contains(low, "user_metadata") {
			d.add(Finding{Rule: RuleOpenRows, File: pl.file, Line: pl.line, Likely: true, Severity: "high", Private: private,
				Title:  "A row rule trusts a value that users can change themselves",
				Detail: fmt.Sprintf("Any signed-in user can pass the rule %s on %s: it reads user_metadata, which every user can change for his own account.", quote(pl.name), quote(pl.table)),
				Fix:    "Keep roles in app_metadata or in a table that users cannot change, and compare with that.",
				Flow:   []string{"A signed-in user changes his own metadata", "The rule lets him reach the rows of " + quote(pl.table)},
			})
			continue
		}
		if !open {
			continue
		}
		if kind == "select" && !private || kind == "insert" && (isOpenCreate(res) || signed) {
			continue
		}
		deed := map[string]string{"all": "read, change and delete every row", "select": "read every row", "insert": "add rows", "update": "change every row", "delete": "delete every row"}[kind]
		by := "Anyone who opens the application"
		if signed {
			by = "Any signed-in user"
		}
		f := Finding{Rule: RuleOpenRows, File: pl.file, Line: pl.line, Likely: kind != "select" && kind != "insert" || private, Severity: "high", Private: private, Open: !signed,
			Title:  fmt.Sprintf("The row rule %s lets everybody in", quote(pl.name)),
			Detail: fmt.Sprintf("%s can %s of %s: the rule %s is true for everybody.", by, deed, quote(pl.table), quote(pl.name)),
			Fix:    "Compare the owner of the row with auth.uid() in the rule, for reading and for writing.",
			Flow:   []string{"The browser gets the public key of the database", "The rule " + quote(pl.name) + " is true for every caller"},
		}
		if kind == "insert" {
			f.Severity = "medium"
		}
		d.add(f)
	}
}

func siblingTable(ts map[string]*sqlTable, not string) string {
	var ns []string
	for n, s := range ts {
		if s.on && n != not {
			ns = append(ns, n)
		}
	}
	sort.Strings(ns)
	if len(ns) == 0 {
		return ""
	}
	return ns[0]
}

// clause reads the condition in brackets after a word.
func clause(s, word string) string {
	i := strings.Index(s, word+" (")
	if i < 0 {
		if i = strings.Index(s, word+"("); i < 0 {
			return ""
		}
	}
	j := i + strings.IndexByte(s[i:], '(')
	n := 0
	for k := j; k < len(s); k++ {
		switch s[k] {
		case '(':
			n++
		case ')':
			if n--; n == 0 {
				in := strings.TrimSpace(s[j+1 : k])
				for strings.HasPrefix(in, "(") && strings.HasSuffix(in, ")") && balanced(in[1:len(in)-1]) {
					in = strings.TrimSpace(in[1 : len(in)-1])
				}
				return in
			}
		}
	}
	return ""
}

func balanced(s string) bool {
	n := 0
	for _, c := range s {
		if c == '(' {
			n++
		} else if c == ')' {
			if n--; n < 0 {
				return false
			}
		}
	}
	return n == 0
}

// firebase reads Firestore and Storage rules.
func (d *detector) firebase(x Input) {
	t := blankOut(rulesNote, x.Text)
	ms := matchOpen.FindAllStringSubmatchIndex(t, -1)
	for _, a := range allowRule.FindAllStringSubmatchIndex(t, -1) {
		// The innermost match block around the rule names the records.
		at := ""
		for _, m := range ms {
			if m[0] > a[0] {
				break
			}
			depth := 1
			for i := m[1]; i < a[0] && depth > 0; i++ {
				if t[i] == '{' {
					depth++
				} else if t[i] == '}' {
					depth--
				}
			}
			if depth > 0 {
				at = t[m[2]:m[3]]
			}
		}
		what := strings.ToLower(t[a[2]:a[3]])
		cond := "true"
		if a[4] >= 0 {
			cond = strings.TrimSpace(t[a[4]:a[5]])
		}
		writes := hasAny(what, "write", "create", "update", "delete")
		all := strings.Contains(at, "=**}") || strings.Contains(at, "{allPaths")
		name := collection(at)
		res := resource(name)
		private := d.private(res) || all
		if hasAny(what, "create") && !hasAny(what, "write", "update", "delete", "read", "get", "list") && isOpenCreate(res) {
			continue
		}
		open, signed := cond == "true", rulesSignIn.MatchString(cond)
		trial := untilDate.MatchString(cond) && !strings.Contains(cond, "auth")
		if !open && !signed && !trial {
			continue
		}
		if !writes && !private || signed && !private && !(writes && hasAny(what, "write", "update", "delete")) {
			continue
		}
		rows := "every record"
		if name != "" && !all {
			rows = "every record in " + quote(name)
		}
		deed := "read " + rows
		if writes && hasAny(what, "read", "get", "list") {
			deed = "read, change and delete " + rows
		} else if writes {
			deed = "change " + rows
			if hasAny(what, "create") && !hasAny(what, "write", "update", "delete") {
				deed = "add records to " + quote(name)
			}
		}
		by := "Anyone who opens the application"
		if signed {
			by = "Any signed-in user"
		}
		f := Finding{Rule: RuleOpenRows, File: x.Path, Line: lineAt(t, a[0]), Likely: true, Severity: "high", Private: private, Open: !signed,
			Title:  "A database rule lets everybody in",
			Detail: fmt.Sprintf("%s can %s: the rule only says %s.", by, deed, quote(cond)),
			Fix:    "Compare the owner of the record with request.auth.uid in the rule, for reading and for writing.",
			Flow:   []string{"The browser talks to the database directly", "The rule is true for the caller"},
		}
		if signed {
			f.Title = "A database rule lets every signed-in user in"
			f.Detail = fmt.Sprintf("%s can %s, also those of other users: the rule asks for a sign-in and nothing else.", by, deed)
		}
		if trial {
			f.Detail = fmt.Sprintf("%s can %s until the date in the rule: it is the open rule meant for a first trial.", by, deed)
		}
		d.add(f)
	}
}

func collection(path string) string {
	name := ""
	for _, s := range strings.Split(path, "/") {
		if s != "" && !strings.Contains(s, "{") && s != "databases" && s != "documents" && s != "b" && s != "o" {
			name = s
		}
	}
	return name
}

// realtime reads the rules of the Firebase Realtime Database.
func (d *detector) realtime(x Input) {
	var tree map[string]any
	if json.Unmarshal([]byte(x.Text), &tree) != nil {
		return
	}
	var walkRules func(m map[string]any, path string)
	walkRules = func(m map[string]any, path string) {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			if sub, ok := m[k].(map[string]any); ok {
				walkRules(sub, path+"/"+k)
				continue
			}
			if k != ".read" && k != ".write" {
				continue
			}
			v := strings.TrimSpace(fmt.Sprint(m[k]))
			open, signed := v == "true", v == "auth != null" || v == "auth !== null" || v == "auth.uid != null" || v == "auth.uid !== null"
			if !open && !signed {
				continue
			}
			name := ""
			for _, s := range strings.Split(path, "/") {
				if s != "" && !strings.HasPrefix(s, "$") && s != "rules" {
					name = s
				}
			}
			private := name == "" || d.private(resource(name))
			if k == ".read" && !private || signed && !private {
				continue
			}
			line := 1
			if i := strings.Index(x.Text, `"`+k+`"`); i >= 0 {
				if name != "" {
					if j := strings.Index(x.Text, `"`+name+`"`); j >= 0 {
						if n := strings.Index(x.Text[j:], `"`+k+`"`); n >= 0 {
							i = j + n
						}
					}
				}
				line = lineAt(x.Text, i)
			}
			deed := map[string]string{".read": "read", ".write": "change and delete"}[k]
			what := "everything in the database"
			if name != "" {
				what = "everything in " + quote(name)
			}
			by := "Anyone who opens the application"
			if signed {
				by = "Any signed-in user"
			}
			d.add(Finding{Rule: RuleOpenRows, File: x.Path, Line: line, Likely: true, Severity: "high", Private: private, Open: !signed,
				Title:  "A database rule lets everybody in",
				Detail: fmt.Sprintf("%s can %s %s: the rule only says %s.", by, deed, what, quote(v)),
				Fix:    "Compare the owner of the record with auth.uid in the rule, for reading and for writing.",
				Flow:   []string{"The browser talks to the database directly", "The rule is true for the caller"},
			})
		}
	}
	walkRules(tree, "")
}
