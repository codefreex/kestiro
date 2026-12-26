// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"regexp"
	"sort"
	"strings"
)

// model is what the project says about one kind of stored record.
type model struct {
	res      string
	at       place
	fields   []modelField
	guarded  []string // Laravel $guarded, or fields that are never filled
	fillable []string
	open     bool // Laravel: $guarded = []
	bound    bool // Laravel: $fillable or $guarded is set
	counted  bool // a column with [Timestamp] or @Version counts the changes
}

type modelField struct {
	name, typ string
	ref       string // the other kind of record it points to
}

func (m *model) add(name, typ, ref string) {
	if m == nil || name == "" || len(m.fields) > 200 {
		return
	}
	for i := range m.fields {
		if m.fields[i].name == name {
			if m.fields[i].ref == "" {
				m.fields[i].ref = ref
			}
			return
		}
	}
	m.fields = append(m.fields, modelField{name, typ, ref})
}

func (m *model) field(name string) *modelField {
	if m == nil {
		return nil
	}
	n := plain(name)
	for i := range m.fields {
		if plain(m.fields[i].name) == n {
			return &m.fields[i]
		}
	}
	return nil
}

// versioned: the record counts its changes, so a second change that started
// from the same number is refused.
func (m *model) versioned() bool {
	if m == nil {
		return false
	}
	if m.counted {
		return true
	}
	for _, f := range m.fields {
		switch plain(f.name) {
		case "version", "lockversion", "rowversion", "xmin", "concurrencystamp", "concurrencytoken", "optlock":
			return true
		}
	}
	return false
}

// secret: it holds something that its owner would not want others to read.
func (m *model) secret() bool {
	if m == nil {
		return false
	}
	for _, f := range m.fields {
		if n := plain(f.name); hasAny(n, "secret", "ssn", "socialsecurity", "iban", "cardnumber", "privatekey", "diagnosis", "salary", "passportn", "taxid", "bankaccount", "accountnumber", "medical", "dateofbirth", "birthdate") {
			return true
		}
	}
	return false
}

// owner is the field that says whose record it is.
func (m *model) owner() string {
	if m == nil {
		return ""
	}
	group := ""
	for _, f := range m.fields {
		if !ownerField(f.name) && !(f.ref != "" && userResource(f.ref)) {
			continue
		}
		if plain(f.name) == "username" || plain(f.name) == "email" || plain(f.name) == "name" || userResource(m.res) && f.ref == "" {
			continue
		}
		if userField(f.name) || userResource(f.ref) {
			return f.name
		}
		if group == "" {
			group = f.name
		}
	}
	return group
}

// parent is a record this one belongs to, such as the order of an item.
func (m *model) parent() string {
	if m == nil {
		return ""
	}
	for _, f := range m.fields {
		if f.ref != "" && !userResource(f.ref) {
			return f.ref
		}
	}
	return ""
}

// powers are the fields that say what a user may do.
func (m *model) powers() []string {
	var out []string
	if m == nil {
		return nil
	}
	for _, f := range m.fields {
		if roleField(f.name) {
			out = append(out, f.name)
		}
	}
	return out
}

func (p *project) model(res string) *model {
	m := p.models[res]
	if m == nil {
		m = &model{res: res}
		p.models[res] = m
	}
	return m
}

// fromSchema reads a schema that is an object: mongoose, drizzle,
// sequelize.
func (m *model) fromSchema(s *val, at place) {
	if s == nil || s.obj == nil {
		return
	}
	m.at = at
	for _, k := range s.obj.order {
		if strings.HasPrefix(k, "#") {
			continue
		}
		typ, ref := "", ""
		v := s.obj.fields[k]
		if v != nil && len(v.list) == 1 {
			v = v.list[0]
		}
		if v != nil && v.obj != nil {
			if r := v.obj.get("ref"); r != nil && r.lit {
				ref = resource(r.text)
			}
		}
		if ref == "" {
			if w := v.find(func(x *val) bool { return x.model != "" }); w != nil && v.model == "" {
				ref = w.model
			}
		}
		m.add(k, typ, ref)
	}
}

var (
	prismaModel = regexp.MustCompile(`(?ms)^\s*model\s+(\w+)\s*\{(.*?)^\s*\}`)
	createTable = regexp.MustCompile("(?is)create\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?[`\"\\[]?([\\w.\"`]+)[`\"\\]]?\\s*\\(")
	sqlRefs     = regexp.MustCompile("(?i)references\\s+[`\"\\[]?([\\w.\"`]+)")
	sqlForeign  = regexp.MustCompile("(?i)foreign\\s+key\\s*\\(\\s*[`\"\\[]?(\\w+)[`\"\\]]?\\s*\\)\\s*references\\s+[`\"\\[]?([\\w.\"`]+)")
	sqlColumn   = regexp.MustCompile("^\\s*[`\"\\[]?(\\w+)[`\"\\]]?\\s+(\\w+)")
)

func cleanName(s string) string {
	return lastPart(strings.NewReplacer("`", "", `"`, "", "[", "", "]", "").Replace(s))
}

// schemas learns the shape of the stored records from everything that
// declares it.
func (p *project) schemas(in []Input) {
	for _, x := range in {
		if strings.HasSuffix(x.Path, ".prisma") {
			p.prisma(x)
		}
		if strings.HasSuffix(x.Path, ".sql") && len(x.Text) < 1<<20 {
			p.namedStatements(x)
		}
		if len(x.Text) < 1<<20 && anyOf(x.Text, "table", "TABLE", "Table") && createTable.MatchString(x.Text) {
			p.tables(x)
		}
	}
	for _, f := range p.files {
		for _, c := range f.classes {
			p.classModel(c)
		}
		if f.lang == rb && strings.HasSuffix(f.path, "schema.rb") {
			p.railsSchema(f)
		}
		if f.lang == php && strings.Contains(f.path, "migrations/") {
			p.laravelTables(f)
		}
	}
}

func (p *project) prisma(x Input) {
	names := map[string]bool{}
	ms := prismaModel.FindAllStringSubmatch(x.Text, -1)
	for _, m := range ms {
		names[m[1]] = true
	}
	for _, m := range ms {
		t := p.model(resource(m[1]))
		t.at = place{name: x.Path}
		refs := map[string]string{}
		type col struct{ n, t string }
		var cols []col
		for _, l := range strings.Split(m[2], "\n") {
			if i := strings.Index(l, "//"); i >= 0 {
				l = l[:i]
			}
			fs := strings.Fields(l)
			if len(fs) < 2 || strings.HasPrefix(fs[0], "@") {
				continue
			}
			typ := strings.TrimRight(fs[1], "?")
			if strings.HasSuffix(typ, "[]") {
				continue
			}
			if names[typ] {
				if i := strings.Index(l, "fields:"); i >= 0 {
					in := l[i+7:]
					if a, b := strings.IndexByte(in, '['), strings.IndexByte(in, ']'); a >= 0 && b > a {
						for _, n := range strings.Split(in[a+1:b], ",") {
							refs[strings.TrimSpace(n)] = resource(typ)
						}
					}
				}
				continue
			}
			cols = append(cols, col{fs[0], typ})
		}
		for _, c := range cols {
			t.add(c.n, c.t, refs[c.n])
		}
	}
}

func (p *project) tables(x Input) {
	for _, loc := range createTable.FindAllStringSubmatchIndex(x.Text, -1) {
		name := cleanName(x.Text[loc[2]:loc[3]])
		r := resource(name)
		if r == "" {
			r = strings.ToLower(name)
		}
		m := p.model(r)
		m.at = place{name: x.Path}
		body := parens(x.Text, loc[1]-1)
		for _, part := range splitTop(body) {
			c := sqlColumn.FindStringSubmatch(part)
			if f := sqlForeign.FindStringSubmatch(part); f != nil {
				m.add(f[1], "", "")
				if q := m.field(f[1]); q != nil {
					q.ref = resource(cleanName(f[2]))
				}
				continue
			}
			if c == nil {
				continue
			}
			switch strings.ToLower(c[1]) {
			case "primary", "foreign", "unique", "constraint", "key", "index", "check", "exclude", "fulltext", "like":
				continue
			}
			ref := ""
			if q := sqlRefs.FindStringSubmatch(part); q != nil {
				ref = resource(cleanName(q[1]))
			}
			m.add(c[1], strings.ToLower(c[2]), ref)
		}
	}
}

// parens returns the text between the bracket at i and the one that closes
// it.
func parens(s string, i int) string {
	d := 0
	for j := i; j < len(s) && j < i+40_000; j++ {
		switch s[j] {
		case '(':
			d++
		case ')':
			if d--; d == 0 {
				return s[i+1 : j]
			}
		}
	}
	return ""
}

func splitTop(s string) []string {
	var out []string
	d, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			d++
		case ')':
			d--
		case ',':
			if d == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

var columnMakers = set("Column mapped_column relationship ForeignKey OneToOneField ManyToManyField Relationship Field")

// classModel reads a class whose objects are stored.
func (p *project) classModel(c *class) {
	r := p.modelName(c)
	if r == "" {
		return
	}
	m := p.model(r)
	if m.at.file == nil {
		m.at = place{c.file, c.line, c.name}
	}
	c.file.models = true
	for _, x := range c.file.classes {
		if len(x.funcs) > 0 && p.modelName(x) == "" {
			c.file.models = false
		}
	}
	if c.file.lang == py && p.isA(c, "AbstractUser", "PermissionsMixin") {
		m.add("is_staff", "BooleanField", "")
		m.add("is_superuser", "BooleanField", "")
	}
	chain := p.lineage(c)
	for i := len(chain) - 1; i >= 0; i-- {
		for _, f := range chain[i].fields {
			if chain[i].file.lang != py && hasDeco(f.decos, "Timestamp", "ConcurrencyCheck", "Version") != nil {
				m.counted = true
			}
			if strings.HasPrefix(f.name, "$") || strings.HasPrefix(f.name, "__") {
				continue
			}
			switch c.file.lang {
			case py:
				if f.init == nil && f.typ == "" {
					continue
				}
				ref, col := "", f.typ != ""
				if f.init != nil && f.init.op == xCall {
					n := lastName(dotted(f.init.x))
					if n == "relationship" || n == "Relationship" || n == "GenericRelation" || n == "ManyToManyField" {
						continue
					}
					col = col || columnMakers[n] || strings.HasSuffix(n, "Field")
					walk(f.init, func(x *expr) bool {
						if _, k := callee(x); k == "ForeignKey" || k == "OneToOneField" || k == "ForeignKeyField" || k == "ReferenceField" {
							a := arg(x, 0)
							t, ok := a.str()
							if !ok {
								t = lastName(dotted(a))
							}
							if i := strings.LastIndexByte(t, '.'); i > 0 && k == "ForeignKey" && strings.Contains(n, "olumn") {
								t = t[:i]
							}
							if t == "settings.AUTH_USER_MODEL" || t == "AUTH_USER_MODEL" || t == "auth.User" {
								t = "User"
							}
							if t == "self" {
								t = c.name
							}
							ref = resource(t)
						}
						return true
					})
				}
				if col {
					m.add(f.name, f.typ, ref)
				}
			case php:
				switch f.name {
				case "fillable", "guarded":
					m.bound = true
					n := 0
					if f.init != nil {
						for _, a := range f.init.args {
							if s, ok := a.str(); ok {
								n++
								if f.name == "fillable" {
									m.fillable = append(m.fillable, s)
									m.add(s, "", "")
								} else {
									m.guarded = append(m.guarded, s)
								}
							}
						}
					}
					if f.name == "guarded" && n == 0 {
						m.open = true
					}
				case "casts", "attributes", "hidden":
					if f.init != nil {
						for _, a := range f.init.args {
							if a == nil {
								continue
							}
							k := a.name
							if a.op == xPair && k == "" {
								k, _ = a.x.str()
							}
							if a.op == xStr {
								k = a.name
							}
							m.add(k, "", "")
						}
					}
				default:
					if hasDeco(f.decos, "Column", "ManyToOne", "JoinColumn", "Id") != nil {
						m.add(f.name, f.typ, resource(typeBase(f.typ)))
					}
				}
			case rb:
			default:
				ref := ""
				if t := p.class(typeBase(f.typ), c.file); t != nil && p.modelName(t) != "" {
					if strings.HasSuffix(f.typ, "[]") || hasAny(f.typ, "List<", "Set<", "Collection<", "Array<", "IEnumerable<") {
						continue
					}
					ref = p.modelName(t)
				}
				m.add(f.name, f.typ, ref)
			}
		}
	}
	if c.file.lang == rb {
		for _, q := range c.calls {
			_, n := callee(q)
			if n == "belongs_to" {
				if s := symList(arg(q, 0)); len(s) > 0 {
					ref := resource(s[0])
					if v, ok := namedArg(q.args, "class_name").str(); ok {
						ref = resource(v)
					}
					m.add(s[0]+"_id", "", ref)
				}
			}
			if n == "enum" && len(q.args) > 0 {
				for _, a := range q.args {
					if a.op == xNamed {
						m.add(a.name, "", "")
					}
				}
				for _, s := range symList(arg(q, 0)) {
					m.add(s, "", "")
				}
			}
		}
	}
	if c.file.lang == php {
		for _, f := range c.funcs {
			walkStmts(f.body, false, func(x *expr) bool {
				recv, n := callee(x)
				if n == "belongsTo" && recv != nil && recv.name == "this" {
					t := strings.TrimSuffix(dotted(arg(x, 0)), ".class")
					k := f.name + "_id"
					if s, ok := arg(x, 1).str(); ok {
						k = s
					}
					m.add(k, "", resource(lastName(t)))
				}
				return true
			})
		}
	}
}

func (p *project) railsSchema(f *file) {
	for _, s := range f.top {
		walk(s.x, func(x *expr) bool {
			_, n := callee(x)
			if n != "define" {
				return true
			}
			b := lastLambda(x)
			if b == nil {
				return false
			}
			for _, t := range b.body {
				if _, n := callee(t.x); n != "create_table" {
					continue
				}
				names := symList(arg(t.x, 0))
				cols := lastLambda(t.x)
				if len(names) == 0 || cols == nil {
					continue
				}
				m := p.model(resource(names[0]))
				for _, c := range cols.body {
					_, k := callee(c.x)
					if k == "index" || k == "timestamps" || k == "" {
						continue
					}
					for _, w := range symList(arg(c.x, 0)) {
						ref := ""
						if strings.HasSuffix(w, "_id") {
							ref = resource(strings.TrimSuffix(w, "_id"))
						}
						if k == "references" || k == "belongs_to" {
							ref = resource(w)
							w += "_id"
						}
						m.add(w, k, ref)
					}
				}
			}
			return false
		})
	}
}

func (p *project) laravelTables(f *file) {
	visit := func(ss []*stmt) {
		walkStmts(ss, true, func(x *expr) bool {
			recv, n := callee(x)
			if n != "create" && n != "table" || recv == nil || lastName(dotted(recv)) != "Schema" {
				return true
			}
			names := symList(arg(x, 0))
			b := lastLambda(x)
			if len(names) == 0 || b == nil {
				return true
			}
			m := p.model(resource(names[0]))
			for _, s := range b.body {
				walk(s.x, func(q *expr) bool {
					r, k := callee(q)
					if r == nil || r.op != xIdent {
						return true
					}
					for _, w := range symList(arg(q, 0)) {
						if k == "index" || k == "unique" || k == "primary" || strings.HasPrefix(k, "drop") {
							continue
						}
						ref := ""
						if strings.HasSuffix(w, "_id") {
							ref = resource(strings.TrimSuffix(w, "_id"))
						}
						m.add(w, k, ref)
					}
					return true
				})
			}
			return false
		})
	}
	visit(f.top)
	for _, x := range f.funcs {
		if !x.lambda {
			visit(x.body)
		}
	}
}

// named models in a fixed order, for messages and tests.
func (p *project) modelNames() []string {
	var out []string
	for n := range p.models {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
