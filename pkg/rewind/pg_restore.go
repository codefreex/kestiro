// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// How PostgreSQL tables come back after a schema change. Everything runs in
// the recovery's own transaction, so it is all or nothing.

var _ schemaEngine = pgDialect{}

func (pgDialect) tableDef(ctx context.Context, q queryer, name string) (*TableDef, error) {
	var s sql.NullString
	err := q.QueryRowContext(ctx, `SELECT kestiro_table_def(to_regclass($1))::text WHERE to_regclass($1) IS NOT NULL`, quoteQualified(name)).Scan(&s)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the definition of %s: %w", displayTable(name), err)
	}
	return decodeDef(s.String)
}

// lineage follows a table through rebuilds: when Kestiro builds a table
// again it gets a new object id and new column numbers.
type lineage struct {
	OID  int64       `json:"oid"`
	Nums map[int]int `json:"nums"`
}

func pgLineage(ctx context.Context, q queryer, oid int64) (int64, map[int]int, error) {
	var nums map[int]int
	for i := 0; i < 1000; i++ {
		var raw string
		err := q.QueryRowContext(ctx, `SELECT value FROM kestiro_settings WHERE key = $1`, "table:"+strconv.FormatInt(oid, 10)).Scan(&raw)
		if err == sql.ErrNoRows {
			return oid, nums, nil
		}
		if err != nil {
			return 0, nil, err
		}
		var l lineage
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			return 0, nil, fmt.Errorf("read table history: %w", err)
		}
		if nums == nil {
			nums = l.Nums
		} else {
			next := map[int]int{}
			for a, b := range nums {
				if c, ok := l.Nums[b]; ok {
					next[a] = c
				}
			}
			nums = next
		}
		oid = l.OID
	}
	return oid, nums, nil
}

func (pgDialect) currentName(ctx context.Context, q queryer, s SavedTable) (string, bool, error) {
	oid, _, err := pgLineage(ctx, q, s.Def.OID)
	if err != nil {
		return "", false, err
	}
	var name string
	err = q.QueryRowContext(ctx, `SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = $1::bigint::oid AND c.relkind IN ('r','p')`, oid).Scan(&name)
	if err == nil {
		return name, false, nil
	}
	if err != sql.ErrNoRows {
		return "", false, err
	}
	var exists bool
	if err := q.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, quoteQualified(s.Table)).Scan(&exists); err != nil {
		return "", false, err
	}
	if exists {
		return s.Table, true, nil
	}
	return "", false, nil
}

func (pgDialect) lockTables(ctx context.Context, q queryer, names []string) error {
	for _, n := range names {
		if _, err := q.ExecContext(ctx, `LOCK TABLE `+quoteQualified(n)+` IN ACCESS EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock %s: %w", displayTable(n), err)
		}
	}
	return nil
}

func (pgDialect) saveTable(ctx context.Context, q queryer, name, reason, tag string, event int64, recovery string, rows bool) (int64, error) {
	var id int64
	var ev, rec any
	if event > 0 {
		ev = event
	}
	if recovery != "" {
		rec = recovery
	}
	if err := q.QueryRowContext(ctx, `SELECT kestiro_save_table(to_regclass($1), $2, $3, $4, $5, $6)`, quoteQualified(name), reason, tag, ev, rec, rows).Scan(&id); err != nil {
		return 0, fmt.Errorf("%w: %s: %v", ErrNoSaved, displayTable(name), err)
	}
	return id, nil
}

// fingerprint covers every row and the definition, so an undo notices any
// later change.
func (d pgDialect) fingerprint(ctx context.Context, q queryer, name string) (string, error) {
	def, err := d.tableDef(ctx, q, name)
	if err != nil || def == nil {
		return "absent", err
	}
	var s string
	if err := q.QueryRowContext(ctx, `SELECT count(*)::text || ':' || COALESCE(sum(hashtextextended(x::text, 0)::numeric), 0)::text FROM `+quoteQualified(name)+` AS x`).Scan(&s); err != nil {
		return "", fmt.Errorf("fingerprint %s: %w", displayTable(name), err)
	}
	return def.shape() + ":" + s, nil
}

func pgColumnSQL(c ColumnDef) string {
	s := quoteIdent(c.Name) + " " + c.Type
	if c.Collation != "" {
		s += " COLLATE " + c.Collation
	}
	if c.Generated != "" {
		kind := " STORED"
		if c.Generated == "v" {
			kind = " VIRTUAL"
		}
		s += " GENERATED ALWAYS AS (" + c.Expr + ")" + kind
	}
	if c.NotNull {
		s += " NOT NULL"
	}
	return s
}

func pgIdentity(d *TableDef, c ColumnDef) string {
	kind := "BY DEFAULT"
	if c.Identity == "a" {
		kind = "ALWAYS"
	}
	s := "ADD GENERATED " + kind + " AS IDENTITY"
	for _, q := range d.Sequences {
		if q.Identity && q.Column == c.Name {
			s += " (SEQUENCE NAME " + q.Name + " " + pgSeqOptions(q) + ")"
		}
	}
	return s
}

func pgSeqOptions(q SequenceDef) string {
	s := fmt.Sprintf("INCREMENT BY %s MINVALUE %s MAXVALUE %s START WITH %s CACHE %s", q.Increment, q.Min, q.Max, q.Start, q.Cache)
	if q.Cycle {
		s += " CYCLE"
	}
	return s
}

// pgSetval moves a sequence to where it was, but never backwards when it
// still exists and went further.
func pgSetval(q SequenceDef) string {
	return fmt.Sprintf("SELECT CASE WHEN s.is_called AND (s.last_value - (%s)) * sign(%s) > 0 THEN s.last_value ELSE setval(%s::regclass, %s, %t) END FROM %s s",
		q.Last, q.Increment, sqlString(q.Name), q.Last, q.Called, q.Name)
}

func pgOptions(o []string) string {
	parts := make([]string, len(o))
	for i, kv := range o {
		k, v, _ := strings.Cut(kv, "=")
		parts[i] = k + " = " + sqlString(v)
	}
	return strings.Join(parts, ", ")
}

func pgGrants(on string, gs []GrantDef) []restoreStmt {
	var out []restoreStmt
	for _, g := range gs {
		s := "GRANT " + g.Privilege + " ON " + on + " TO " + g.To
		if g.Grantable {
			s += " WITH GRANT OPTION"
		}
		out = append(out, restoreStmt{SQL: s, Phase: 3, Optional: "give " + g.To + " its " + strings.ToLower(g.Privilege) + " right on " + on + " back"})
	}
	return out
}

func pgPolicy(on string, p PolicyDef) string {
	kind, cmd := "PERMISSIVE", "ALL"
	if !p.Permissive {
		kind = "RESTRICTIVE"
	}
	switch p.Cmd {
	case "r":
		cmd = "SELECT"
	case "a":
		cmd = "INSERT"
	case "w":
		cmd = "UPDATE"
	case "d":
		cmd = "DELETE"
	}
	s := "CREATE POLICY " + quoteIdent(p.Name) + " ON " + on + " AS " + kind + " FOR " + cmd + " TO " + strings.Join(p.Roles, ", ")
	if p.Using != "" {
		s += " USING (" + p.Using + ")"
	}
	if p.Check != "" {
		s += " WITH CHECK (" + p.Check + ")"
	}
	return s
}

func pgConstraint(table, name, def string) string {
	return "ALTER TABLE " + table + " ADD CONSTRAINT " + quoteIdent(name) + " " + def
}

func pgOwner(kind, name, owner string) restoreStmt {
	return restoreStmt{SQL: "ALTER " + kind + " " + name + " OWNER TO " + quoteIdent(owner), Optional: "make " + owner + " the owner of " + name + " again"}
}

// pgBuildTable creates table d from scratch and fills it from sel, a query
// that returns d's writable columns in order. drop names a table to remove
// before the new one takes its place. The rest of the definition follows in
// phases 2 and 3.
func pgBuildTable(d *TableDef, sel, drop, workName, user string) []restoreStmt {
	name := quoteQualified(d.stored())
	build := name
	var out []restoreStmt
	add := func(phase int, s string) { out = append(out, restoreStmt{SQL: s, Phase: phase}) }
	addStmt := func(phase int, s restoreStmt) { s.Phase = phase; out = append(out, s) }
	if d.Schema != "" && d.Schema != "public" {
		add(1, "CREATE SCHEMA IF NOT EXISTS "+quoteIdent(d.Schema))
	}
	cols := pgCols(d.table().Writable(), "")
	partitioned := d.PartitionKey != ""
	source := sel
	if drop != "" {
		if partitioned {
			// The partitions keep their names, so the rows wait in a copy.
			add(1, "CREATE TEMP TABLE "+quoteIdent(workName)+" ON COMMIT DROP AS "+sel)
			source = "SELECT " + cols + " FROM pg_temp." + quoteIdent(workName)
		} else {
			build = quoteQualified(d.Schema + "." + workName)
		}
	}
	dropOld := func() {
		if drop == "" {
			return
		}
		for _, q := range d.Sequences {
			if !q.Identity { // sequences of serial columns are used again
				addStmt(1, restoreStmt{SQL: "ALTER SEQUENCE IF EXISTS " + q.Name + " OWNED BY NONE", Optional: "keep sequence " + q.Name})
			}
		}
		add(1, "DROP TABLE "+quoteQualified(drop)+" CASCADE")
	}
	if partitioned {
		dropOld()
	}
	var defs []string
	for _, c := range d.Columns {
		defs = append(defs, pgColumnSQL(c))
	}
	create := "CREATE "
	if d.Unlogged {
		create += "UNLOGGED "
	}
	create += "TABLE " + build + " (" + strings.Join(defs, ", ") + ")"
	if partitioned {
		create += " PARTITION BY " + d.PartitionKey
	}
	if o := pgOptions(d.Options); o != "" && !partitioned {
		create += " WITH (" + o + ")"
	}
	add(1, create)
	for _, p := range d.Partitions {
		s := "CREATE TABLE " + p.Name + " PARTITION OF " + p.Parent + " " + p.Bound
		if p.Key != "" {
			s += " PARTITION BY " + p.Key
		}
		add(1, s)
	}
	out = append(out, restoreStmt{SQL: "INSERT INTO " + build + " (" + cols + ") " + source, Phase: 1, Fill: true})
	if !partitioned && drop != "" {
		dropOld()
		add(1, "ALTER TABLE "+build+" RENAME TO "+quoteIdent(d.Name))
		add(1, pgNotNullNames(name, workName, d.Name))
	}
	if d.Owner != "" && d.Owner != user {
		addStmt(1, pgOwner("TABLE", name, d.Owner))
	}
	for _, q := range d.Sequences {
		if !q.Identity {
			add(2, "CREATE SEQUENCE IF NOT EXISTS "+q.Name+" AS "+q.Type+" "+pgSeqOptions(q))
			if d.Owner != "" && d.Owner != user {
				addStmt(2, pgOwner("SEQUENCE", q.Name, d.Owner))
			}
		}
	}
	for _, c := range d.Columns {
		switch {
		case c.Identity != "":
			add(2, "ALTER TABLE "+name+" ALTER COLUMN "+quoteIdent(c.Name)+" "+pgIdentity(d, c))
		case c.Default != "":
			add(2, "ALTER TABLE "+name+" ALTER COLUMN "+quoteIdent(c.Name)+" SET DEFAULT "+c.Default)
		}
		if c.Comment != "" {
			add(3, "COMMENT ON COLUMN "+name+"."+quoteIdent(c.Name)+" IS "+sqlString(c.Comment))
		}
	}
	for _, q := range d.Sequences {
		if !q.Identity {
			add(2, "ALTER SEQUENCE "+q.Name+" OWNED BY "+name+"."+quoteIdent(q.Column))
		}
		add(2, pgSetval(q))
	}
	for _, c := range d.Constraints {
		phase := 2
		if c.Kind == "f" {
			phase = 3
		}
		out = append(out, restoreStmt{SQL: pgConstraint(name, c.Name, c.Def), Phase: phase, Once: "constraint:" + d.stored() + ":" + c.Name})
		if c.Comment != "" {
			add(3, "COMMENT ON CONSTRAINT "+quoteIdent(c.Name)+" ON "+name+" IS "+sqlString(c.Comment))
		}
	}
	for _, i := range d.Indexes {
		add(2, pgIndex(i.Def))
	}
	if d.PartitionOf != "" {
		add(2, "ALTER TABLE "+d.PartitionOf+" ATTACH PARTITION "+name+" "+d.PartitionBound)
	}
	add(2, "ANALYZE "+name)
	return append(out, pgSurroundings(d, name, user)...)
}

// pgNotNullNames gives a rebuilt table's NOT NULL rules the names the server
// would have given them. PostgreSQL 18 names them after the table, so they
// would keep Kestiro's working name; older versions have none.
func pgNotNullNames(name, workName, table string) string {
	return `DO $kestiro$
	DECLARE r record;
	BEGIN
		FOR r IN SELECT conname FROM pg_constraint WHERE conrelid = ` + sqlString(name) + `::regclass AND contype = 'n' AND starts_with(conname, ` + sqlString(workName+"_") + `) LOOP
			EXECUTE format('ALTER TABLE ` + strings.ReplaceAll(strings.ReplaceAll(name, "%", "%%"), "'", "''") + ` RENAME CONSTRAINT %I TO %I', r.conname, left(` + sqlString(table) + ` || substr(r.conname, ` + strconv.Itoa(len([]rune(workName))+1) + `), 63));
		END LOOP;
	END $kestiro$`
}

// pgIndex also builds the index on partitions, which ON ONLY would skip.
func pgIndex(def string) string { return strings.Replace(def, " ON ONLY ", " ON ", 1) }

// pgSurroundings restores what belongs to a table but is not inside it.
func pgSurroundings(d *TableDef, name, user string) []restoreStmt {
	var out []restoreStmt
	add := func(s string) { out = append(out, restoreStmt{SQL: s, Phase: 3}) }
	if d.Comment != "" {
		add("COMMENT ON TABLE " + name + " IS " + sqlString(d.Comment))
	}
	if s := pgReplica(d); s != "" {
		add("ALTER TABLE " + name + " REPLICA IDENTITY " + s)
	}
	for _, p := range d.Policies {
		add(pgPolicy(name, p))
	}
	if d.RLS {
		add("ALTER TABLE " + name + " ENABLE ROW LEVEL SECURITY")
	}
	if d.ForceRLS {
		add("ALTER TABLE " + name + " FORCE ROW LEVEL SECURITY")
	}
	for _, g := range d.Triggers {
		out = append(out, pgTrigger(name, g)...)
	}
	for _, f := range d.Inbound {
		out = append(out, pgInbound(f))
	}
	for _, v := range d.Views {
		out = append(out, pgView(v, user)...)
	}
	return append(out, pgGrants(name, d.Grants)...)
}

func pgReplica(d *TableDef) string {
	switch d.ReplicaIdentity {
	case "f":
		return "FULL"
	case "n":
		return "NOTHING"
	case "i":
		return "USING INDEX " + quoteIdent(d.ReplicaIndex)
	}
	return ""
}

func pgInbound(f InboundDef) restoreStmt {
	return restoreStmt{SQL: pgConstraint(f.Table, f.Name, f.Def), Phase: 3, Once: "constraint:" + strings.ReplaceAll(f.Table, `"`, "") + ":" + f.Name,
		Optional: "add foreign key " + f.Name + " of " + displayTable(f.Table) + " again"}
}

func pgTriggerState(name string, g ObjectDef) string {
	switch g.Enabled {
	case "D":
		return "ALTER TABLE " + name + " DISABLE TRIGGER " + quoteIdent(g.Name)
	case "R":
		return "ALTER TABLE " + name + " ENABLE REPLICA TRIGGER " + quoteIdent(g.Name)
	case "A":
		return "ALTER TABLE " + name + " ENABLE ALWAYS TRIGGER " + quoteIdent(g.Name)
	}
	return "ALTER TABLE " + name + " ENABLE TRIGGER " + quoteIdent(g.Name)
}

func pgTrigger(name string, g ObjectDef) []restoreStmt {
	out := []restoreStmt{{SQL: g.Def, Phase: 3}}
	if g.Enabled != "" && g.Enabled != "O" {
		out = append(out, restoreStmt{SQL: pgTriggerState(name, g), Phase: 3})
	}
	return out
}

func pgView(v ViewDef, user string) []restoreStmt {
	kind := "VIEW "
	if v.Materialized {
		kind = "MATERIALIZED VIEW "
	}
	s := "CREATE " + kind + v.Name
	if o := pgOptions(v.Options); o != "" {
		s += " WITH (" + o + ")"
	}
	s += " AS " + strings.TrimSuffix(strings.TrimSpace(v.Def), ";")
	key := "view:" + v.Name
	out := []restoreStmt{{SQL: s, Once: key, Optional: "create view " + displayTable(v.Name) + " again"}}
	for i, x := range v.Indexes {
		out = append(out, restoreStmt{SQL: x, Once: key + ":i" + strconv.Itoa(i), Optional: "create an index of view " + displayTable(v.Name) + " again"})
	}
	if v.Comment != "" {
		out = append(out, restoreStmt{SQL: "COMMENT ON " + kind + v.Name + " IS " + sqlString(v.Comment), Once: key + ":c", Optional: "restore the comment of view " + displayTable(v.Name)})
	}
	if v.Owner != "" && v.Owner != user {
		o := pgOwner(strings.TrimSpace(kind), v.Name, v.Owner)
		o.Once = key + ":o"
		out = append(out, o)
	}
	for _, g := range pgGrants(v.Name, v.Grants) {
		g.Once = key + ":" + g.SQL
		out = append(out, g)
	}
	for i := range out {
		out[i].Phase = 3
	}
	return out
}

func (d pgDialect) runRestore(ctx context.Context, q queryer, w *restoreWork, phase int, done map[string]bool) (int64, []string, error) {
	var filled int64
	var notes []string
	var oldDef *TableDef
	if phase == 1 && w.have != "" && w.want != nil {
		var err error
		if oldDef, err = d.tableDef(ctx, q, w.have); err != nil {
			return 0, nil, err
		}
	}
	for _, s := range w.stmts {
		if s.Phase != phase || s.Once != "" && done[s.Once] {
			continue
		}
		if s.Once != "" {
			done[s.Once] = true
			if name, ok := strings.CutPrefix(s.Once, "constraint:"); ok {
				// The key of another table that is being brought back too.
				i := strings.LastIndexByte(name, ':')
				var n int
				if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_constraint WHERE conrelid = to_regclass($1) AND conname = $2`,
					quoteQualified(name[:i]), name[i+1:]).Scan(&n); err != nil {
					return 0, notes, err
				}
				if n > 0 {
					continue
				}
			}
		}
		if s.Optional != "" {
			if _, err := q.ExecContext(ctx, `SAVEPOINT kestiro_step`); err != nil {
				return 0, notes, err
			}
			if _, err := q.ExecContext(ctx, s.SQL); err != nil {
				if _, rerr := q.ExecContext(ctx, `ROLLBACK TO SAVEPOINT kestiro_step`); rerr != nil {
					return 0, notes, rerr
				}
				notes = append(notes, fmt.Sprintf("%s: could not %s (%s)", displayTable(w.name), s.Optional, pgMessage(err)))
			}
			if _, err := q.ExecContext(ctx, `RELEASE SAVEPOINT kestiro_step`); err != nil {
				return 0, notes, err
			}
			continue
		}
		if s.Fill {
			if err := pgFilling(ctx, q, true); err != nil {
				return 0, notes, err
			}
		}
		res, err := q.ExecContext(ctx, s.SQL)
		if err != nil {
			return 0, notes, errors.New(pgMessage(err))
		}
		if s.Fill {
			if err := pgFilling(ctx, q, false); err != nil {
				return 0, notes, err
			}
			n, _ := res.RowsAffected()
			filled += n
		}
	}
	if oldDef != nil {
		// Remember the rebuilt table's new id.
		now, err := d.tableDef(ctx, q, w.name)
		if err != nil {
			return filled, notes, err
		}
		if now != nil && now.OID != oldDef.OID {
			nums := map[int]int{}
			for _, c := range oldDef.Columns {
				if x := now.column(c.Name); x != nil {
					nums[c.Num] = x.Num
				}
			}
			b, _ := json.Marshal(lineage{OID: now.OID, Nums: nums})
			if _, err := q.ExecContext(ctx, `INSERT INTO kestiro_settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
				"table:"+strconv.FormatInt(oldDef.OID, 10), string(b)); err != nil {
				return filled, notes, err
			}
		}
	}
	return filled, notes, nil
}

// pgFilling notes in the log that saved rows go back as they were. The
// table's triggers are off meanwhile, so nothing else says whose work it is.
func pgFilling(ctx context.Context, q queryer, on bool) error {
	_, err := q.ExecContext(ctx, `SELECT kestiro_log(jsonb_build_object('session', kestiro_session(), 'actor', kestiro_actor(), 'recorded', true, 'fill', $1::boolean))`, on)
	if err != nil {
		return fmt.Errorf("mark the saved rows: %w", err)
	}
	return nil
}

func (d pgDialect) checkRestore(ctx context.Context, q queryer, w *restoreWork) ([]string, error) {
	return checkDef(ctx, q, d, w)
}

// checkDef compares a table's definition with the wanted one.
func checkDef(ctx context.Context, q queryer, d schemaEngine, w *restoreWork) ([]string, error) {
	now, err := d.tableDef(ctx, q, w.name)
	if err != nil {
		return nil, err
	}
	switch {
	case w.want == nil && now != nil:
		return []string{"the table is still there"}, nil
	case w.want == nil:
		return nil, nil
	case now == nil:
		return []string{"the table is missing after bringing it back"}, nil
	case now.shape() != w.want.shape() && myNullSpelling(now).shape() != myNullSpelling(w.want).shape():
		return []string{"the table's definition does not match the saved one: " + shapeDiff(w.want, now)}, nil
	}
	return nil, nil
}

// shapeDiff names the first differences between two definitions.
func shapeDiff(want, have *TableDef) string {
	var out []string
	add := func(f string, a ...any) {
		if len(out) < 5 {
			out = append(out, fmt.Sprintf(f, a...))
		}
	}
	for i, c := range want.Columns {
		h := have.column(c.Name)
		if h == nil {
			add("column %s is missing", c.Name)
			continue
		}
		a, b := c, *h
		a.Num, b.Num, a.ACL, b.ACL = 0, 0, "", ""
		if a != b {
			add("column %s is %+v, wanted %+v", c.Name, b, a)
		} else if i < len(have.Columns) && have.Columns[i].Name != c.Name {
			add("column %s is in another place", c.Name)
		}
	}
	for _, c := range have.Columns {
		if want.column(c.Name) == nil {
			add("column %s is extra", c.Name)
		}
	}
	cmp := func(what string, w, h []ObjectDef) {
		m := map[string]ObjectDef{}
		for _, x := range h {
			m[x.Name] = x
		}
		for _, x := range w {
			y, ok := m[x.Name]
			if !ok {
				add("%s %s is missing", what, x.Name)
			} else if y.Def != x.Def || y.Enabled != x.Enabled {
				add("%s %s is %q, wanted %q", what, x.Name, y.Def, x.Def)
			}
			delete(m, x.Name)
		}
		for n := range m {
			add("%s %s is extra", what, n)
		}
	}
	cmp("constraint", want.Constraints, have.Constraints)
	cmp("index", want.Indexes, have.Indexes)
	cmp("trigger", want.Triggers, have.Triggers)
	if len(out) == 0 {
		return "a table setting differs"
	}
	return strings.Join(out, "; ")
}
