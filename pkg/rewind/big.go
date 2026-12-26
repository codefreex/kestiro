// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Recoveries of very many rows. An UPDATE without a WHERE can change a
// million rows, which do not fit in memory, on a screen or in one plan. The
// rows only the sessions changed all go the same way, so they are counted,
// written and checked in pieces, and only the rows that need a look (someone
// else changed them, or other rows are in the way) are planned one by one.

var (
	// bigFrom is the number of recorded changes from which a recovery works
	// in pieces.
	bigFrom = 10_000
	// bigTable is the number of changed rows up to which a table is still
	// shown row by row.
	bigTable = 5_000
	// bigCareful is how many rows are planned one by one at most, and
	// bigMost how many rows one recovery takes in all.
	bigCareful = 100_000
	bigMost    = 10_000_000
	// bigPiece is how many rows are in memory at a time.
	bigPiece = 1_000
)

// BulkPart says what happens to many rows of one table.
type BulkPart struct {
	Table string   `json:"table"`
	Kind  StepKind `json:"kind"`
	Rows  int      `json:"rows"`
	// Fields counts the rows in which each field goes back.
	Fields map[string]int `json:"fields,omitempty"`
	Note   string         `json:"note"`
	// Sample is the first few rows.
	Sample []Step `json:"sample,omitempty"`
	// Fingerprint covers every row and what it will hold.
	Fingerprint string `json:"fingerprint"`
}

const bulkSample = 10

// RowsWritten counts the rows the bulk parts write.
func (p *Plan) bulkRows() int {
	n := 0
	for _, b := range p.Bulk {
		n += b.Rows
	}
	return n
}

type rowHash [16]byte

func hashText(parts ...string) rowHash {
	h := sha256.New()
	for _, s := range parts {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	var out rowHash
	copy(out[:], h.Sum(nil))
	return out
}

func rowSum(t *Table, r Row) rowHash {
	if r == nil {
		return rowHash{}
	}
	return hashText(canonical(writableOnly(t, r)))
}

// What becomes of a row.
const (
	bigNone     = iota // added and removed again, or already as it was
	bigRestore         // changed back
	bigReinsert        // put back
	bigDelete          // removed
)

var bigKinds = []uint8{bigNone, bigRestore, bigReinsert, bigDelete}

// bigRow is all that stays in memory of a row.
type bigRow struct {
	key, want   rowHash
	first, last int64   // changes, from the sessions' first one on
	more        []int64 // changes in between
	table       int32
	kind        uint8
	existed     bool // before the sessions
	alive       bool // after the last change
	careful     bool // planned one by one
	void        bool // marked instead of removed
	fks         uint16
}

type bigWork struct {
	t        *Target
	mine     func(session string, id int64) bool // changes to put back
	skip     map[string]bool                     // sessions that count as if they never were
	tables   []*Table
	index    map[string]int32
	rows     []bigRow
	byKey    map[rowHash]int32
	pulled   int
	settings Settings
	res      map[string]Resolution
	activity map[string]*TableActivity
	only     bool // read the sessions' own changes only
}

func (b *bigWork) table(name string) (int32, bool) {
	if b == nil {
		return 0, false
	}
	i, ok := b.index[name]
	return i, ok
}

func (b *bigWork) row(kt string) *bigRow {
	if b == nil {
		return nil
	}
	if i, ok := b.byKey[hashText(kt)]; ok {
		return &b.rows[i]
	}
	return nil
}

func (b *bigWork) care(r *bigRow) {
	if !r.careful {
		r.careful = true
		b.pulled++
	}
}

// pull has a row planned one by one from now on.
func (b *bigWork) pull(kt string) {
	if r := b.row(kt); r != nil {
		b.care(r)
	}
}

// brings reports whether the bulk parts put back the row of tbl that holds
// vals in cols.
func (b *bigWork) brings(tbl *Table, cols []string, vals Row) bool {
	if b == nil || !slices.Equal(cols, tbl.PK) {
		return false
	}
	r := b.row(keyText(tbl.Name, vals))
	return r != nil && !r.careful && r.kind == bigReinsert
}

// leaves is planIndex.leaves for rows of the bulk parts.
func (b *bigWork) leaves(tbl *Table, kt string, cols []string) bool {
	r := b.row(kt)
	if r == nil || r.careful {
		return false
	}
	switch r.kind {
	case bigDelete:
		return !r.void
	case bigRestore:
		for i, fk := range tbl.FKs {
			if i < 16 && r.fks&(1<<i) != 0 && slices.Equal(fk.Columns, cols) {
				return true
			}
		}
	}
	return false
}

// movedKey is a condition that is true for a recorded update that gave a row
// another primary key.
func movedKey(t *Target, tbl *Table) string {
	list := make([]string, len(tbl.PK))
	for i, c := range tbl.PK {
		path := sqlString(`$."` + strings.ReplaceAll(strings.ReplaceAll(c, `\`, `\\`), `"`, `\"`) + `"`)
		switch t.Engine {
		case Postgres:
			list[i] = `before_image->` + sqlString(c) + ` IS DISTINCT FROM after_image->` + sqlString(c)
		case SQLite:
			list[i] = `json_extract(before_image, ` + path + `) IS NOT json_extract(after_image, ` + path + `)`
		default:
			path = myString(`$."` + strings.ReplaceAll(strings.ReplaceAll(c, `\`, `\\`), `"`, `\"`) + `"`)
			list[i] = `NOT (JSON_EXTRACT(before_image, ` + path + `) <=> JSON_EXTRACT(after_image, ` + path + `))`
		}
	}
	return `CASE WHEN op = 'update' AND (` + strings.Join(list, " OR ") + `) THEN 1 ELSE 0 END`
}

var errTooMany = errors.New("more rows than one recovery can handle")

// scan reads which rows of the tables the sessions changed, and in which
// changes, without reading the rows themselves.
func (b *bigWork) scan(ctx context.Context, q queryer, from int64) error {
	for ti, tbl := range b.tables {
		a := &TableActivity{Table: displayTable(tbl.Name)}
		b.activity[tbl.Name] = a
		perTx := map[int64]int{}
		moved, pk := movedKey(b.t, tbl), "pk"
		if b.t.Engine == Postgres {
			pk = "pk::text"
		}
		rows, err := q.QueryContext(ctx, b.t.d.rebind(`SELECT id, op, `+pk+`, COALESCE(txid, 0), COALESCE(session_id, ''), `+moved+` FROM kestiro_changes WHERE table_name = ? AND id >= ? ORDER BY id`), tbl.Name, from)
		if err != nil {
			return fmt.Errorf("read change history: %w", err)
		}
		start := len(b.rows)
		var ids []int64 // changes that gave a row another key
		var at []rowHash
		add := func(k rowHash, id int64, op Op, sess, careful bool) {
			i, ok := b.byKey[k]
			if !ok {
				if !sess {
					return // not touched by the sessions (yet)
				}
				i = int32(len(b.rows))
				b.byKey[k] = i
				b.rows = append(b.rows, bigRow{key: k, first: id, last: id, table: int32(ti), existed: op != OpInsert})
			}
			r := &b.rows[i]
			if id != r.last {
				if r.last != r.first {
					r.more = append(r.more, r.last)
				}
				r.last = id
			}
			r.alive = op != OpDelete
			if !sess || careful {
				b.care(r)
			}
		}
		for rows.Next() {
			var id, tx int64
			var op Op
			var raw, sid string
			var other int
			if err := rows.Scan(&id, &op, &raw, &tx, &sid, &other); err != nil {
				rows.Close()
				return err
			}
			if b.skip[sid] || b.skip[strings.TrimSuffix(sid, "-undo")] {
				continue
			}
			sess := b.mine(sid, id)
			if b.only && !sess {
				continue
			}
			key, err := decodeRow([]byte(raw))
			if err != nil {
				rows.Close()
				return err
			}
			k := hashText(keyText(tbl.Name, key))
			if other != 0 {
				ids, at = append(ids, id), append(at, k)
			}
			if sess {
				switch op {
				case OpInsert:
					a.Inserts++
				case OpUpdate:
					a.Updates++
				case OpDelete:
					a.Deletes++
				}
				perTx[tx]++
			}
			add(k, id, op, sess, false)
			if len(b.rows) > bigMost {
				rows.Close()
				return fmt.Errorf("%w: the sessions changed more than %d rows. Bring the tables back from a backup taken before, and put back later work with the change history", errTooMany, bigMost)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("read change history: %w", err)
		}
		for _, n := range perTx {
			a.MaxRowsOneWrite = max(a.MaxRowsOneWrite, n)
		}
		if len(ids) > 0 {
			if err := b.moves(ctx, q, tbl, int32(ti), start, ids, at); err != nil {
				return err
			}
		}
		if n := len(b.rows) - start; n <= bigTable {
			for i := start; i < len(b.rows); i++ {
				b.care(&b.rows[i])
			}
		}
	}
	b.pulled = 0
	return nil
}

// moves handles rows that got another primary key: such a change belongs to
// two rows, and both are planned one by one.
func (b *bigWork) moves(ctx context.Context, q queryer, tbl *Table, ti int32, start int, ids []int64, at []rowHash) error {
	if len(ids) > bigCareful {
		return b.tooCareful(len(ids))
	}
	for i := 0; i < len(ids); i += bigPiece {
		part := ids[i:min(len(ids), i+bigPiece)]
		got, err := b.t.changesByID(ctx, q, part)
		if err != nil {
			return err
		}
		for j, id := range part {
			c := got[id]
			if c == nil || c.After == nil {
				continue
			}
			k := hashText(keyText(tbl.Name, keyOf(c.After, tbl.PK)))
			for _, x := range []rowHash{at[i+j], k} {
				ri, ok := b.byKey[x]
				if !ok {
					if !b.mine(c.SessionID, c.ID) {
						continue
					}
					ri = int32(len(b.rows))
					b.byKey[x] = ri
					b.rows = append(b.rows, bigRow{key: x, first: id, last: id, table: ti})
				}
				r := &b.rows[ri]
				r.more = append(r.more, id) // ids are put in order when they are read
				b.care(r)
			}
		}
	}
	return nil
}

func (b *bigWork) tooCareful(n int) error {
	return fmt.Errorf("%w: %d rows need to be looked at one by one, because someone else changed them too or other rows depend on them, and %d is the most. Recover fewer sessions at a time, or bring the tables back from a backup taken before", errTooMany, n, bigCareful)
}

// carefulChanges reads the changes of the rows that are planned one by one.
func (b *bigWork) carefulChanges(ctx context.Context, q queryer) ([]Change, error) {
	seen := map[int64]bool{}
	var ids []int64
	n := 0
	for i := range b.rows {
		r := &b.rows[i]
		if !r.careful {
			continue
		}
		if n++; n > bigCareful {
			continue
		}
		for _, id := range append(append([]int64{r.first}, r.more...), r.last) {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	if n > bigCareful {
		return nil, b.tooCareful(n)
	}
	slices.Sort(ids)
	out := make([]Change, 0, len(ids))
	for i := 0; i < len(ids); i += bigPiece {
		part := ids[i:min(len(ids), i+bigPiece)]
		got, err := b.t.changesByID(ctx, q, part)
		if err != nil {
			return nil, err
		}
		for _, id := range part {
			if c := got[id]; c != nil {
				out = append(out, *c)
			}
		}
	}
	return out, nil
}

// planned reports whether a row one of whose changes was read for another
// row is itself planned one by one.
func (b *bigWork) planned(kt string) bool {
	r := b.row(kt)
	return r == nil || r.careful
}

func (t *Target) changesByID(ctx context.Context, q queryer, ids []int64) (map[int64]*Change, error) {
	list := make([]string, len(ids))
	for i, id := range ids {
		list[i] = strconv.FormatInt(id, 10)
	}
	got, err := t.changesWhere(ctx, q, `id IN (`+strings.Join(list, ",")+`)`)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]*Change, len(got))
	for i := range got {
		out[got[i].ID] = &got[i]
	}
	return out, nil
}

// piece is some rows of one table that go the same way.
type piece struct {
	table *Table
	rows  []*bigRow
	keys  []Row
	first []*Change
	last  []*Change
}

// each hands out the bulk rows of one kind of one table, piece by piece.
func (b *bigWork) each(ctx context.Context, q queryer, table int, kind uint8, fn func(p *piece) error) error {
	var part []*bigRow
	flush := func() error {
		if len(part) == 0 {
			return nil
		}
		p, err := b.read(ctx, q, table, part)
		if err != nil {
			return err
		}
		part = part[:0]
		return fn(p)
	}
	for i := range b.rows {
		r := &b.rows[i]
		if int(r.table) != table || r.kind != kind || r.careful {
			continue
		}
		if part = append(part, r); len(part) == bigPiece {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

func (b *bigWork) read(ctx context.Context, q queryer, table int, rows []*bigRow) (*piece, error) {
	ids := make([]int64, 0, 2*len(rows))
	for _, r := range rows {
		if ids = append(ids, r.first); r.last != r.first {
			ids = append(ids, r.last)
		}
	}
	got, err := b.t.changesByID(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	p := &piece{table: b.tables[table], rows: slices.Clone(rows)}
	for _, r := range rows {
		f, l := got[r.first], got[r.last]
		if f == nil || l == nil {
			return nil, errors.New("the change history changed while it was read; try again")
		}
		p.keys, p.first, p.last = append(p.keys, f.Key), append(p.first, f), append(p.last, l)
	}
	return p, nil
}

// original and final are what a row held before the sessions and after.
func (p *piece) original(i int) Row {
	if !p.rows[i].existed {
		return nil
	}
	return p.first[i].Before
}

func (p *piece) final(i int) Row {
	if !p.rows[i].alive {
		return nil
	}
	return p.last[i].After
}

// step plans one row. Only the sessions changed it, so what happened in
// between does not matter.
func (b *bigWork) step(ctx context.Context, q queryer, p *piece, i int, current Row) (*Step, error) {
	c := *p.first[i]
	c.Before, c.After = p.original(i), p.final(i)
	ev := rowEvent{change: &c, op: OpUpdate, before: c.Before, after: c.After, sess: true}
	switch {
	case c.Before == nil && c.After == nil:
		w := &rowWork{table: p.table, key: p.keys[i], current: current, events: []rowEvent{{change: &c, op: OpInsert, sess: true}, {change: &c, op: OpDelete, sess: true}}}
		return b.t.classify(ctx, q, w, b.settings, nil)
	case c.Before == nil:
		ev.op = OpInsert
	case c.After == nil:
		ev.op = OpDelete
	}
	w := &rowWork{table: p.table, key: p.keys[i], current: current, events: []rowEvent{ev}}
	st, err := b.t.classify(ctx, q, w, b.settings, nil)
	if st != nil && p.last[i].ID != p.first[i].ID {
		st.Changes = append(st.Changes, p.last[i].ID)
	}
	return st, err
}

// look plans every bulk row, checks it against the rows around it and adds
// it up. Rows that turn out to need care are pulled out, after which the
// plan has to be made again.
func (b *bigWork) look(ctx context.Context, q queryer, sc *schemaCache, p *Plan, imp *impactWork, lock bool) error {
	ix := newPlanIndex(p)
	ix.big = b
	for i := range b.rows {
		r := &b.rows[i]
		switch {
		case r.existed && r.alive:
			r.kind = bigRestore
		case r.existed:
			r.kind = bigReinsert
		case r.alive:
			r.kind = bigDelete
		default:
			r.kind = bigNone
		}
	}
	// Restored rows first: whether a removed row still has dependents
	// depends on them.
	for _, kind := range bigKinds {
		for ti, tbl := range b.tables {
			sums := map[StepKind]*partSum{}
			err := b.each(ctx, q, ti, kind, func(pc *piece) error {
				now, err := b.t.readRows(ctx, q, tbl, pc.keys, lock)
				if err != nil {
					return err
				}
				steps := make([]*Step, len(pc.rows))
				for i, r := range pc.rows {
					st, err := b.step(ctx, q, pc, i, now[i])
					if err != nil {
						return err
					}
					if st == nil {
						r.kind = bigNone
						continue
					}
					_, chosen := b.res[st.Ref]
					if chosen || has(st.Flags, FlagChangedOutside) || !st.Write || st.Kind == StepConflict || st.Kind == StepMerge {
						b.care(r)
						continue
					}
					r.void = st.Kind == StepVoid
					for j, fk := range tbl.FKs {
						if st.Kind != StepReinsert && st.Result != nil && anyKey(st.Set, fk.Columns) {
							if j >= 16 {
								b.care(r)
								break
							}
							r.fks |= 1 << j
						}
					}
					steps[i] = st
				}
				if err := b.around(ctx, q, sc, ix, pc, steps); err != nil {
					return err
				}
				for i, r := range pc.rows {
					st := steps[i]
					if st == nil || r.careful {
						continue
					}
					r.want = rowSum(tbl, st.Result)
					imp.add(st)
					s := sums[st.Kind]
					if s == nil {
						s = &partSum{part: BulkPart{Table: tbl.Name, Kind: st.Kind, Note: st.Note, Fields: map[string]int{}}, sum: sha256.New()}
						sums[st.Kind] = s
					}
					s.add(r, st)
				}
				return nil
			})
			if err != nil {
				return err
			}
			for _, k := range []StepKind{StepRestore, StepVoid, StepReinsert, StepDelete} {
				if s := sums[k]; s != nil {
					s.part.Fingerprint = hex.EncodeToString(s.sum.Sum(nil))[:32]
					p.Bulk = append(p.Bulk, s.part)
				}
			}
		}
	}
	return nil
}

// warnSlow names tables whose missing index makes removing many rows slow:
// for each removed row the database then reads the whole other table.
func (t *Target) warnSlow(ctx context.Context, q queryer, sc *schemaCache, p *Plan) error {
	if isMySQL(t.d) { // which always has that index
		return nil
	}
	for _, b := range p.Bulk {
		if b.Kind != StepDelete {
			continue
		}
		refs, err := sc.referencing(ctx, b.Table)
		if err != nil {
			return err
		}
		for _, r := range refs {
			if len(r.Child.PK) > 0 && r.Child.PK[0] == r.FK.Columns[0] {
				continue
			}
			query, name := `SELECT EXISTS (SELECT 1 FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
				WHERE i.indrelid = to_regclass($1) AND i.indisvalid AND i.indpred IS NULL AND a.attname = $2)`, t.d.quote(r.Child.Name)
			if t.Engine == SQLite {
				query, name = `SELECT EXISTS (SELECT 1 FROM pragma_index_list(?) l JOIN pragma_index_info(l.name) i WHERE NOT l.partial AND i.seqno = 0 AND i.name = ? COLLATE NOCASE)`, r.Child.Name
			}
			var indexed bool
			if err := q.QueryRowContext(ctx, query, name, r.FK.Columns[0]).Scan(&indexed); err != nil {
				return fmt.Errorf("look for the index on %s: %w", displayTable(r.Child.Name), err)
			}
			if !indexed {
				p.Warnings = append(p.Warnings, fmt.Sprintf("This recovery removes many rows from %s, and %s has no index on %s: the database then reads all of %s for each of them, which can take very long. To make it fast, create that index and preview again.",
					displayTable(b.Table), displayTable(r.Child.Name), strings.Join(r.FK.Columns, ", "), displayTable(r.Child.Name)))
			}
		}
	}
	return nil
}

type partSum struct {
	part BulkPart
	sum  hash.Hash
}

func (s *partSum) add(r *bigRow, st *Step) {
	s.part.Rows++
	for f := range st.Set {
		s.part.Fields[f]++
	}
	if len(s.part.Sample) < bulkSample {
		x := *st
		x.table = nil
		s.part.Sample = append(s.part.Sample, x)
	}
	_, _ = s.sum.Write(r.key[:])
	_, _ = s.sum.Write(r.want[:])
}

// around checks a piece against the rows it refers to, the rows that refer
// to it and the rows that hold the same unique values.
func (b *bigWork) around(ctx context.Context, q queryer, sc *schemaCache, ix *planIndex, pc *piece, steps []*Step) error {
	tbl := pc.table
	pick := func(use func(st *Step) Row) []Row {
		out := make([]Row, len(steps))
		for i, st := range steps {
			if st != nil && !pc.rows[i].careful {
				out[i] = use(st)
			}
		}
		return out
	}
	for _, fk := range tbl.FKs {
		parent, err := sc.get(ctx, fk.RefTable)
		if err != nil && !errors.Is(err, errNoTable) {
			return err
		}
		var rc []string
		if parent != nil {
			rc = refColumns(fk, parent)
		}
		vals := pick(func(st *Step) Row {
			if st.Result == nil || st.Kind != StepReinsert && !anyKey(st.Set, fk.Columns) || anyNil(st.Result, fk.Columns) {
				return nil
			}
			if parent == nil {
				return Row{}
			}
			return parentVals(fk, rc, st.Result)
		})
		if parent == nil {
			for i, v := range vals {
				if v != nil {
					b.care(pc.rows[i])
				}
			}
			continue
		}
		there := make([]bool, len(vals))
		if err := b.t.findEach(ctx, q, parent, rc, vals, false, func(i int, f Row) error {
			there[i] = there[i] || !ix.leaves(parent, f, rc)
			return nil
		}); err != nil {
			return err
		}
		for i, v := range vals {
			switch {
			case v == nil || there[i] || b.brings(parent, rc, v):
			case parent.Name != tbl.Name && len(ix.withResult(parent.Name, rc, v)) > 0:
				// comes back first, see writePlan
			default:
				b.care(pc.rows[i])
			}
		}
	}
	for _, u := range tbl.Uniques {
		vals := pick(func(st *Step) Row {
			if st.Result == nil || st.Kind != StepReinsert && !anyKey(st.Set, u) {
				return nil
			}
			return st.Result
		})
		if err := b.t.findEach(ctx, q, tbl, u, vals, false, func(i int, f Row) error {
			if k := keyOf(f, tbl.PK); !rowsEqual(k, pc.keys[i]) {
				b.care(pc.rows[i])
				b.pull(keyText(tbl.Name, k))
			}
			return nil
		}); err != nil {
			return err
		}
		for i, v := range vals {
			if v != nil && !anyNil(v, u) && len(ix.withResult(tbl.Name, u, v)) > 0 {
				b.care(pc.rows[i])
			}
		}
	}
	gone := pick(func(st *Step) Row {
		if st.Kind != StepDelete {
			return nil
		}
		return st.Current
	})
	if !slices.ContainsFunc(gone, func(r Row) bool { return r != nil }) {
		return nil
	}
	refs, err := sc.referencing(ctx, tbl.Name)
	if err != nil {
		return err
	}
	for _, rb := range refs {
		vals := make([]Row, len(gone))
		for i, r := range gone {
			if r != nil && !pc.rows[i].careful {
				vals[i] = childVals(rb, steps[i])
			}
		}
		if err := b.t.findEach(ctx, q, rb.Child, rb.FK.Columns, vals, false, func(i int, kid Row) error {
			switch {
			case !ix.leaves(rb.Child, kid, rb.FK.Columns):
				b.care(pc.rows[i])
			case rb.Child.Name == tbl.Name && b.planned(keyText(tbl.Name, keyOf(kid, tbl.PK))):
				b.care(pc.rows[i]) // rows of one table that depend on each other keep one order
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// writePlan writes every row of a plan. Rows come back parents first and go
// children first, whether they are planned one by one or in bulk.
func (t *Target) writePlan(ctx context.Context, q queryer, p *Plan) error {
	var pre, mid, post []rowWrite
	for i := range p.Steps {
		w, ok := stepWrite(&p.Steps[i])
		switch {
		case !ok:
		case w.kind == OpInsert && len(mid) == 0:
			pre = append(pre, w)
		default:
			mid = append(mid, w)
		}
	}
	b := p.big
	if b == nil {
		return t.writeRows(ctx, q, append(pre, mid...))
	}
	at := len(mid)
	for at > 0 && mid[at-1].kind == OpDelete {
		at--
	}
	mid, post = mid[:at], mid[at:]
	sc := newSchemaCache(t.d, q)
	for _, tb := range b.tables {
		sc.tables[tb.Name] = tb
	}
	for i := range p.Steps {
		if s := &p.Steps[i]; s.table != nil {
			sc.tables[s.Table] = s.table
		}
	}
	rank := tableRanks(sc)
	names := make([]string, 0, len(rank))
	for n := range rank {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		if rank[names[i]] != rank[names[j]] {
			return rank[names[i]] < rank[names[j]]
		}
		return names[i] < names[j]
	})
	own := func(list []rowWrite, table string) []rowWrite {
		var out []rowWrite
		for _, w := range list {
			if w.table.Name == table {
				out = append(out, w)
			}
		}
		return out
	}
	both := func(table string, kind uint8, list []rowWrite) error {
		if ti, ok := b.index[table]; ok {
			if err := b.write(ctx, q, int(ti), kind); err != nil {
				return err
			}
		}
		return t.writeRows(ctx, q, own(list, table))
	}
	for _, n := range names {
		if err := both(n, bigReinsert, pre); err != nil {
			return err
		}
	}
	if err := t.writeRows(ctx, q, mid); err != nil {
		return err
	}
	for ti := range b.tables {
		if err := b.write(ctx, q, ti, bigRestore); err != nil {
			return err
		}
		// Rows that are marked instead of removed.
		if err := b.writeKind(ctx, q, ti, bigDelete, true); err != nil {
			return err
		}
	}
	for i := len(names) - 1; i >= 0; i-- {
		if err := both(names[i], bigDelete, post); err != nil {
			return err
		}
	}
	return nil
}

func (b *bigWork) write(ctx context.Context, q queryer, table int, kind uint8) error {
	return b.writeKind(ctx, q, table, kind, false)
}

func (b *bigWork) writeKind(ctx context.Context, q queryer, table int, kind uint8, void bool) error {
	tbl := b.tables[table]
	var self []ForeignKey
	if kind != bigRestore && !void {
		for _, fk := range tbl.FKs {
			if fk.RefTable == tbl.Name {
				self = append(self, fk)
			}
		}
	}
	put := func(p *piece, wait func(i int, orig Row) bool) (int, error) {
		var list []rowWrite
		for i, r := range p.rows {
			if r.void != void {
				continue
			}
			w := rowWrite{table: tbl, key: p.keys[i], ref: RowRef(tbl.Name, tbl.PK, p.keys[i]), free: true}
			switch {
			case void || kind == bigRestore:
				st, err := b.step(ctx, q, p, i, p.final(i))
				if err != nil {
					return 0, err
				}
				if st == nil {
					continue
				}
				w.kind, w.set = OpUpdate, st.Set
			case kind == bigReinsert:
				w.kind, w.set = OpInsert, p.original(i)
			default:
				w.kind = OpDelete
			}
			if wait != nil && wait(i, w.set) {
				continue
			}
			list = append(list, w)
		}
		// Rows that get the same fields back go together.
		if kind == bigRestore {
			sort.SliceStable(list, func(i, j int) bool {
				return strings.Join(writableIn(tbl, list[i].set), "\x00") < strings.Join(writableIn(tbl, list[j].set), "\x00")
			})
		}
		return len(list), b.t.writeRows(ctx, q, list)
	}
	if len(self) == 0 {
		return b.each(ctx, q, table, kind, func(p *piece) error { _, err := put(p, nil); return err })
	}
	// Rows of this table refer to each other: write those that can be
	// written, until none is left.
	done := map[rowHash]bool{}
	total := 0
	for i := range b.rows {
		if r := &b.rows[i]; int(r.table) == table && r.kind == kind && !r.careful && r.void == void {
			total++
		}
	}
	for len(done) < total {
		wrote := 0
		if err := b.each(ctx, q, table, kind, func(p *piece) error {
			hold := make([]bool, len(p.rows))
			for i, r := range p.rows {
				hold[i] = done[r.key]
			}
			for _, fk := range self {
				rc := refColumns(fk, tbl)
				vals := make([]Row, len(p.rows))
				for i := range p.rows {
					if hold[i] {
						continue
					}
					if kind == bigReinsert {
						if o := p.original(i); !anyNil(o, fk.Columns) {
							vals[i] = parentVals(fk, rc, o)
						}
						continue
					}
					vals[i] = Row{}
					for j, c := range fk.Columns {
						vals[i][c] = p.final(i)[rc[j]]
					}
				}
				seen := make([]bool, len(p.rows))
				cols := rc
				if kind == bigDelete {
					cols = fk.Columns
				}
				if err := b.t.findEach(ctx, q, tbl, cols, vals, false, func(i int, f Row) error {
					if kind == bigDelete && rowsEqual(keyOf(f, tbl.PK), p.keys[i]) {
						return nil // refers to itself
					}
					seen[i] = true
					return nil
				}); err != nil {
					return err
				}
				for i, v := range vals {
					switch {
					case v == nil:
					case kind == bigDelete:
						hold[i] = hold[i] || seen[i]
					default:
						hold[i] = hold[i] || !seen[i] && !rowsEqual(keyOf(p.original(i), rc), v)
					}
				}
			}
			n, err := put(p, func(i int, _ Row) bool { return hold[i] })
			if err != nil {
				return err
			}
			for i, r := range p.rows {
				if !hold[i] && r.void == void {
					done[r.key] = true
				}
			}
			wrote += n
			return nil
		}); err != nil {
			return err
		}
		if wrote == 0 {
			return fmt.Errorf("rows of %s refer to each other in a circle, so none of them can be written first", displayTable(tbl.Name))
		}
	}
	return nil
}

// verify compares every bulk row with what it must hold and hands out those
// that differ.
func (b *bigWork) verify(ctx context.Context, q queryer, wrong func(g goal, now Row) error) error {
	if b == nil {
		return nil
	}
	for _, kind := range bigKinds[1:] {
		for ti, tbl := range b.tables {
			if err := b.each(ctx, q, ti, kind, func(p *piece) error {
				now, err := b.t.readRows(ctx, q, tbl, p.keys, false)
				if err != nil {
					return err
				}
				for i, r := range p.rows {
					if rowSum(tbl, now[i]) == r.want {
						continue
					}
					st, err := b.step(ctx, q, p, i, p.final(i))
					if err != nil {
						return err
					}
					if st == nil || rowsMatch(tbl, now[i], st.Result) {
						continue
					}
					if err := wrong(goal{table: tbl, key: p.keys[i], ref: st.Ref, want: st.Result}, now[i]); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// unchanged reports the first bulk rows that no longer hold what they held
// when the plan was made.
func (b *bigWork) unchanged(ctx context.Context, q queryer, lock bool) ([]string, error) {
	var out []string
	if b == nil {
		return nil, nil
	}
	for _, kind := range bigKinds[1:] {
		for ti, tbl := range b.tables {
			if err := b.each(ctx, q, ti, kind, func(p *piece) error {
				now, err := b.t.readRows(ctx, q, tbl, p.keys, lock)
				if err != nil {
					return err
				}
				for i := range p.rows {
					if len(out) < 20 && !rowsMatch(tbl, now[i], p.final(i)) {
						out = append(out, RowRef(tbl.Name, tbl.PK, p.keys[i]))
					}
				}
				return nil
			}); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// checksum covers what every bulk row holds.
func (b *bigWork) checksum() string {
	var x rowHash
	for i := range b.rows {
		if r := &b.rows[i]; !r.careful && r.kind != bigNone {
			h := hashText(string(r.key[:]), string(r.want[:]))
			for j := range x {
				x[j] ^= h[j]
			}
		}
	}
	return hex.EncodeToString(x[:])
}
