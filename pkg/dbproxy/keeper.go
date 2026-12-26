// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// Keeper saves tables, and says whose changes are whose, through the
// databases Recovery keeps change history for. It connects with the address
// given to Recovery, never with the agent's sign-in.
type Keeper struct {
	local  *rewind.Local
	server string

	mu   sync.Mutex
	open map[string]keptTarget

	// Work that could not be recorded at once is tried again.
	late   []lateWork
	trying bool
	ending sync.Once
	closed chan struct{}
	tries  sync.WaitGroup
}

type lateWork struct {
	source string
	work   []rewind.Work
	until  time.Time
}

type keptTarget struct {
	dsn string
	t   *rewind.Target
}

// NewKeeper builds a SchemaKeeper for the server the proxy protects.
func NewKeeper(local *rewind.Local, server string) *Keeper {
	return &Keeper{local: local, server: server, open: map[string]keptTarget{}, closed: make(chan struct{})}
}

// Close closes the connections it opened.
func (k *Keeper) Close() {
	k.ending.Do(func() { close(k.closed) })
	k.tries.Wait()
	k.mu.Lock()
	defer k.mu.Unlock()
	for name, x := range k.open {
		x.t.Close()
		delete(k.open, name)
	}
}

// target returns the captured database with that name on the server; an
// empty name accepts any. nil means there is none.
func (k *Keeper) target(ctx context.Context, database string) (*rewind.Target, error) {
	list, err := k.sources(ctx, database)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return k.connect(ctx, list[0])
}

// sources lists the captured databases with that name on the server, or all
// of the server.
func (k *Keeper) sources(ctx context.Context, database string) ([]rewind.Source, error) {
	list, err := k.local.Sources(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the databases Recovery knows: %w", err)
	}
	var out []rewind.Source
	for _, s := range list {
		addr, db, ok := s.Address()
		if ok && rewind.SameServer(addr, k.server) && (database == "" || strings.EqualFold(db, database)) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (k *Keeper) connect(ctx context.Context, s rewind.Source) (*rewind.Target, error) {
	k.mu.Lock()
	have, ok := k.open[s.Name]
	k.mu.Unlock()
	if ok && have.dsn == s.DSN {
		return have.t, nil
	}
	t, err := rewind.Open(ctx, s.Engine, s.DSN, s.Name)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if now, ok := k.open[s.Name]; ok {
		if now.dsn == s.DSN { // another connection was faster
			t.Close()
			return now.t, nil
		}
		now.t.Close()
	}
	k.open[s.Name] = keptTarget{s.DSN, t}
	return t, nil
}

// part is what a statement changes in one database.
type part struct {
	database string
	change   rewind.SchemaChange
}

// parts splits a change by database: a statement can name tables of
// several.
func (c SchemaChange) parts() []part {
	var out []part
	split := func(name string) (string, string) {
		if db, t, ok := strings.Cut(name, "."); ok {
			return db, t
		}
		return c.Database, name
	}
	at := func(db string) *part {
		for i := range out {
			if strings.EqualFold(out[i].database, db) {
				return &out[i]
			}
		}
		out = append(out, part{db, rewind.SchemaChange{Tag: c.Tag, Statement: c.Statement, SessionID: c.SessionID,
			Actor: rewind.ActorAgent, Rows: c.Rows, Columns: c.Columns, ApprovalCode: c.ApprovalID, Renames: map[string]string{}}})
		return &out[len(out)-1]
	}
	for _, t := range c.Tables {
		db, name := split(t)
		p := at(db)
		p.change.Tables = append(p.change.Tables, name)
		if to := c.Renames[t]; to != "" {
			if tdb, tname := split(to); strings.EqualFold(tdb, db) {
				to = tname
			}
			p.change.Renames[name] = to
		}
	}
	if len(out) == 0 {
		at(c.Database)
	}
	return out
}

// Undo implements SchemaKeeper.
func (k *Keeper) Undo(ctx context.Context, c SchemaChange) string {
	kept, lost := 0, 0
	for _, p := range c.parts() {
		t, err := k.target(ctx, p.database)
		if err != nil {
			return "Kestiro cannot reach its change history for this database, so it could not save the tables first. The statement will not run until it can."
		}
		if t == nil {
			lost++
			continue
		}
		kept++
		for _, to := range p.change.Renames {
			if strings.Contains(to, ".") {
				lost++ // moved to another database
			}
		}
	}
	switch {
	case kept == 0:
		return undoNever
	case lost > 0:
		return "Recovery saves tables and their rows. It cannot undo every part of this statement."
	}
	return "Kestiro saves the tables first, so Recovery can undo this."
}

// Before implements SchemaKeeper.
func (k *Keeper) Before(ctx context.Context, c SchemaChange) (func(error) error, error) {
	var pending []*rewind.PendingSchemaChange
	done := func(failed error) error {
		var errs []error
		for _, p := range pending {
			errs = append(errs, p.Done(ctx, failed))
		}
		return errors.Join(errs...)
	}
	for _, p := range c.parts() {
		t, err := k.target(ctx, p.database)
		if err == nil && t != nil {
			if strings.HasSuffix(c.Tag, " TRIGGER") {
				p.change.Tables, err = triggerTables(ctx, t, p.change.Tables)
			}
			var x *rewind.PendingSchemaChange
			if err == nil {
				x, err = t.BeforeSchemaChange(ctx, p.change)
			}
			if errors.Is(err, rewind.ErrNotCaptured) {
				continue // recording was removed from this database
			}
			if err == nil {
				pending = append(pending, x)
			}
		}
		if err != nil {
			_ = done(err)
			return nil, err
		}
	}
	return done, nil
}

// triggerTables replaces the name of a trigger by the name of its table:
// DROP TRIGGER does not say which table it changes.
func triggerTables(ctx context.Context, t *rewind.Target, names []string) ([]string, error) {
	out := make([]string, 0, len(names))
	for _, n := range names {
		var table string
		err := t.DB.QueryRowContext(ctx, `SELECT COALESCE((SELECT MAX(event_object_table) FROM information_schema.triggers
			WHERE trigger_schema = DATABASE() AND trigger_name = ?), ?)`, n, n).Scan(&table)
		if err != nil {
			return nil, fmt.Errorf("look up the trigger: %w", err)
		}
		out = append(out, table)
	}
	return out, nil
}

// Stop implements SchemaKeeper.
func (k *Keeper) Stop(ctx context.Context, database string, connection uint32) error {
	t, err := k.target(ctx, database)
	if err == nil && t == nil {
		t, err = k.target(ctx, "")
	}
	if err != nil || t == nil {
		return err
	}
	_, err = t.DB.ExecContext(ctx, fmt.Sprintf("KILL %d", connection))
	return err
}
