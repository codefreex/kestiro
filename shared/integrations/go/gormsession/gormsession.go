// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package gormsession marks the work of an AI agent done with GORM; see the
// package session.
package gormsession

import (
	"context"

	session "github.com/codefreex/kestiro/integrations/go"
	"gorm.io/gorm"
)

// Run runs work in one transaction that is marked as the agent's. When work
// returns an error or panics, everything in it is undone. When db is in a
// transaction already, the work becomes a part of it: only that part is the
// agent's, and the caller commits. An empty id takes the one Kestiro Guard
// gave this program.
func Run(db *gorm.DB, id string, work func(tx *gorm.DB) error) error {
	ctx := context.Background()
	if db.Statement != nil && db.Statement.Context != nil {
		ctx = db.Statement.Context
	}
	engine := db.Dialector.Name()
	if _, err := session.MarkStatements(engine, id); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, inner := db.Statement.ConnPool.(gorm.TxCommitter)
	// The transaction does not end by itself when ctx does: a MySQL mark
	// would then stay on a connection that others use next.
	own := context.WithoutCancel(ctx)
	return db.WithContext(own).Transaction(func(tx *gorm.DB) error {
		exec := func(q string) error { return tx.Session(&gorm.Session{NewDB: true, Context: own}).Exec(q).Error }
		err := session.Marked(engine, id, !inner, exec, func() error { return work(tx.WithContext(ctx)) })
		if err == nil {
			err = ctx.Err()
		}
		return err
	})
}
