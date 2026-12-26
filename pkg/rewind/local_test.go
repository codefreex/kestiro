// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/store"
)

func TestLocalRegistry(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := OpenLocal(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	dsn := "postgres://app:s3cret-passw0rd@db.internal:5432/shop"
	if err := l.SaveSource(ctx, Source{Name: "shop", Engine: Postgres, DSN: dsn}); err != nil {
		t.Fatal(err)
	}
	var sealed, disp string
	if err := db.QueryRowContext(ctx, `SELECT dsn_sealed, dsn_display FROM rewind_sources`).Scan(&sealed, &disp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "s3cret") || strings.Contains(disp, "s3cret") {
		t.Fatalf("connection secret stored in the clear: %q %q", sealed, disp)
	}
	s, err := l.Source(ctx, "shop")
	if err != nil || s.DSN != dsn || s.Env != "production" {
		t.Fatalf("source = %+v, %v", s, err)
	}
	if _, err := l.Source(ctx, "nope"); !errors.Is(err, ErrNoSource) {
		t.Fatalf("missing source = %v", err)
	}
	rec := &Recovery{ID: "rec_1", Source: "shop", Sessions: []string{"ses_a"}, Status: StatusVerified, Digest: "abc",
		Plan:     &Plan{OwnerTasks: []OwnerTask{{Kind: "review_payment", Table: "orders", Ref: "orders/1", AmountMinor: 1200, Currency: "USD", Text: "check it"}}},
		Proposal: &RuleProposal{ID: "learned-rec-1", RecoveryID: "rec_1", Reason: "r", YAML: "version: 1\n"}}
	if err := l.RecordRecovery(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if src, err := l.FindRecovery(ctx, "rec_1"); err != nil || src != "shop" {
		t.Fatalf("find = %q, %v", src, err)
	}
	tasks, err := l.Tasks(ctx, false)
	if err != nil || len(tasks) != 1 || tasks[0].AmountMinor != 1200 {
		t.Fatalf("tasks = %+v, %v", tasks, err)
	}
	if err := l.CloseTask(ctx, tasks[0].ID, "owner"); err != nil {
		t.Fatal(err)
	}
	if open, _ := l.Tasks(ctx, false); len(open) != 0 {
		t.Fatal("closed task still open")
	}
	if ps, err := l.Proposals(ctx); err != nil || len(ps) != 1 {
		t.Fatalf("proposals = %+v, %v", ps, err)
	}
	if err := l.RemoveSource(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
}
