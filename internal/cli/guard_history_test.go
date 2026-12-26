// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/dbproxy"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/store"
)

// The database proxy says at its start when nothing records what agents
// change on the server behind it.
func TestGuardDBProxyKnowsAboutChangeHistory(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	local, err := rewind.OpenLocal(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []rewind.Source{
		{Name: "shop", Engine: rewind.Postgres, DSN: "postgres://app@db.internal/shop"},
		{Name: "blog", Engine: rewind.MySQL, DSN: "mysql://app@my.internal:3307/blog"},
	} {
		if err := local.SaveSource(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		engine, server string
		want           bool
	}{
		{dbproxy.EnginePostgres, "DB.internal:5432", true},
		{dbproxy.EnginePostgres, "db.internal:5433", false},
		{dbproxy.EnginePostgres, "other.internal:5432", false},
		{dbproxy.EngineMySQL, "my.internal:3307", true},
		{dbproxy.EngineMySQL, "my.internal:3306", false},
		{dbproxy.EngineMySQL, "db.internal:5432", false},
	} {
		if got := grgRecorded(ctx, db, c.engine, c.server); got != c.want {
			t.Errorf("%s %s: recorded = %v", c.engine, c.server, got)
		}
	}
}
