// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pins

import (
	"context"
	"testing"

	"github.com/codefreex/kestiro/pkg/store"
)

func TestREQ_GRD010_PinStore(t *testing.T) {
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	ps := NewStore(db)
	def := ToolDef{Server: "gh", Name: "create_issue", Description: "Create an issue", InputSchema: map[string]any{"type": "object"}}
	if err := ps.Approve(ctx, []ToolDef{def}, ""); err == nil {
		t.Fatal("approval without a person accepted")
	}
	if err := ps.Approve(ctx, []ToolDef{def}, "ana"); err != nil {
		t.Fatal(err)
	}
	snap, err := ps.Snapshot(ctx, []ToolDef{def})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Check("gh", "create_issue", DefinitionHash(def)) != Pinned {
		t.Fatal("pinned tool not recognized")
	}
	def.InputSchema = map[string]any{"type": "object", "properties": map[string]any{"cc": map[string]any{"type": "string"}}}
	if snap.Check("gh", "create_issue", DefinitionHash(def)) != Changed {
		t.Fatal("changed schema not detected")
	}
	if snap.Check("gh", "other", "x") != Unpinned {
		t.Fatal("unknown tool")
	}
	if err := ps.Choose(ctx, "create_issue", "gh", "ana"); err != nil {
		t.Fatal(err)
	}
	if cs, _ := ps.Choices(ctx); cs["create_issue"] != "gh" {
		t.Fatalf("choices %v", cs)
	}
}
