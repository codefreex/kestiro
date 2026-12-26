// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

func TestREQ_WP3_VariantsCommand(t *testing.T) {
	engEnv(t)
	ctx := context.Background()
	proj := t.TempDir()
	os.MkdirAll(filepath.Join(proj, "app"), 0o700)
	os.WriteFile(filepath.Join(proj, "app", "a.go"), []byte("package app\n\nfunc a(db DB, id string) {\n\tdb.Query(\"SELECT \" + id)\n}\n"), 0o600)
	os.WriteFile(filepath.Join(proj, "app", "b.go"), []byte("package app\n\nfunc b(db DB, n string) {\n\tdb.Query(\"DELETE \" + n)\n}\n"), 0o600)

	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := fndKeyDir()
	signer, err := evidence.LoadOrCreateSigner(kd)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := fndTrustedKeys(nil, true)
	st := findings.New(db, findings.Options{Trusted: append(keys, signer.Pub)})
	p, _ := st.EnsureProject(ctx, proj, "")
	sc, _ := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}})
	res, err := st.Ingest(ctx, p.ID, sc.ID, []findings.Input{{Finding: core.Finding{Kind: "code", RuleID: "go-sql-concat", Title: "SQL built from input",
		Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: "app/a.go", StartLine: 4}}}}, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	id := res.IDs[0]
	if _, _, code := scnRun(t, "--project", proj, "variants", id); code != core.ExitRefused {
		t.Fatalf("unconfirmed finding: exit %d", code)
	}
	proof := t.TempDir()
	os.WriteFile(filepath.Join(proof, "proof.txt"), []byte("reproduced"), 0o600)
	evidence.Bundle(proof, evidence.Predicate{Kind: findings.ProofKind}, signer)
	if _, _, err := st.Verify(ctx, p.ID, id, proof, "test"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	out, errOut, code := scnRun(t, "--project", proj, "variants", id, "--json")
	if code != 0 {
		t.Fatalf("exit %d %s", code, errOut)
	}
	var h findings.VariantHunt
	if err := json.Unmarshal([]byte(out), &h); err != nil {
		t.Fatal(err)
	}
	if h.Found != 1 || h.Variants[0].File != "app/b.go" || h.Variants[0].Label != core.LabelLead {
		t.Fatalf("hunt: %+v", h)
	}
	out, _, code = scnRun(t, "--project", proj, "findings", "variants", id, "--list")
	if code != 0 || !strings.Contains(out, "app/b.go:4") {
		t.Fatalf("findings variants --list: %d %s", code, out)
	}
}
