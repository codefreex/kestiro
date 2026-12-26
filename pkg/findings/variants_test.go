// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/store"
)

func variantProject(t *testing.T) (*Store, *Project, string, string) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	files := map[string]string{
		"app/users.go":      "package app\n\nfunc user(db DB, id string) {\n\trows, _ := db.Query(\"SELECT * FROM users WHERE id=\" + id)\n\t_ = rows\n}\n",
		"app/orders.go":     "package app\n\nfunc orders(db DB, n string) {\n\tdb.Query(\"SELECT * FROM orders WHERE n=\" + n)\n}\n",
		"app/static.go":     "package app\n\nfunc ping(db DB) { db.Query(\"SELECT 1\") }\n",
		"app/users_test.go": "package app\n\nfunc t(db DB, id string) { db.Query(\"x\" + id) }\n",
		"tools/report.py":   "def r(db, n):\n    db.Query('SELECT ' + n)\n",
	}
	for p, c := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o700)
		if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	signer, _ := evidence.NewSigner()
	st := New(db, Options{Trusted: []ed25519.PublicKey{signer.Pub}})
	p, _ := st.EnsureProject(ctx, root, "")
	sc, _ := st.StartScan(ctx, p.ID, ScanStart{Kinds: []string{"code"}})
	in := Input{Finding: core.Finding{Kind: "code", RuleID: "go-sql-concat", CWE: "CWE-89", Title: "SQL built from user input",
		Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: "app/users.go", StartLine: 4}}}
	res, err := st.Ingest(ctx, p.ID, sc.ID, []Input{in}, IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	uid := res.IDs[0]
	proof := t.TempDir()
	os.WriteFile(filepath.Join(proof, "proof.txt"), []byte("reproduced"), 0o600)
	if _, err := evidence.Bundle(proof, evidence.Predicate{Kind: ProofKind}, signer); err != nil {
		t.Fatal(err)
	}
	return st, p, uid, proof
}

func TestREQ_WP3_VariantsAreLinkedLeads(t *testing.T) {
	ctx := context.Background()
	st, p, uid, proof := variantProject(t)
	if _, err := st.HuntVariants(ctx, p.ID, uid, VariantOptions{}); err == nil || !strings.Contains(err.Error(), "confirmed finding") {
		t.Fatalf("hunt from an unconfirmed finding: %v", err)
	}
	if _, _, err := st.Verify(ctx, p.ID, uid, proof, "test"); err != nil {
		t.Fatal(err)
	}
	h, err := st.HuntVariants(ctx, p.ID, uid, VariantOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if h.Sink != "db.Query" || h.Found != 1 || h.New != 1 {
		t.Fatalf("hunt: %+v", h)
	}
	v := h.Variants[0]
	if v.File != "app/orders.go" || v.Line != 4 || v.Label != core.LabelLead {
		t.Fatalf("variant: %+v", v)
	}
	list, err := st.Variants(ctx, p.ID, uid)
	if err != nil || len(list) != 1 {
		t.Fatalf("variants: %+v %v", list, err)
	}
	vf := list[0]
	if vf.Severity != core.SevMedium || vf.Label != core.LabelLead || vf.Source != VariantSource || !strings.Contains(strings.Join(vf.References, " "), "variant_of:") {
		t.Fatalf("variant finding: %+v", vf)
	}
	orig, _ := st.Get(ctx, p.ID, uid)
	if of, _ := st.VariantOf(ctx, vf.UID); of != orig.UID {
		t.Errorf("variant_of = %q", of)
	}
	// The same hunt again finds nothing new.
	h, _ = st.HuntVariants(ctx, p.ID, uid, VariantOptions{})
	if h.Found != 1 || h.New != 0 {
		t.Fatalf("second hunt: %+v", h)
	}
	// After the fix the rescan closes the variant.
	os.WriteFile(filepath.Join(p.Root, "app", "orders.go"), []byte("package app\n\nfunc orders(db DB, n string) {\n\tdb.QueryArgs(n)\n}\n"), 0o600)
	h, _ = st.HuntVariants(ctx, p.ID, uid, VariantOptions{Rescan: true})
	if h.Found != 0 || h.Closed != 1 {
		t.Fatalf("rescan: %+v", h)
	}
	got, _ := st.Get(ctx, p.ID, vf.UID)
	if got.Status != core.StatusFixed {
		t.Fatalf("status after rescan: %s", got.Status)
	}
	if _, err := st.HuntVariants(ctx, p.ID, uid, VariantOptions{MaxResults: 500}); err == nil {
		t.Fatal("too many results accepted")
	}
}

func TestVariants_SinkName(t *testing.T) {
	cases := []struct {
		f    Finding
		want string
	}{
		{Finding{Finding: core.Finding{RuleID: "binary-path/strcpy"}}, "strcpy"},
		{Finding{Finding: core.Finding{Location: core.Location{Snippet: `out, err := exec.Command("sh", "-c", cmd).Output()`}}}, "exec.Command"},
		{Finding{Finding: core.Finding{Location: core.Location{Snippet: `if len(x) > 0 { data := pickle.loads(body) }`}}}, "pickle.loads"},
		{Finding{Finding: core.Finding{Location: core.Location{Snippet: `x = 1`}}}, ""},
	}
	for _, c := range cases {
		if got := SinkName("", &c.f); got != c.want {
			t.Errorf("SinkName(%q) = %q, want %q", c.f.Location.Snippet+c.f.RuleID, got, c.want)
		}
	}
}
