// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hunt

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/store"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for n, body := range files {
		p := filepath.Join(root, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestREQ_CMP017_VariantInSecondRepository: one flaw becomes a search that
// finds its seeded variant in another project, and later scans run it too.
func TestREQ_CMP017_VariantInSecondRepository(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := findings.New(db, findings.Options{})
	svc := &Service{DB: db, Store: st}
	shop, billing, docs, gone := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	write(t, shop, map[string]string{"api/render.js": "const t = require('tpl')\nfunction page(req, res) {\n  res.send(t.compileUnsafe(req.query.name))\n}\n"})
	write(t, billing, map[string]string{
		"src/mail.js":      "const tpl = require('tpl')\nexports.mail = (body) => tpl.compileUnsafe(body.text)\nexports.fixed = () => tpl.compileUnsafe('hello')\n",
		"src/mail.test.js": "tpl.compileUnsafe(x)\n",
	})
	write(t, docs, map[string]string{"index.js": "console.log(1)\n"})
	var ids []string
	for i, r := range []string{shop, billing, docs, gone} {
		p, err := st.EnsureProject(ctx, r, []string{"shop", "billing", "docs", "gone"}[i])
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
	}
	os.RemoveAll(gone)
	ing, err := st.Ingest(ctx, ids[0], "", []findings.Input{{Kind: "code", RuleID: "report.1042", Title: "Template injection in the page name", CWE: "CWE-1336", Severity: core.SevHigh,
		Label: core.LabelLikely, Source: "bug bounty report", Location: core.Location{File: "api/render.js", StartLine: 3, Snippet: "res.send(t.compileUnsafe(req.query.name))"}}}, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FromFinding(ctx, ids[0], ing.IDs[0], false, "ana"); err == nil {
		t.Fatal("a search started from a finding nobody confirmed")
	}
	r, err := svc.FromFinding(ctx, ids[0], ing.IDs[0], true, "ana")
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Run(ctx, r, 0, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Found) != 1 || res.Found[0].Project != "billing" || res.Found[0].File != "src/mail.js" || res.Found[0].Line != 2 || !res.Found[0].New {
		t.Fatalf("found = %+v", res.Found)
	}
	if res.Projects[2].Name != "gone" && res.Projects[2].Problem == "" || len(res.Projects) != 4 {
		t.Errorf("projects = %+v", res.Projects)
	}
	f, err := st.Get(ctx, ids[1], res.Found[0].ID)
	if err != nil || f.Label != core.LabelLead || f.Severity != core.SevMedium {
		t.Fatalf("variant = %+v %v", f, err)
	}
	if of, _ := st.VariantOf(ctx, f.UID); of == "" {
		t.Error("the variant is not linked to the first finding")
	}
	// Again: the same search, nothing new, no second copy.
	r2, _ := svc.FromFinding(ctx, ids[0], ing.IDs[0], true, "ana")
	if res, _ = svc.Run(ctx, r2, 0, "ana"); r2.ID != r.ID || res.New != 0 || len(res.Found) != 1 {
		t.Errorf("second run: %+v", res)
	}
	// A later scan of a third project runs it.
	write(t, docs, map[string]string{"site.ts": "export const s = (q: string) => engine.compileUnsafe(q)\n"})
	in, err := svc.Inputs(ctx, ids[2], docs, []scan.Kind{scan.KindCode}, nil)
	if err != nil || len(in) != 1 || in[0].Location.File != "site.ts" || in[0].RuleID != f.RuleID {
		t.Fatalf("scan inputs = %+v %v", in, err)
	}
	if in, _ = svc.Inputs(ctx, ids[2], docs, []scan.Kind{scan.KindDeps}, nil); len(in) != 0 {
		t.Error("the search ran for a scan of packages")
	}

	// A flaw a built-in check knows, from a report that names only the call.
	write(t, billing, map[string]string{"tools/load.py": "import yaml\n\ndef read(request):\n    return yaml.load(request.data)\n\ndef safe(x):\n    return yaml.safe_load(x)\n"})
	y, err := svc.FromCall(ctx, "yaml.load()", "python", "Unsafe YAML load", "502", core.SevHigh, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if res, err = svc.Run(ctx, y, 0, "ana"); err != nil || len(res.Found) != 1 || res.Found[0].Line != 4 {
		t.Fatalf("yaml: %+v %v", res, err)
	}
	for _, bad := range []string{"", "rm -rf /", "a b", "x("} {
		if _, err := svc.FromCall(ctx, bad, "go", "", "", "", ""); err == nil {
			t.Errorf("%q was accepted as a call", bad)
		}
	}
	if rs, _ := svc.Rules(ctx); len(rs) != 2 {
		t.Errorf("%d searches kept", len(rs))
	}
	if err := svc.Remove(ctx, y.ID); err != nil {
		t.Error(err)
	}
	if err := svc.Remove(ctx, y.ID); err != ErrNotFound {
		t.Errorf("remove twice: %v", err)
	}
}
