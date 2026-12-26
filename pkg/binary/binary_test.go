// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package binary

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/binary/analyze"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

type fakeBackend struct{ ex *analyze.Export }

func (f fakeBackend) ID() string { return "ghidra" }
func (f fakeBackend) Export(context.Context, toolchain.Status, string) (*analyze.Export, error) {
	return f.ex, nil
}

func ghidraEnv(t *testing.T) toolchain.Env {
	return toolchain.Env{GOOS: "linux", LookPath: func(n string) (string, error) {
		if n == "analyzeHeadless" {
			return "/opt/ghidra/support/analyzeHeadless", nil
		}
		return "", exec.ErrNotFound
	}}
}

func TestREQ_WP3_BinaryAnalyzeProducesLeads(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("analyze", "testdata", "ghidra-export.json"))
	if err != nil {
		t.Fatal(err)
	}
	ex, _ := analyze.ParseExport(b)
	file := filepath.Join("triage", "testdata", "elf-weak.bin")
	out, err := Run(context.Background(), file, DepthAnalyze, Options{Env: ghidraEnv(t), Backends: map[string]analyze.Backend{"ghidra": fakeBackend{ex}}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Missing != nil || out.Result == nil || out.Tool.ID != "ghidra" || len(out.Result.Leads) == 0 {
		t.Fatalf("outcome: %+v", out)
	}
	ins := LeadInputs("bin/app.bin", out)
	for _, in := range ins {
		if in.Label != core.LabelLead || len(in.DataFlow) < 2 || in.Location.StartLine != 0 || !strings.Contains(in.Title, "app.bin") {
			t.Errorf("input: %+v", in)
		}
	}
	// Leads are stored as leads, with their call chain in the snippet.
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "bin"), 0o700)
	os.WriteFile(filepath.Join(root, "bin", "app.bin"), []byte("x"), 0o600)
	st := findings.New(db, findings.Options{})
	p, _ := st.EnsureProject(ctx, root, "")
	sc, _ := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}})
	res, err := st.Ingest(ctx, p.ID, sc.ID, ins, findings.IngestOptions{})
	if err != nil || res.Created != len(ins) {
		t.Fatalf("ingest: %+v %v", res, err)
	}
	list, _ := st.List(ctx, findings.Filter{ProjectID: p.ID})
	for _, f := range list {
		if f.Label != core.LabelLead || !strings.Contains(f.Location.Snippet, "→") {
			t.Errorf("stored finding: %+v", f.Finding)
		}
	}
	// The same analysis again adds nothing new.
	res, _ = st.Ingest(ctx, p.ID, sc.ID, ins, findings.IngestOptions{})
	if res.Created != 0 {
		t.Errorf("re-analysis created %d duplicates", res.Created)
	}
}

func TestREQ_WP3_AnalyzeWithoutToolStillTriages(t *testing.T) {
	out, err := Run(context.Background(), filepath.Join("triage", "testdata", "pe-weak.bin"), DepthAnalyze, Options{Env: toolchain.Env{GOOS: "windows"}})
	if err != nil {
		t.Fatal(err)
	}
	var nt *analyze.NoToolError
	if out.Triage == nil || !errors.As(out.Missing, &nt) || out.Result != nil {
		t.Fatalf("outcome: %+v", out)
	}
	if _, err := Run(context.Background(), "binary.go", DepthTriage, Options{}); core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("source file: %v", err)
	}
}

func TestBinary_Store(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := NewStore(db)
	now := time.Now()
	for i, id := range []string{"bin_a", "bin_b"} {
		if err := s.Put(ctx, &Analysis{ID: id, ProjectID: "prj_1", Depth: DepthTriage, Status: "running", CreatedAt: now.Add(time.Duration(i) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := s.List(ctx, "prj_1")
	if len(list) != 2 || list[0].ID != "bin_b" {
		t.Fatalf("list: %+v", list)
	}
	if err := s.FailUnfinished(ctx); err != nil {
		t.Fatal(err)
	}
	a, _ := s.Get(ctx, "bin_a")
	if a.Status != "failed" {
		t.Fatalf("status %s", a.Status)
	}
	if _, err := s.Get(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}
