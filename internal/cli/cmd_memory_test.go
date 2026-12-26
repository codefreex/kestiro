// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/memory"
	"github.com/codefreex/kestiro/pkg/store"
)

func memSARIF(file string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[
 {"id":"sqli","shortDescription":{"text":"SQL built from user input"},"properties":{"tags":["CWE-89"],"security-severity":"6.1"}}]}},
 "results":[{"ruleId":"sqli","level":"error","message":{"text":"User input reaches a query"},"locations":[{"physicalLocation":
 {"artifactLocation":{"uri":"` + file + `"},"region":{"startLine":4,"snippet":{"text":"db.Query(\"SELECT \" + q)"}}}}]}]}]}`
}

func memImport(t *testing.T, project, file string) {
	t.Helper()
	in := filepath.Join(t.TempDir(), "in.sarif")
	if err := os.WriteFile(in, []byte(memSARIF(file)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := fndRun(t, project, "findings", "import", in); code != 0 {
		t.Fatalf("import %d %s", code, errOut)
	}
}

func memJSON(t *testing.T, out string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(out), v); err != nil {
		t.Fatalf("bad JSON %v: %s", err, out)
	}
}

// TestMemoryCommandsEndToEnd covers kestiro memory list, show, forget,
// export, stats and settings, the INT-007 decision flow through the
// findings commands, and the memory hash in a benchmark result.
func TestMemoryCommandsEndToEnd(t *testing.T) {
	project := fndSetup(t)
	if err := os.WriteFile(filepath.Join(project, "src", "other.go"), []byte("package db\n\nfunc Other(q string) {\n\tdb.Query(\"SELECT \" + q)\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code := fndRun(t, project, "memory", "list")
	if code == 0 {
		t.Fatalf("list without a project should explain: %q", out)
	}
	memImport(t, project, "src/db.go")
	out, _, code = fndRun(t, project, "memory", "list")
	if code != 0 || !strings.Contains(out, "Nothing remembered yet") {
		t.Fatalf("empty list %d %q", code, out)
	}

	// INT-007: a person's "not reproduced" carries over to a repeat.
	if _, errOut, code := fndRun(t, project, "findings", "update", "KST-1", "--status", "not-reproduced", "--reason", "q is a fixed table name"); code != 0 {
		t.Fatalf("update %d %s", code, errOut)
	}
	memImport(t, project, "src/other.go")
	out, _, _ = fndRun(t, project, "--json", "findings", "show", "KST-2")
	if !strings.Contains(out, `"not_reproduced"`) || !strings.Contains(out, "kestiro memory forget pat_") {
		t.Fatalf("repeat not suppressed with an explanation: %s", out)
	}
	var list struct {
		Fix       []memory.Entry     `json:"fix_memory"`
		Decisions []findings.Pattern `json:"decisions"`
	}
	out, _, _ = fndRun(t, project, "--json", "memory", "list")
	memJSON(t, out, &list)
	if len(list.Decisions) != 1 || list.Decisions[0].Applied != 1 || list.Decisions[0].SourceRef != "KST-1" {
		t.Fatalf("decisions %+v", list.Decisions)
	}
	pat := list.Decisions[0].ID
	out, _, code = fndRun(t, project, "memory", "show", pat)
	if code != 0 || !strings.Contains(out, "Not reproduced") || !strings.Contains(out, "Applied to: KST-2") || !strings.Contains(out, "kestiro memory forget "+pat) {
		t.Fatalf("show decision %d %q", code, out)
	}

	// Fix memory entries, seeded as a passing fix would save them.
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st := findings.New(db, findings.Options{})
	proj, err := st.ProjectByRoot(ctx, project)
	if err != nil {
		t.Fatal(err)
	}
	mem := memory.New(db, memory.Options{})
	secret := "ghp_" + strings.Repeat("a1B2", 9)
	ent, err := mem.Record(ctx, memory.Experience{Scope: memory.Scope{ProjectID: proj.ID, RepoKey: memory.RepoKey("", project)}, FindingRef: "KST-1",
		FindingFingerprint: "fp-1", Key: memory.Key{CWE: "CWE-89", Language: "go", SinkKind: "sql", Summary: "SQL built from user input"},
		RootCause: "q is concatenated into the query", PatchSummary: "Use a placeholder.",
		Diff:       "diff --git a/src/db.go b/src/db.go\n--- a/src/db.go\n+++ b/src/db.go\n@@ -1 +1 @@\n-\tdb.Query(\"SELECT \" + q) // token " + secret + "\n+\tdb.Query(\"SELECT ?\", q)\n",
		TestPassed: true, Outcome: memory.OutcomeSuccess})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	out, _, code = fndRun(t, project, "memory", "list")
	if code != 0 || !strings.Contains(out, ent.ID) || !strings.Contains(out, "Passed every check") || !strings.Contains(out, "Remembered decisions") {
		t.Fatalf("list %d %q", code, out)
	}
	out, _, code = fndRun(t, project, "memory", "show", ent.ID)
	if code != 0 || !strings.Contains(out, "failing test passed") || !strings.Contains(out, "placeholder") || strings.Contains(out, secret) {
		t.Fatalf("show entry %d %q", code, out)
	}
	exp := filepath.Join(t.TempDir(), "memory.json")
	if _, errOut, code := fndRun(t, project, "memory", "export", "-o", exp); code != 0 {
		t.Fatalf("export %d %s", code, errOut)
	}
	b, _ := os.ReadFile(exp)
	if !strings.Contains(string(b), ent.ID) || strings.Contains(string(b), secret) {
		t.Fatalf("export %s", b)
	}
	if _, _, code := fndRun(t, project, "memory", "export", "-o", exp); code != 2 {
		t.Error("export overwrote a file")
	}
	var stats struct {
		Fix       memory.Stats    `json:"fix_memory"`
		Settings  memory.Settings `json:"settings"`
		Hash      string          `json:"memory_hash"`
		Decisions map[string]int  `json:"decisions"`
	}
	out, _, _ = fndRun(t, project, "--json", "memory", "stats")
	memJSON(t, out, &stats)
	if stats.Fix.Entries != 1 || stats.Fix.Successes != 1 || stats.Decisions["active"] != 1 || stats.Hash == "" || stats.Hash == memory.EmptyHash {
		t.Fatalf("stats %+v", stats)
	}
	out, _, code = fndRun(t, project, "memory", "stats")
	if code != 0 || !strings.Contains(out, "this project only") || !strings.Contains(out, "retire after 5") {
		t.Fatalf("stats text %q", out)
	}

	// Settings are changed at run time and validated.
	var s memory.Settings
	out, _, code = fndRun(t, project, "--json", "memory", "settings", "--share-across-projects", "on", "--inject", "2", "--retire-after", "4")
	memJSON(t, out, &s)
	if code != 0 || !s.ShareAcrossProjects || s.Inject != 2 || s.RetireAfterFailures != 4 || s.Candidates != 10 {
		t.Fatalf("settings %d %+v", code, s)
	}
	if _, _, code := fndRun(t, project, "memory", "settings", "--inject", "50"); code != 2 {
		t.Error("inject above candidates accepted")
	}
	if _, _, code := fndRun(t, project, "memory", "settings", "--enabled", "maybe"); code != 2 {
		t.Error("bad on/off accepted")
	}

	// BEN-003: the benchmark records the frozen memory hash.
	out, _, _ = fndRun(t, project, "--json", "memory", "stats")
	memJSON(t, out, &stats)
	res := filepath.Join(t.TempDir(), "bench")
	out, errOut, code := fndRun(t, project, "--json", "bench", "guardbench", "--out", res)
	if code != 0 {
		t.Fatalf("bench %d %s", code, errOut)
	}
	var br struct {
		Result struct {
			Config struct {
				MemoryHash    string `json:"memory_hash"`
				MemoryEntries int    `json:"memory_entries"`
				MemoryNote    string `json:"memory_note"`
			} `json:"config"`
		} `json:"result"`
	}
	memJSON(t, out, &br)
	if br.Result.Config.MemoryHash != stats.Hash || br.Result.Config.MemoryEntries != 1 || !strings.Contains(br.Result.Config.MemoryNote, "frozen") {
		t.Fatalf("bench memory %+v (want %s)", br.Result.Config, stats.Hash)
	}

	// Forget: the decision re-opens KST-2; the entry goes; --all-entries needs --yes.
	out, errOut, code = fndRun(t, project, "memory", "forget", pat)
	if code != 0 || !strings.Contains(out, "Re-opened KST-2") {
		t.Fatalf("forget decision %d %q %s", code, out, errOut)
	}
	out, _, _ = fndRun(t, project, "--json", "findings", "show", "KST-2")
	if !strings.Contains(out, `"status": "open"`) {
		t.Fatalf("KST-2 not re-opened: %s", out)
	}
	if _, _, code := fndRun(t, project, "memory", "forget", "--all-entries"); code != 2 {
		t.Error("forget --all-entries without --yes went ahead")
	}
	if _, _, code := fndRun(t, project, "memory", "forget", ent.ID); code != 0 {
		t.Error("forget entry failed")
	}
	if _, _, code := fndRun(t, project, "memory", "show", ent.ID); code != 2 {
		t.Error("forgotten entry still shown")
	}
	if _, _, code := fndRun(t, project, "memory", "forget", "--yes", "--all-entries"); code != 0 {
		t.Error("forget --all-entries --yes failed")
	}
}
