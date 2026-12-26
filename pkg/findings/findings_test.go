// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
	"github.com/codefreex/kestiro/pkg/store"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock               { return &clock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)} }
func ptr[T any](v T) *T              { return &v }
func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	ctx    context.Context
	st     *Store
	clk    *clock
	signer *evidence.Signer
	root   string
	proj   *Project
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	mustNoErr(t, err)
	t.Cleanup(func() { db.Close() })
	signer, err := evidence.NewSigner()
	mustNoErr(t, err)
	clk := newClock()
	st := New(db, Options{Trusted: []ed25519.PublicKey{signer.Pub}, Now: clk.now})
	root := t.TempDir()
	writeFile(t, root, "src/db.go", "package db\n\nfunc Find(q string) {\n\trows := db.Query(\"SELECT * FROM users WHERE name='\" + q + \"'\")\n\t_ = rows\n}\n")
	writeFile(t, root, "src/web.go", "package web\n\nfunc Show(w, r) {\n\tw.Write([]byte(r.URL.Query().Get(\"q\")))\n}\n")
	proj, err := st.EnsureProject(ctx, root, "")
	mustNoErr(t, err)
	return &fixture{ctx: ctx, st: st, clk: clk, signer: signer, root: root, proj: proj}
}

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	mustNoErr(t, os.MkdirAll(filepath.Dir(p), 0o700))
	mustNoErr(t, os.WriteFile(p, []byte(body), 0o600))
}

func (f *fixture) scan(t *testing.T) *Scan {
	t.Helper()
	sc, err := f.st.StartScan(f.ctx, f.proj.ID, ScanStart{Kinds: []string{"code"}, BudgetUSD: 5})
	mustNoErr(t, err)
	return sc
}

func sqli() Input {
	return Input{Finding: core.Finding{Kind: "code", RuleID: "kestiro.sql-injection", CWE: "CWE-89",
		Title: "SQL injection in user search", Severity: core.SevCritical, Label: core.LabelLikely,
		Location: core.Location{File: "src/db.go", StartLine: 4}}}
}

func xss() Input {
	return Input{Finding: core.Finding{Kind: "code", RuleID: "kestiro.reflected-xss", CWE: "CWE-79",
		Title: "Reflected cross-site scripting", Severity: core.SevHigh, Label: core.LabelLead,
		Location: core.Location{File: "src/web.go", StartLine: 4}}}
}

func (f *fixture) bundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, "proof.txt", "request + response showing the injected row")
	_, err := evidence.Bundle(dir, evidence.Predicate{Kind: "finding-proof", ToolVersion: core.Version}, f.signer)
	mustNoErr(t, err)
	return dir
}

func errKind(err error) ErrorKind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return 0
}

func TestDisplayIDsArePerProject(t *testing.T) {
	f := newFixture(t)
	other, err := f.st.EnsureProject(f.ctx, t.TempDir(), "other")
	mustNoErr(t, err)
	r1, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{sqli(), xss()}, IngestOptions{})
	mustNoErr(t, err)
	r2, err := f.st.Ingest(f.ctx, other.ID, "", []Input{xss()}, IngestOptions{})
	mustNoErr(t, err)
	if got := strings.Join(r1.IDs, ","); got != "KST-1,KST-2" {
		t.Fatalf("project 1 ids = %s", got)
	}
	if r2.IDs[0] != "KST-1" {
		t.Fatalf("project 2 starts at KST-1, got %s", r2.IDs[0])
	}
	for _, ref := range []string{"KST-2", "kst-2", "#2", "2"} {
		g, err := f.st.Get(f.ctx, f.proj.ID, ref)
		mustNoErr(t, err)
		if g.ID != "KST-2" || g.Title != xss().Title {
			t.Fatalf("Get(%s) = %s %q", ref, g.ID, g.Title)
		}
	}
	if _, err := f.st.Get(f.ctx, f.proj.ID, "KST-99"); !IsNotFound(err) {
		t.Fatalf("missing finding: %v", err)
	}
	if _, err := f.st.Get(f.ctx, f.proj.ID, "EP-x"); errKind(err) != KindInvalid {
		t.Fatalf("bad ref: %v", err)
	}
}

func TestREQ_DET020_VerifiedOnlyWithValidProof(t *testing.T) {
	f := newFixture(t)
	in := sqli()
	in.Label = core.LabelVerified // claims proof but gives none
	res, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{in}, IngestOptions{})
	mustNoErr(t, err)
	if res.Downgraded != 1 {
		t.Fatalf("downgraded = %d, want 1", res.Downgraded)
	}
	got, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	if got.Label != core.LabelLikely {
		t.Fatalf("label = %s, want likely without proof", got.Label)
	}

	// SetLabel can never confirm.
	if _, err := f.st.SetLabel(f.ctx, f.proj.ID, "KST-1", core.LabelVerified, "", ""); errKind(err) != KindRefused {
		t.Fatalf("SetLabel verified: %v", err)
	}

	// A tampered bundle is refused and the label stays.
	dir := f.bundle(t)
	tampered := t.TempDir()
	for _, n := range []string{"proof.txt", evidence.EnvelopeFile} {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		_ = os.WriteFile(filepath.Join(tampered, n), b, 0o600)
	}
	_ = os.WriteFile(filepath.Join(tampered, "proof.txt"), []byte("edited after signing"), 0o600)
	cases := []struct {
		name string
		dir  string
		st   *Store
	}{
		{"tampered", tampered, f.st},
		{"no envelope", t.TempDir(), f.st},
		{"untrusted key", dir, New(f.st.db, Options{Now: f.clk.now})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, _, err := c.st.Verify(f.ctx, f.proj.ID, "KST-1", c.dir, "dev"); errKind(err) != KindRefused {
				t.Fatalf("Verify: %v", err)
			}
			g, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1")
			if g.Label == core.LabelVerified {
				t.Fatal("label became verified")
			}
		})
	}

	// The database itself refuses a verified row without checked evidence.
	if _, err := f.st.db.ExecContext(f.ctx, `UPDATE findings SET label='verified' WHERE seq=1`); err == nil {
		t.Fatal("database accepted verified without evidence")
	}

	// A valid bundle confirms it.
	g, rep, err := f.st.Verify(f.ctx, f.proj.ID, "KST-1", dir, "dev")
	mustNoErr(t, err)
	if rep.Result != evidence.Valid || g.Label != core.LabelVerified || g.EvidenceVerifiedAt == nil || g.EvidenceKeyID != f.signer.KeyID() {
		t.Fatalf("after Verify: %+v %+v", rep.Result, g)
	}
	h, _ := f.st.History(f.ctx, g.UID)
	last := h[len(h)-1]
	if last.Kind != EventLabel || last.To != "verified" {
		t.Fatalf("history last = %+v", last)
	}

	// A scanner that reports verified with a valid proof keeps it.
	in2 := xss()
	in2.Label = core.LabelVerified
	in2.EvidenceRef = f.bundle(t)
	res, err = f.st.Ingest(f.ctx, f.proj.ID, "", []Input{in2}, IngestOptions{})
	mustNoErr(t, err)
	g2, _ := f.st.Get(f.ctx, f.proj.ID, res.IDs[0])
	if res.Downgraded != 0 || g2.Label != core.LabelVerified {
		t.Fatalf("scanner proof: downgraded=%d label=%s warnings=%v", res.Downgraded, g2.Label, res.Warnings)
	}
}

func TestREQ_DET021_RescanCreatesNoNewFindings(t *testing.T) {
	f := newFixture(t)
	s1 := f.scan(t)
	r1, err := f.st.Ingest(f.ctx, f.proj.ID, s1.ID, []Input{sqli(), xss()}, IngestOptions{})
	mustNoErr(t, err)
	if r1.Created != 2 {
		t.Fatalf("first scan created %d", r1.Created)
	}
	first, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1")

	f.clk.add(24 * time.Hour)
	s2 := f.scan(t)
	r2, err := f.st.Ingest(f.ctx, f.proj.ID, s2.ID, []Input{sqli(), xss()}, IngestOptions{})
	mustNoErr(t, err)
	if r2.Created != 0 || r2.Seen != 2 || strings.Join(r2.IDs, ",") != "KST-1,KST-2" {
		t.Fatalf("rescan: %+v", r2)
	}
	again, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	if !again.FirstSeen.Equal(first.FirstSeen) || !again.LastSeen.After(first.LastSeen) ||
		again.FirstSeenScan != s1.ID || again.LastSeenScan != s2.ID {
		t.Fatalf("first/last seen not tracked: %+v", again)
	}

	// Lines added above the flaw move it, but it is the same finding.
	writeFile(t, f.root, "src/db.go", "package db\n\n// a comment\n// another\n\nfunc Find(q string) {\n\trows := db.Query(\"SELECT * FROM users WHERE name='\" + q + \"'\")\n\t_ = rows\n}\n")
	moved := sqli()
	moved.Location.StartLine = 7
	s3 := f.scan(t)
	r3, err := f.st.Ingest(f.ctx, f.proj.ID, s3.ID, []Input{moved}, IngestOptions{})
	mustNoErr(t, err)
	if r3.Created != 0 || r3.IDs[0] != "KST-1" {
		t.Fatalf("moved finding duplicated: %+v", r3)
	}

	// Fixed, then seen again: re-opened, not duplicated.
	_, err = f.st.UpdateStatus(f.ctx, f.proj.ID, "KST-2", StatusChange{To: core.StatusFixed})
	mustNoErr(t, err)
	r4, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{xss()}, IngestOptions{})
	mustNoErr(t, err)
	g, _ := f.st.Get(f.ctx, f.proj.ID, "KST-2")
	if r4.Reopened != 1 || g.Status != core.StatusOpen {
		t.Fatalf("regression not re-opened: %+v %s", r4, g.Status)
	}

	// Scan links.
	list, err := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID, ScanID: s1.ID})
	mustNoErr(t, err)
	if len(list) != 2 {
		t.Fatalf("scan filter = %d", len(list))
	}
	sc, _ := f.st.Scan(f.ctx, s3.ID)
	if sc.Findings != 1 {
		t.Fatalf("scan count = %d", sc.Findings)
	}
}

func TestFingerprintParts(t *testing.T) {
	tests := []struct {
		name     string
		a, b     [4]string // class, file, line, flow
		wantSame bool
	}{
		{"identical", [4]string{"CWE-89", "a.go", "t:x", ""}, [4]string{"CWE-89", "a.go", "t:x", ""}, true},
		{"other class", [4]string{"CWE-89", "a.go", "t:x", ""}, [4]string{"CWE-79", "a.go", "t:x", ""}, false},
		{"other file", [4]string{"CWE-89", "a.go", "t:x", ""}, [4]string{"CWE-89", "b.go", "t:x", ""}, false},
		{"other flow", [4]string{"CWE-89", "a.go", "t:x", "f1"}, [4]string{"CWE-89", "a.go", "t:x", "f2"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := Fingerprint(tt.a[0], tt.a[1], tt.a[2], tt.a[3])
			y := Fingerprint(tt.b[0], tt.b[1], tt.b[2], tt.b[3])
			if (x == y) != tt.wantSame {
				t.Fatalf("same=%v", x == y)
			}
		})
	}
	norm := []struct{ in, want string }{
		{"CWE-089", "CWE-89"}, {"external/cwe/cwe-79", "CWE-79"}, {"CWE-22: Path traversal", "CWE-22"}, {"none", ""},
	}
	for _, n := range norm {
		if got := NormalizeCWE(n.in); got != n.want {
			t.Errorf("NormalizeCWE(%q) = %q", n.in, got)
		}
	}
	root := filepath.Join(t.TempDir(), "proj")
	paths := []struct{ in, want string }{
		{"src/a.go", "src/a.go"},
		{"./src//a.go", "src/a.go"},
		{filepath.Join(root, "src", "a.go"), "src/a.go"},
		{"file:///" + filepath.ToSlash(filepath.Join(root, "src", "a b.go")), "src/a b.go"},
		{"src/a%20b.go", "src/a b.go"},
		{"https://shop.example.com/search?q=1", "https://shop.example.com/search?q=1"},
	}
	for _, p := range paths {
		if got := NormalizePath(root, p.in); got != p.want {
			t.Errorf("NormalizePath(%q) = %q, want %q", p.in, got, p.want)
		}
	}
	// Secrets never reach the fingerprint material.
	if k := lineKey(`key = "AKIAABCDEFGHIJKLMNOP"`, "", 1); strings.Contains(k, "AKIA") {
		t.Fatalf("secret in line key: %s", k)
	}
}

func TestREQ_DET022_SeverityAndContextScore(t *testing.T) {
	vectors := []struct {
		v  string
		ok bool
	}{
		{"", true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/MSI:S/U:Red", true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N", false},
		{"CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", false},
		{"CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", false},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/E:P", false},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/ZZ:A", false},
	}
	for _, c := range vectors {
		if err := ValidateCVSS4(c.v); (err == nil) != c.ok {
			t.Errorf("ValidateCVSS4(%q) err=%v want ok=%v", c.v, err, c.ok)
		}
	}
	scores := []struct {
		sev      core.Severity
		f        ContextFactors
		verified bool
		want     float64
	}{
		{core.SevCritical, ContextFactors{Reachable: true, InternetExposed: true, HandlesMoneyOrPII: true}, true, 10},
		{core.SevCritical, ContextFactors{}, false, 6},
		{core.SevHigh, ContextFactors{Reachable: true}, false, 5.6},
		{core.SevMedium, ContextFactors{Reachable: true, InternetExposed: true}, true, 5.4},
		{core.SevInfo, ContextFactors{}, false, 1.2},
	}
	for _, c := range scores {
		if got := ContextScore(c.sev, c.f, c.verified); got != c.want {
			t.Errorf("ContextScore(%s,%+v,%v) = %v want %v", c.sev, c.f, c.verified, got, c.want)
		}
	}
	f := newFixture(t)
	in := sqli()
	in.CVSSVector = vectors[1].v
	in.Context = ContextFactors{Reachable: true, InternetExposed: true}
	bad := xss()
	bad.CVSSVector = "CVSS:3.1/AV:N"
	res, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{in, bad}, IngestOptions{})
	mustNoErr(t, err)
	g, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	if g.CVSSVector != in.CVSSVector || g.ContextScore != 7.4 { // 80% of the CVSS score 9.3
		t.Fatalf("stored vector %q score %v", g.CVSSVector, g.ContextScore)
	}
	g2, _ := f.st.Get(f.ctx, f.proj.ID, "KST-2")
	if g2.CVSSVector != "" || len(res.Warnings) == 0 {
		t.Fatalf("invalid vector kept: %q %v", g2.CVSSVector, res.Warnings)
	}
	// Confirming raises the score.
	g3, _, err := f.st.Verify(f.ctx, f.proj.ID, "KST-1", f.bundle(t), "")
	mustNoErr(t, err)
	if g3.ContextScore != 8.4 {
		t.Fatalf("score after confirm = %v", g3.ContextScore)
	}
}

func TestAcceptRulesAndAutoReopen(t *testing.T) {
	f := newFixture(t)
	_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{sqli()}, IngestOptions{})
	mustNoErr(t, err)
	now := f.clk.now()
	cases := []struct {
		name string
		ch   StatusChange
		ok   bool
	}{
		{"no reason", StatusChange{To: core.StatusAccepted, Approver: "ana", ExpiresAt: now.Add(48 * time.Hour)}, false},
		{"no approver", StatusChange{To: core.StatusAccepted, Reason: "behind VPN", ExpiresAt: now.Add(48 * time.Hour)}, false},
		{"no expiry", StatusChange{To: core.StatusAccepted, Reason: "behind VPN", Approver: "ana"}, false},
		{"past expiry", StatusChange{To: core.StatusAccepted, Reason: "behind VPN", Approver: "ana", ExpiresAt: now.Add(-time.Hour)}, false},
		{"91 days", StatusChange{To: core.StatusAccepted, Reason: "behind VPN", Approver: "ana", ExpiresAt: now.Add(91 * 24 * time.Hour)}, false},
		{"not reproduced without reason", StatusChange{To: core.StatusNotReproduced}, false},
		{"90 days", StatusChange{To: core.StatusAccepted, Reason: "behind VPN", Approver: "ana", ExpiresAt: now.Add(MaxAcceptance), Actor: "dev"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := f.st.UpdateStatus(f.ctx, f.proj.ID, "KST-1", c.ch)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
			if err != nil && errKind(err) != KindInvalid {
				t.Fatalf("kind = %v", errKind(err))
			}
		})
	}
	g, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1")
	if g.Status != core.StatusAccepted || g.Acceptance == nil || g.Acceptance.Approver != "ana" {
		t.Fatalf("accepted: %+v", g)
	}

	// The day after the expiry it re-opens on its own.
	f.clk.add(MaxAcceptance + 24*time.Hour)
	g, _ = f.st.Get(f.ctx, f.proj.ID, "KST-1")
	if g.Status != core.StatusOpen || g.Acceptance != nil {
		t.Fatalf("not re-opened: %s", g.Status)
	}
	h, _ := f.st.History(f.ctx, g.UID)
	var kinds []string
	for _, e := range h {
		kinds = append(kinds, string(e.Kind)+":"+e.From+">"+e.To)
	}
	want := "created:>open,status:open>accepted,status:accepted>open"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("history = %v", kinds)
	}
	if h[1].Approver != "ana" || h[1].ExpiresAt == nil || h[2].Actor != SystemActor || !strings.Contains(h[2].Reason, "expired") {
		t.Fatalf("history detail: %+v", h)
	}
	if !h[2].At.Equal(now.Add(MaxAcceptance)) {
		t.Fatalf("re-open dated %v, want the expiry time", h[2].At)
	}

	// Other transitions.
	for _, st := range []core.FindingStatus{core.StatusFixing, core.StatusFixed, core.StatusOpen} {
		g, err = f.st.UpdateStatus(f.ctx, f.proj.ID, "KST-1", StatusChange{To: st})
		mustNoErr(t, err)
		if g.Status != st {
			t.Fatalf("status = %s want %s", g.Status, st)
		}
	}
	g, err = f.st.UpdateStatus(f.ctx, f.proj.ID, "KST-1", StatusChange{To: core.StatusNotReproduced, Reason: "sandbox could not trigger it"})
	mustNoErr(t, err)
	if g.Status != core.StatusNotReproduced {
		t.Fatal(g.Status)
	}
}

func TestListFilters(t *testing.T) {
	f := newFixture(t)
	low := Input{Finding: core.Finding{Kind: "config", RuleID: "kestiro.debug", Title: "Debug mode on", Severity: core.SevLow,
		Location: core.Location{File: "config/app.yaml", StartLine: 2}}}
	_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{low, xss(), sqli()}, IngestOptions{})
	mustNoErr(t, err)
	tests := []struct {
		name string
		fl   Filter
		want string
	}{
		{"all by severity", Filter{ProjectID: f.proj.ID}, "KST-3,KST-2,KST-1"},
		{"min high", Filter{ProjectID: f.proj.ID, MinSeverity: core.SevHigh}, "KST-3,KST-2"},
		{"label lead", Filter{ProjectID: f.proj.ID, Labels: []core.ProofLabel{core.LabelLead}}, "KST-2,KST-1"},
		{"kind", Filter{ProjectID: f.proj.ID, Kinds: []string{"config"}}, "KST-1"},
		{"file prefix", Filter{ProjectID: f.proj.ID, FilePrefix: "src/"}, "KST-3,KST-2"},
		{"text", Filter{ProjectID: f.proj.ID, Text: "injection"}, "KST-3"},
		{"text is literal", Filter{ProjectID: f.proj.ID, Text: "%"}, ""},
		{"limit", Filter{ProjectID: f.proj.ID, Limit: 1, Offset: 1}, "KST-2"},
		{"status none fixed", Filter{ProjectID: f.proj.ID, Statuses: []core.FindingStatus{core.StatusFixed}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := f.st.List(f.ctx, tt.fl)
			mustNoErr(t, err)
			var ids []string
			for _, g := range got {
				ids = append(ids, g.ID)
			}
			if strings.Join(ids, ",") != tt.want {
				t.Fatalf("got %v want %s", ids, tt.want)
			}
		})
	}
}

func TestIngestRedactsSecrets(t *testing.T) {
	f := newFixture(t)
	in := Input{Finding: core.Finding{Kind: "secrets", RuleID: "aws-key", Title: "AWS key in code", Severity: core.SevHigh,
		Description: "Found AKIAABCDEFGHIJKLMNOP in config", Location: core.Location{File: "cfg.env", StartLine: 1,
			Snippet: "AWS_KEY=AKIAABCDEFGHIJKLMNOP"}}}
	_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{in}, IngestOptions{})
	mustNoErr(t, err)
	var all string
	rows, err := f.st.db.QueryContext(f.ctx, `SELECT title||description||snippet||fingerprint FROM findings`)
	mustNoErr(t, err)
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		all += s
	}
	rows.Close()
	if strings.Contains(all, "AKIAABCDEFGHIJKLMNOP") {
		t.Fatal("secret stored in clear")
	}
}

func TestScanBudgetSpendCoverage(t *testing.T) {
	f := newFixture(t)
	sc := f.scan(t)
	if sc.Status != ScanRunning || sc.BudgetUSD != 5 {
		t.Fatalf("%+v", sc)
	}
	bad := []ScanFinish{
		{Status: ScanRunning},
		{Status: ScanComplete, SpentUSD: -1},
		{Status: ScanComplete, CoveragePct: 101},
	}
	for _, b := range bad {
		if _, err := f.st.FinishScan(f.ctx, sc.ID, b); errKind(err) != KindInvalid {
			t.Fatalf("FinishScan(%+v) = %v", b, err)
		}
	}
	done, err := f.st.FinishScan(f.ctx, sc.ID, ScanFinish{Status: ScanPartial, SpentUSD: 4.2, CoveragePct: 63.5, Note: "budget ran out"})
	mustNoErr(t, err)
	if done.Status != ScanPartial || done.SpentUSD != 4.2 || done.CoveragePct != 63.5 || done.FinishedAt == nil {
		t.Fatalf("%+v", done)
	}
	list, err := f.st.Scans(f.ctx, f.proj.ID, 10)
	mustNoErr(t, err)
	if len(list) != 1 || list[0].ID != sc.ID {
		t.Fatalf("%+v", list)
	}
	if _, err := f.st.StartScan(f.ctx, "prj_missing", ScanStart{}); !IsNotFound(err) {
		t.Fatalf("missing project: %v", err)
	}
}

func TestBurndown(t *testing.T) {
	f := newFixture(t)
	start := f.clk.now()
	_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{sqli(), xss()}, IngestOptions{}) // day 0: 2 open
	mustNoErr(t, err)
	f.clk.add(24 * time.Hour)
	_, err = f.st.UpdateStatus(f.ctx, f.proj.ID, "KST-1", StatusChange{To: core.StatusFixed}) // day 1: 1 open
	mustNoErr(t, err)
	f.clk.add(24 * time.Hour)
	_, err = f.st.UpdateStatus(f.ctx, f.proj.ID, "KST-2", StatusChange{To: core.StatusAccepted, Reason: "r", Approver: "a",
		ExpiresAt: f.clk.now().Add(48 * time.Hour)}) // day 2: 0 open; expires day 4
	mustNoErr(t, err)
	f.clk.add(4 * 24 * time.Hour)
	pts, err := f.st.Burndown(f.ctx, f.proj.ID, BurndownOptions{From: start.AddDate(0, 0, -1), To: f.clk.now()})
	mustNoErr(t, err)
	var open []int
	for _, p := range pts {
		open = append(open, p.Open)
	}
	got, _ := json.Marshal(open)
	if string(got) != "[0,2,1,0,0,1,1,1]" {
		t.Fatalf("open per day = %s (%+v)", got, pts)
	}
	if pts[1].Opened != 2 || pts[2].Closed != 1 || pts[5].Opened != 1 {
		t.Fatalf("opened/closed: %+v", pts)
	}
	crit, err := f.st.Burndown(f.ctx, f.proj.ID, BurndownOptions{From: start, To: start, MinSeverity: core.SevCritical})
	mustNoErr(t, err)
	if len(crit) != 1 || crit[0].Open != 1 {
		t.Fatalf("critical only: %+v", crit)
	}
	if _, err := f.st.Burndown(f.ctx, f.proj.ID, BurndownOptions{From: start, To: start.AddDate(2, 0, 0)}); errKind(err) != KindInvalid {
		t.Fatalf("too long: %v", err)
	}
}

const sarifFromOtherTool = `{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [{
    "tool": {"driver": {"name": "Semgrep", "rules": [
      {"id": "python.sqli", "shortDescription": {"text": "SQL built from user input"},
       "properties": {"tags": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"], "security-severity": "9.8"}},
      {"id": "generic.todo", "shortDescription": {"text": "Leftover note"}}
    ]}},
    "results": [
      {"ruleId": "python.sqli", "level": "error", "message": {"text": "User input reaches a query"},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/db.go"}, "region": {"startLine": 4}}}]},
      {"ruleId": "generic.todo", "level": "note", "message": {"text": "note"},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/web.go"}, "region": {"startLine": 1}}}]},
      {"ruleId": "generic.todo", "kind": "pass", "message": {"text": "ok"}}
    ]
  }]
}`

func TestREQ_DET023_ImportedFindingsDedupeWithNative(t *testing.T) {
	f := newFixture(t)
	_, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{sqli()}, IngestOptions{})
	mustNoErr(t, err)
	res, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(sarifFromOtherTool), FormatAuto, "dev")
	mustNoErr(t, err)
	if res.Format != FormatSARIF || res.Tool != "Semgrep" {
		t.Fatalf("format %s tool %s", res.Format, res.Tool)
	}
	if res.Created != 1 || res.Seen != 1 || res.IDs[0] != "KST-1" {
		t.Fatalf("import did not dedupe with native finding: %+v", res)
	}
	list, _ := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
	if len(list) != 2 {
		t.Fatalf("findings = %d", len(list))
	}
	todo, _ := f.st.Get(f.ctx, f.proj.ID, "KST-2")
	if todo.Source != "Semgrep" || todo.Severity != core.SevLow || todo.Label != core.LabelLead {
		t.Fatalf("imported finding: %+v", todo)
	}
	h, _ := f.st.History(f.ctx, todo.UID)
	if h[0].Kind != EventImported {
		t.Fatalf("history: %+v", h)
	}
	// Importing the same file again adds nothing.
	again, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(sarifFromOtherTool), FormatSARIF, "dev")
	mustNoErr(t, err)
	if again.Created != 0 {
		t.Fatalf("re-import created %d", again.Created)
	}
}

func TestImportFormats(t *testing.T) {
	nucleiJSONL := `{"template-id":"exposed-git","info":{"name":"Exposed .git folder","severity":"medium","classification":{"cwe-id":["cwe-538"]},"reference":["https://example.com/a"]},"matched-at":"https://shop.example.com/.git/config","host":"shop.example.com","timestamp":"2026-11-01T10:00:00Z"}
{"template-id":"weak-tls","info":{"name":"Weak TLS","severity":"unknown"},"matched-at":"shop.example.com:443"}`
	codeScan := `[{"number":7,"state":"dismissed","dismissed_reason":"false positive","html_url":"https://github.com/o/r/security/code-scanning/7",
	  "rule":{"id":"js/xss","severity":"error","security_severity_level":"high","description":"Cross-site scripting","tags":["security","external/cwe/cwe-079"]},
	  "tool":{"name":"CodeQL"},"most_recent_instance":{"location":{"path":"src/web.go","start_line":4,"end_line":4},"message":{"text":"Reflected input"}}},
	 {"number":8,"state":"dismissed","dismissed_reason":"won't fix","rule":{"id":"js/x","severity":"warning","description":"Other"},
	  "tool":{"name":"CodeQL"},"most_recent_instance":{"location":{"path":"src/db.go","start_line":1},"message":{"text":"m"}}}]`
	dependabot := `[{"number":3,"state":"open","html_url":"https://github.com/o/r/security/dependabot/3",
	  "dependency":{"package":{"ecosystem":"npm","name":"lodash"},"manifest_path":"package-lock.json"},
	  "security_advisory":{"ghsa_id":"GHSA-xxxx-yyyy-zzzz","cve_id":"CVE-2026-0001","summary":"Prototype pollution","severity":"high",
	    "cwes":[{"cwe_id":"CWE-1321"}],"references":[{"url":"https://example.com/adv"}]},
	  "security_vulnerability":{"first_patched_version":{"identifier":"4.17.21"}}},
	 {"number":4,"state":"open","dependency":{"package":{"ecosystem":"npm","name":"minimist"},"manifest_path":"package-lock.json"},
	  "security_advisory":{"ghsa_id":"GHSA-aaaa-bbbb-cccc","summary":"Prototype pollution","severity":"moderate","cwes":[{"cwe_id":"CWE-1321"}]}}]`
	tests := []struct {
		name     string
		body     string
		format   ImportFormat
		created  int
		check    func(t *testing.T, list []Finding)
		warnings int
	}{
		{"nuclei jsonl", nucleiJSONL, FormatNuclei, 2, func(t *testing.T, list []Finding) {
			g := byTitle(list, "Exposed .git folder")
			if g == nil || g.CWE != "CWE-538" || g.Location.File != "https://shop.example.com/.git/config" || g.Kind != "web" || !g.Context.InternetExposed {
				t.Fatalf("%+v", g)
			}
			if w := byTitle(list, "Weak TLS"); w == nil || w.Severity != core.SevInfo {
				t.Fatalf("%+v", w)
			}
		}, 0},
		{"github code scanning", codeScan, FormatCodeScan, 2, func(t *testing.T, list []Finding) {
			g := byTitle(list, "Cross-site scripting")
			if g == nil || g.Status != core.StatusNotReproduced || g.Severity != core.SevHigh || g.CWE != "CWE-79" || g.Source != "CodeQL" {
				t.Fatalf("%+v", g)
			}
			if o := byTitle(list, "Other"); o == nil || o.Status != core.StatusOpen {
				t.Fatalf("%+v", o)
			}
		}, 1},
		{"dependabot", dependabot, FormatDependabot, 2, func(t *testing.T, list []Finding) {
			g := byTitle(list, "lodash: Prototype pollution")
			if g == nil || g.Kind != "deps" || g.RuleID != "GHSA-xxxx-yyyy-zzzz" || !strings.Contains(g.Remediation, "4.17.21") {
				t.Fatalf("%+v", g)
			}
			if m := byTitle(list, "minimist: Prototype pollution"); m == nil || m.Severity != core.SevMedium {
				t.Fatalf("two advisories in one manifest must stay separate: %+v", m)
			}
		}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			if got := DetectFormat([]byte(tt.body)); got != tt.format {
				t.Fatalf("DetectFormat = %q want %q", got, tt.format)
			}
			res, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(tt.body), FormatAuto, "dev")
			mustNoErr(t, err)
			if res.Created != tt.created || len(res.Warnings) != tt.warnings {
				t.Fatalf("result %+v", res)
			}
			list, _ := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
			tt.check(t, list)
		})
	}
	f := newFixture(t)
	if _, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader("hello"), FormatAuto, ""); errKind(err) != KindInvalid {
		t.Fatalf("unknown format: %v", err)
	}
	if f, err := ParseImportFormat("csv"); err != nil || f != FormatCSV {
		t.Fatalf("csv import format: %q %v", f, err)
	}
}

func byTitle(list []Finding, title string) *Finding {
	for i := range list {
		if list[i].Title == title {
			return &list[i]
		}
	}
	return nil
}

func TestExportImportRoundTrip(t *testing.T) {
	f := newFixture(t)
	in := sqli()
	in.CVSSVector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{in, xss()}, IngestOptions{})
	mustNoErr(t, err)
	_, _, err = f.st.Verify(f.ctx, f.proj.ID, "KST-1", f.bundle(t), "dev")
	mustNoErr(t, err)
	_, err = f.st.UpdateStatus(f.ctx, f.proj.ID, "KST-2", StatusChange{To: core.StatusAccepted, Reason: "internal only", Approver: "ana",
		ExpiresAt: f.clk.now().Add(30 * 24 * time.Hour)})
	mustNoErr(t, err)

	doc, err := f.st.Export(f.ctx, Filter{ProjectID: f.proj.ID})
	mustNoErr(t, err)
	if doc.Schema != ExportSchema || len(doc.Findings) != 2 || len(doc.Findings[0].History) == 0 {
		t.Fatalf("export: %+v", doc)
	}
	b, _ := json.Marshal(doc)

	for _, format := range []string{"kestiro", "sarif"} {
		t.Run(format, func(t *testing.T) {
			data := b
			if format == "sarif" {
				fs, _ := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
				data, _ = json.Marshal(ToSARIF(fs, SARIFOptions{}))
				if err := sarif.Validate(data); err != nil {
					t.Fatal(err)
				}
			}
			g := newFixture(t)
			g.st.trusted = f.st.trusted
			res, err := g.st.Import(g.ctx, g.proj.ID, strings.NewReader(string(data)), FormatAuto, "dev")
			mustNoErr(t, err)
			if res.Created != 2 || res.Downgraded != 0 {
				t.Fatalf("%+v", res)
			}
			a, _ := g.st.Get(g.ctx, g.proj.ID, "KST-1")
			if a.Label != core.LabelVerified || a.CVSSVector != in.CVSSVector || a.Title != in.Title {
				t.Fatalf("KST-1 after round trip: %+v", a)
			}
			acc, _ := g.st.Get(g.ctx, g.proj.ID, "KST-2")
			if acc.Status != core.StatusAccepted || acc.Acceptance == nil || acc.Acceptance.Approver != "ana" {
				t.Fatalf("KST-2 after round trip: %+v", acc)
			}
		})
	}

	// Without the signing key the confirmed label does not survive an import.
	h := newFixture(t)
	res, err := h.st.Import(h.ctx, h.proj.ID, strings.NewReader(string(b)), FormatKestiro, "dev")
	mustNoErr(t, err)
	if res.Downgraded != 1 {
		t.Fatalf("untrusted proof kept: %+v", res)
	}
}

func TestWords(t *testing.T) {
	if LabelText(core.LabelVerified) != "Confirmed (proof attached)" || LabelText(core.LabelLead) != "Unconfirmed" {
		t.Fatal("label words")
	}
	if StatusText(core.StatusNotReproduced) != "Not reproduced" {
		t.Fatal("status words")
	}
	for in, want := range map[string]core.FindingStatus{"not-reproduced": core.StatusNotReproduced, "Accepted": core.StatusAccepted, "fixing": core.StatusFixing} {
		got, err := ParseStatus(in)
		if err != nil || got != want {
			t.Errorf("ParseStatus(%q) = %v %v", in, got, err)
		}
	}
	if _, err := ParseLabel("confirmed"); err != nil {
		t.Fatal(err)
	}
	if SeverityText(core.SevMedium) != "■ Medium" {
		t.Fatal(SeverityText(core.SevMedium))
	}
	_ = ptr(1)
}
