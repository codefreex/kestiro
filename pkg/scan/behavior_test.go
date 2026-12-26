// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_DET004_SecretsLowFalsePositives runs the secret detectors over
// text that looks random but is not a credential (hashes, UUIDs, base64
// images, integrity strings, placeholders). None may be reported.
func TestREQ_DET004_SecretsLowFalsePositives(t *testing.T) {
	benign := []string{
		`const id = "3f2a9c1e-7b6d-4e5f-8a9b-0c1d2e3f4a5b";`,
		`sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"`,
		`"integrity": "sha512-Vh3cJ0Kx3r9c3aTqk9bK2wQ8mH1L4yZ7Pq0RmN6dS5uT2vW8xY1zA3bC4dE5fG6hI7jK8lM9nO0pQ1rS2tU3vW=="`,
		`<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==">`,
		`api_key = "YOUR_API_KEY_HERE"`,
		`password = os.environ["DB_PASSWORD"]`,
		`token: ${{ secrets.GITHUB_TOKEN }}`,
		`const commit = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";`,
		`color: #3B4BFF; font-family: "Instrument Sans";`,
		`// see https://example.com/docs/getting-started?ref=sidebar`,
		`stripe.publishableKey = "pk_` + `live_` + al(24, 9001) + `";`,
		`secret_ref = "projects/acme/secrets/db-password/versions/latest"`,
	}
	var text strings.Builder
	for _, b := range benign {
		text.WriteString(b + "\n")
	}
	hs := scanFiles(t, map[string]string{"src/config.js": text.String()}, KindSecrets)
	if len(hs) != 0 {
		t.Fatalf("false positives: %v", ruleIDs(hs))
	}
}

// TestREQ_DET004_SecretValueNeverStored checks that the snippet shown and
// stored for a secret has the value hidden.
func TestREQ_DET004_SecretValueNeverStored(t *testing.T) {
	key := "glpat-" + al(20, 77)
	hs := scanFiles(t, map[string]string{"deploy.sh": "export GL_TOKEN=" + key + "\n"}, KindSecrets)
	if len(hs) != 1 {
		t.Fatalf("hits = %v", ruleIDs(hs))
	}
	in := hs[0].Input()
	for _, s := range []string{in.Location.Snippet, in.Title, in.Description} {
		if strings.Contains(s, key) {
			t.Fatalf("secret value leaked into %q", s)
		}
	}
	if !strings.Contains(in.Location.Snippet, "[hidden]") {
		t.Fatalf("snippet not masked: %q", in.Location.Snippet)
	}
}

func gitAvailable(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=test@example.org", "-c", "user.name=Test", "-c", "commit.gpgsign=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestREQ_DET004_GitHistorySecrets finds a key that was committed and later
// removed, and does not report a key twice.
func TestREQ_DET004_GitHistorySecrets(t *testing.T) {
	gitAvailable(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	old := "npm_" + al(36, 501)
	write(t, dir, "config/settings.js", "module.exports = { token: \""+old+"\" };\n")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "add settings")
	write(t, dir, "config/settings.js", "module.exports = { token: process.env.NPM_TOKEN };\n")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "use env")
	res, err := Run(context.Background(), Options{Root: dir, Kinds: []Kind{KindSecrets}, GitHistory: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || !strings.HasPrefix(res.Hits[0].Title, "Secret in git history") || res.Hits[0].File != "config/settings.js" {
		t.Fatalf("hits = %+v", res.Hits)
	}
	if strings.Contains(res.Hits[0].Snippet, old) {
		t.Fatal("history snippet leaks the secret")
	}
	res, _ = Run(context.Background(), Options{Root: dir, Kinds: []Kind{KindSecrets}})
	if len(res.Hits) != 0 {
		t.Fatalf("working tree hits = %v", ruleIDs(res.Hits))
	}
}

func memStore(t *testing.T) (*store.DB, *findings.Store) {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, findings.New(db, findings.Options{})
}

func ingest(t *testing.T, st *findings.Store, projID string, hs []Hit) *findings.IngestResult {
	t.Helper()
	sc, err := st.StartScan(context.Background(), projID, findings.ScanStart{Source: "kestiro"})
	if err != nil {
		t.Fatal(err)
	}
	in := make([]findings.Input, len(hs))
	for i := range hs {
		in[i] = hs[i].Input()
	}
	res, err := st.Ingest(context.Background(), projID, sc.ID, in, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) > 0 {
		t.Fatalf("ingest warnings: %v", res.Warnings)
	}
	return res
}

func sampleProject(t *testing.T) string {
	dir := t.TempDir()
	write(t, dir, "app/views.py", "@app.route('/u')\ndef u():\n    uid = request.args.get('id')\n    cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n    return redirect(request.args.get('next'))\n")
	write(t, dir, "src/index.js", "const { exec } = require('child_process');\napp.get('/x', (req, res) => { exec('ls ' + req.query.dir); });\n")
	write(t, dir, "Dockerfile", "FROM python:latest\nCMD [\"python\", \"app.py\"]\n")
	write(t, dir, ".github/workflows/ci.yml", "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: other/thing@main\n")
	return dir
}

// TestREQ_DET021_RescanCreatesNoNewFindings scans the same files twice and
// stores both results: the second scan creates nothing new.
func TestREQ_DET021_RescanCreatesNoNewFindings(t *testing.T) {
	dir := sampleProject(t)
	_, st := memStore(t)
	p, err := st.EnsureProject(context.Background(), dir, "sample")
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Root: dir, Advisories: fixtureAdvisories(), Offline: true}
	r1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	first := ingest(t, st, p.ID, r1.Hits)
	if first.Created < 5 {
		t.Fatalf("first scan created %d", first.Created)
	}
	r2, _ := Run(context.Background(), opts)
	second := ingest(t, st, p.ID, r2.Hits)
	if second.Created != 0 || second.Seen != first.Created {
		t.Fatalf("second scan: created %d, seen %d (first created %d)", second.Created, second.Seen, first.Created)
	}
}

// TestREQ_DET022_SeverityVectorAndContext: every stored finding carries a
// valid CVSS 4.0 vector and a context score.
func TestREQ_DET022_SeverityVectorAndContext(t *testing.T) {
	dir := sampleProject(t)
	r, err := Run(context.Background(), Options{Root: dir, Advisories: fixtureAdvisories(), Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	_, st := memStore(t)
	p, _ := st.EnsureProject(context.Background(), dir, "sample")
	ingest(t, st, p.ID, r.Hits)
	list, err := st.List(context.Background(), findings.Filter{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range list {
		if f.CVSSVector == "" || findings.ValidateCVSS4(f.CVSSVector) != nil {
			t.Errorf("%s (%s) has no valid CVSS 4.0 vector: %q", f.ID, f.RuleID, f.CVSSVector)
		}
		if f.ContextScore <= 0 {
			t.Errorf("%s has no context score", f.ID)
		}
	}
}

// TestREQ_DET024_DiffScansChangedFilesQuickly changes one file in a git
// repository and checks that only it and what it imports are scanned, well
// under 60 seconds.
func TestREQ_DET024_DiffScansChangedFilesQuickly(t *testing.T) {
	gitAvailable(t)
	dir := sampleProject(t)
	write(t, dir, "src/db.js", "module.exports = (q) => pool.query(q);\n")
	for i := 0; i < 200; i++ {
		write(t, dir, fmt.Sprintf("lib/mod%03d.js", i), "const { exec } = require('child_process');\nexports.run = (req) => exec('echo ' + req.query.x);\n")
	}
	git(t, dir, "init", "-q")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "base")
	write(t, dir, "src/handler.js", "const db = require('./db');\napp.get('/a', (req, res) => res.redirect(req.query.to));\n")
	start := time.Now()
	changed, err := ChangedFiles(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	all, _ := ListFiles(context.Background(), os.DirFS(dir))
	files := WithRelated(os.DirFS(dir), all, changed)
	if strings.Join(files, ",") != "src/db.js,src/handler.js" {
		t.Fatalf("files = %v (changed %v)", files, changed)
	}
	res, err := Run(context.Background(), Options{Root: dir, Files: files, Advisories: fixtureAdvisories(), Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range res.Hits {
		if !strings.HasPrefix(h.File, "src/") {
			t.Fatalf("scanned an unchanged file: %s", h.File)
		}
	}
	if !hasRule(res.Hits, "code.open-redirect.javascript") {
		t.Fatalf("missed the new issue: %v", ruleIDs(res.Hits))
	}
	if d := time.Since(start); d > 60*time.Second {
		t.Fatalf("diff scan took %s", d)
	}
	if _, err := ChangedFiles(context.Background(), dir, "--output=x"); err == nil {
		t.Fatal("an option-like ref was accepted")
	}
}

// fakeModel answers review requests: it confirms the first lead, rejects
// the second, and reports one new issue. It refuses after stopAfter calls
// with a budget stop.
type fakeModel struct {
	calls     int
	stopAfter int
	cost      float64
}

func (f *fakeModel) Complete(ctx context.Context, req router.Request) (*router.Result, error) {
	if f.stopAfter > 0 && f.calls >= f.stopAfter {
		return nil, &core.ExitError{Code: core.ExitPartial, Err: &budget.ExceededError{Window: budget.WindowJob, LimitUSD: 0.01, SpentUSD: f.cost, NeededUSD: 0.02, Partial: true}}
	}
	f.calls++
	f.cost += 0.003
	body := req.Messages[0].Content
	file := ""
	if i := strings.Index(body, "=== "); i >= 0 {
		file = strings.SplitN(body[i+4:], " ===", 2)[0]
	}
	ans := fmt.Sprintf(`Here you go: {"confirmed": ["L1"], "rejected": ["L2"], "findings": [{"file": %q, "line": 2, "cwe": "CWE-639", "severity": "high", "title": "Any user can read any order", "description": "The order id is not checked against the user.", "remediation": "Check ownership."}]}`, file)
	return &router.Result{Text: ans, Provider: "fake", Model: "m1", CostUSD: 0.003}, nil
}

func (f *fakeModel) Plan(ctx context.Context, req router.Request, calls int) (*budget.CostPlan, error) {
	return &budget.CostPlan{LowUSD: 0.001 * float64(calls), HighUSD: 0.01 * float64(calls), Fits: true}, nil
}

// TestREQ_DET003_ModelReviewBudgetAndResume: the review reads files by entry
// point in batches, turns agreed leads into likely findings, stops at a
// budget limit keeping finished batches, and a resumed run does not repeat
// finished batches.
func TestREQ_DET003_ModelReviewBudgetAndResume(t *testing.T) {
	files := fstest.MapFS{}
	for i := 0; i < 4; i++ {
		var b strings.Builder
		b.WriteString("@app.route('/r')\ndef r():\n    q = request.args.get('q')\n    cursor.execute(f\"SELECT * FROM t WHERE a = {q}\")\n    os.system('echo ' + q)\n")
		b.WriteString(strings.Repeat("# filler line to make the file larger than one batch allows\n", 500))
		files[fmt.Sprintf("app/m%d/views.py", i)] = &fstest.MapFile{Data: []byte(b.String())}
	}
	files["app/util.py"] = &fstest.MapFile{Data: []byte("def helper(x):\n    return x\n")}
	res, err := Run(context.Background(), Options{FS: files, Kinds: []Kind{KindCode}})
	if err != nil {
		t.Fatal(err)
	}
	hits := res.Hits
	cfg := ReviewConfig{MaxBatchChars: 40000}
	plan := PlanReview(files, res, hits, cfg)
	if len(plan.Batches) != 4 || plan.Files != 4 {
		t.Fatalf("plan: %d batches, %d files", len(plan.Batches), plan.Files)
	}
	cp, err := PlanCost(context.Background(), &fakeModel{}, plan, hits, cfg)
	if err != nil || cp.HighUSD <= 0 {
		t.Fatalf("plan cost: %v %v", cp, err)
	}
	saved := map[string]ReviewAnswer{}
	save := func(key string, a ReviewAnswer, cost float64, model string) error { saved[key] = a; return nil }
	m := &fakeModel{stopAfter: 2}
	work := append([]Hit(nil), hits...)
	newHits, out, err := RunReview(context.Background(), m, plan, work, cfg, nil, save)
	if err != nil {
		t.Fatal(err)
	}
	if out.Stopped == nil || !budget.IsExceeded(out.Stopped) || out.Done != 2 || !out.Partial() || len(saved) != 2 {
		t.Fatalf("budget stop: %+v saved=%d", out, len(saved))
	}
	if out.Confirmed != 2 || len(newHits) != 2 {
		t.Fatalf("confirmed %d, new %d", out.Confirmed, len(newHits))
	}
	likely := 0
	for _, h := range work {
		if h.Label == core.LabelLikely {
			likely++
		}
	}
	if likely != 2 {
		t.Fatalf("likely after review = %d", likely)
	}
	for _, h := range newHits {
		h.finish()
		if h.Label != core.LabelLead || h.Kind != KindCode || h.CWE != "CWE-639" {
			t.Fatalf("model-only finding = %+v", h)
		}
	}
	m2 := &fakeModel{}
	_, out2, err := RunReview(context.Background(), m2, plan, append([]Hit(nil), hits...), cfg, saved, save)
	if err != nil {
		t.Fatal(err)
	}
	if m2.calls != 2 || out2.Resumed != 2 || out2.Done != 2 || out2.Partial() {
		t.Fatalf("resume: calls %d, %+v", m2.calls, out2)
	}
}

func TestReviewStoreRoundTrip(t *testing.T) {
	db, _ := memStore(t)
	rs := &ReviewStore{DB: db}
	ctx := context.Background()
	if err := rs.Save(ctx, "scn_1", "k1", ReviewAnswer{Confirmed: []string{"a|b|1"}}, 0.25, "fake:m"); err != nil {
		t.Fatal(err)
	}
	got, err := rs.Load(ctx, "scn_1")
	if err != nil || len(got) != 1 || got["k1"].Confirmed[0] != "a|b|1" {
		t.Fatalf("load = %v %v", got, err)
	}
	if s := rs.Spent(ctx, "scn_1"); s != 0.25 {
		t.Fatalf("spent = %v", s)
	}
}

func TestReviewNoModelError(t *testing.T) {
	files := fstest.MapFS{"app/v.py": {Data: []byte("@app.route('/')\ndef i():\n    eval(request.args['x'])\n")}}
	res, _ := Run(context.Background(), Options{FS: files, Kinds: []Kind{KindCode}})
	plan := PlanReview(files, res, res.Hits, ReviewConfig{})
	_, _, err := RunReview(context.Background(), failingModel{}, plan, res.Hits, ReviewConfig{}, nil, nil)
	var fe *router.FailedError
	if !errors.As(err, &fe) {
		t.Fatalf("err = %v", err)
	}
}

type failingModel struct{}

func (failingModel) Complete(context.Context, router.Request) (*router.Result, error) {
	return nil, &router.FailedError{Errors: []error{&router.Error{Kind: router.KindNoKey, Provider: "openai"}}}
}

func (failingModel) Plan(context.Context, router.Request, int) (*budget.CostPlan, error) {
	return &budget.CostPlan{}, nil
}

// TestREQ_DET014_PickleProtocols checks protocol 4 pickles (STACK_GLOBAL
// with memo) and PyTorch zip archives.
func TestREQ_DET014_PickleProtocols(t *testing.T) {
	str := func(s string) []byte { return append([]byte{0x8c, byte(len(s))}, s...) }
	var p4 []byte
	p4 = append(p4, 0x80, 0x04, 0x95, 0, 0, 0, 0, 0, 0, 0, 0)
	p4 = append(p4, str("sub"+"process")...)
	p4 = append(p4, 0x94)
	p4 = append(p4, str("check_"+"output")...)
	p4 = append(p4, 0x94, 0x93, 0x94)
	p4 = append(p4, ']', 0x94)
	p4 = append(p4, str("id")...)
	p4 = append(p4, 'a', 0x85, 'R', '.')
	if got := pickleDangers(p4); len(got) != 1 || got[0] != "sub"+"process.check_output" {
		t.Fatalf("protocol 4: %v", got)
	}
	safe := append([]byte{0x80, 0x04}, str("collections")...)
	safe = append(safe, str("OrderedDict")...)
	safe = append(safe, 0x93, ')', 'R', '.')
	if got := pickleDangers(safe); len(got) != 0 {
		t.Fatalf("safe pickle flagged: %v", got)
	}
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("archive/data.pkl")
	w.Write(p4)
	zw.Close()
	hs := scanFiles(t, map[string]string{"weights/model.pt": zb.String()}, KindAI)
	if !hasRule(hs, "ai.model-file-pickle-code") {
		t.Fatalf("torch zip not flagged: %v", ruleIDs(hs))
	}
}
