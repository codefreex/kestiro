// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver_test

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/pentest"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// shop is a small web shop on this computer. Each flaw can be switched off, as
// a deploy with the fix does.
type shop struct {
	srv      *httptest.Server
	url      string
	requests atomic.Int64
	mu       sync.Mutex
	fixed    map[string]bool
	status   int // when set, every page answers with it
	token    string
}

func (s *shop) set(edit func()) { s.mu.Lock(); defer s.mu.Unlock(); edit() }

func (s *shop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path == assets.VerifyFilePath {
		io.WriteString(w, assets.TXTPrefix+s.token+"\n")
		return
	}
	s.requests.Add(1)
	w.Header().Set("Content-Type", "text/html")
	if s.fixed["header"] {
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}
	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}
	switch r.URL.Path {
	case "/":
		io.WriteString(w, `<html><a href="/login?next=/account">Sign in</a></html>`)
	case "/.env":
		if s.fixed["env"] {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "SHOP_NAME=demo\nSHOP_MODE=test\n")
	case "/login":
		if n := r.URL.Query().Get("next"); n != "" && !s.fixed["redirect"] {
			http.Redirect(w, r, n, http.StatusFound)
			return
		}
		io.WriteString(w, "login")
	default:
		http.NotFound(w, r)
	}
}

// deployed registers the shop as the customer's own system, tests it for real
// and records what the live test found.
func deployed(t *testing.T, w *world) (*shop, deliver.DeployRun, map[string]*findings.Finding) {
	t.Helper()
	ctx := context.Background()
	s := &shop{fixed: map[string]bool{}}
	s.srv = httptest.NewServer(s)
	t.Cleanup(s.srv.Close)
	_, port, _ := net.SplitHostPort(s.srv.Listener.Addr().String())
	s.url = "http://127.0.0.1:" + port
	reg := assets.New(w.s.DB)
	reg.MachineID, reg.CloudWorker = "test-machine", false
	reg.Fetcher = &assets.PinnedFetcher{Timeout: 5 * time.Second}
	a, err := reg.Add(ctx, assets.AddRequest{Target: s.url, Env: assets.EnvLab})
	if err != nil {
		t.Fatal(err)
	}
	s.set(func() { s.token = a.Token })
	if _, err := reg.Verify(ctx, a.ID, assets.MethodFile); err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	st := findings.New(w.s.DB, findings.Options{Trusted: []ed25519.PublicKey{signer.Pub}})
	w.s.Findings = st
	run := deliver.DeployRun{ProjectID: w.pid, Root: w.root, Target: s.url, By: "ada", Assets: reg, Signer: signer, EvidenceDir: t.TempDir(), TempDir: t.TempDir()}

	d, err := reg.ScopeCheck(ctx, s.url+"/", assets.WithRecheck())
	if err != nil {
		t.Fatal(err)
	}
	rep, err := pentest.Run(ctx, d, pentest.Options{Rate: 20})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "run")
	if err := pentest.SaveBundle(dir, rep, signer); err != nil {
		t.Fatal(err)
	}
	res, err := st.Ingest(ctx, w.pid, "", pentest.FindingInputs(rep, dir), findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*findings.Finding{}
	for _, id := range res.IDs {
		f, err := st.Get(ctx, w.pid, id)
		if err != nil {
			t.Fatal(err)
		}
		by[strings.TrimPrefix(f.RuleID, "kestiro.pentest.")] = f
	}
	for _, want := range []string{"files.env", "redirect.open", "headers.nosniff-missing"} {
		if by[want] == nil || by[want].Label != core.LabelVerified {
			t.Fatalf("the live test did not confirm %s: %+v", want, by)
		}
	}
	return s, run, by
}

func states(list []*deliver.DeployCheck) map[string]*deliver.DeployCheck {
	out := map[string]*deliver.DeployCheck{}
	for _, c := range list {
		out[c.FindingID] = c
	}
	return out
}

// After a deploy the same check asks the deployed system again. It closes a
// finding only when the check ran and the flaw is gone, opens it again when the
// flaw is back, and signs what it saw (FIX-012, CMP-023).
func TestREQ_FIX012_TheProofIsRunAgainAfterADeploy(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	s, run, by := deployed(t, w)
	env, redirect, header := by["files.env"], by["redirect.open"], by["headers.nosniff-missing"]
	run.Findings = []string{env.ID, redirect.ID, header.ID}
	var alarms []string
	w.s.Checked = func(_ context.Context, c *deliver.DeployCheck) {
		if c.Alarming() {
			alarms = append(alarms, c.FindingID)
		}
	}
	status := func(f *findings.Finding) core.FindingStatus {
		g, err := w.s.Findings.Get(ctx, w.pid, f.UID)
		if err != nil {
			t.Fatal(err)
		}
		return g.Status
	}

	// Nothing was fixed yet.
	list, err := w.s.Deployed(ctx, run)
	if err != nil || len(list) != 3 {
		t.Fatalf("%v %d", err, len(list))
	}
	for _, c := range list {
		if c.State != deliver.DeployStill || c.Label != "Still there in the lab" || c.Status != core.StatusOpen || c.Reopened || c.Method != deliver.MethodLive || c.Requests == 0 {
			t.Errorf("%+v", c)
		}
	}

	// The fix for two of them is deployed.
	s.set(func() { s.fixed["env"], s.fixed["redirect"] = true, true })
	list, err = w.s.Deployed(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	got := states(list)
	for _, f := range []*findings.Finding{env, redirect} {
		c := got[f.ID]
		if c.State != deliver.DeployFixed || c.Label != "Fixed in the lab" || status(f) != core.StatusFixed {
			t.Errorf("%s: %+v (%s)", f.RuleID, c, status(f))
		}
		rep := evidence.Verify(c.Proof, []ed25519.PublicKey{run.Signer.Pub})
		if rep.Result != evidence.Valid {
			t.Errorf("the proof is %s: %v", rep.Result, rep)
		}
	}
	if got[header.ID].State != deliver.DeployStill || status(header) != core.StatusOpen {
		t.Errorf("%+v", got[header.ID])
	}
	if len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}

	// A later deploy brings one back.
	s.set(func() { s.fixed["redirect"] = false })
	run.Findings = nil // everything that was seen on this system
	list, err = w.s.Deployed(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	got = states(list)
	if c := got[redirect.ID]; c == nil || c.State != deliver.DeployStill || !c.Reopened || status(redirect) != core.StatusOpen {
		t.Errorf("%+v (%s)", c, status(redirect))
	}
	if got[env.ID] == nil || got[env.ID].State != deliver.DeployFixed {
		t.Errorf("%+v", got[env.ID])
	}
	if len(alarms) != 1 || alarms[0] != redirect.ID {
		t.Errorf("alarms %v", alarms)
	}
	history, err := w.s.Deploys(ctx, deliver.DeployFilter{FindingUID: redirect.UID})
	if err != nil || len(history) != 3 || history[0].State != deliver.DeployStill || history[1].State != deliver.DeployFixed {
		t.Errorf("%v history %+v", err, history)
	}
	events, err := w.s.Findings.History(ctx, redirect.UID)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, e := range events {
		said = append(said, e.Reason)
	}
	if !strings.Contains(strings.Join(said, "\n"), "check after a deploy: still there in the lab") {
		t.Errorf("history %q", said)
	}
}

// A page that does not answer the way it did shows nothing: the finding stays
// as it was.
func TestREQ_CMP023_OnlyAProofChangesTheStatus(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	s, run, by := deployed(t, w)
	header, redirect := by["headers.nosniff-missing"], by["redirect.open"]
	run.Findings = []string{header.ID, redirect.ID}
	for _, tc := range []struct {
		name   string
		status int
		want   string
	}{{"it is down", 503, "answered with status 503"}, {"too many requests", 429, "answered with status 429"}, {"a sign-in in front of it", 401, "does not answer the way it did"}} {
		t.Run(tc.name, func(t *testing.T) {
			s.set(func() { s.status, s.fixed["header"] = tc.status, true })
			list, err := w.s.Deployed(ctx, run)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range list {
				if c.State != deliver.DeployUnknown || c.Label != "Could not check" || c.Status != core.StatusOpen || c.Proof != "" {
					t.Errorf("%+v", c)
				}
			}
			if !strings.Contains(list[0].Detail, tc.want) {
				t.Errorf("%q", list[0].Detail)
			}
		})
	}
	t.Run("stopped", func(t *testing.T) {
		w.stop = "drill"
		defer func() { w.stop = "" }()
		before := s.requests.Load()
		if _, err := w.s.Deployed(ctx, run); code(err) != core.ExitRefused || s.requests.Load() != before {
			t.Errorf("%v", err)
		}
	})
	t.Run("a system that is not registered", func(t *testing.T) {
		o := run
		o.Target = strings.Replace(s.url, "127.0.0.1", "localhost", 1) + "0"
		before := s.requests.Load()
		if _, err := w.s.Deployed(ctx, o); code(err) != core.ExitRefused || s.requests.Load() != before {
			t.Errorf("%v", err)
		}
	})
	t.Run("offline", func(t *testing.T) {
		o := run
		o.Offline = true
		if _, err := w.s.Deployed(ctx, o); code(err) != core.ExitRefused {
			t.Errorf("%v", err)
		}
	})
	t.Run("a person accepted it", func(t *testing.T) {
		if _, err := w.s.Findings.UpdateStatus(ctx, w.pid, header.ID, findings.StatusChange{To: core.StatusAccepted, Reason: "known", Actor: "ada", Approver: "bea", ExpiresAt: time.Now().Add(24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		s.set(func() { s.status, s.fixed["header"] = 0, false })
		o := run
		o.Findings = nil
		list, err := w.s.Deployed(ctx, o)
		if err != nil || states(list)[header.ID] != nil {
			t.Errorf("%v: it was asked about a risk that a person accepted", err)
		}
	})
}

const flawTest = `package shop

import (
	"strings"
	"testing"
)

func TestHelloEscapes(t *testing.T) {
	if strings.Contains(Hello("<i>"), "<i>") {
		t.Fatal("KESTIRO-PROOF-abc123")
	}
}
`

// The proof of a flaw in the code runs on the code of the version that was
// deployed, in isolation.
func TestREQ_FIX012_TheProofRunsOnTheDeployedCode(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	signer, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	marker := verify.MarkerPrefix + "abc123"
	change := map[string]string{"page.go": strings.Replace(strings.Replace(page, "package shop\n", "package shop\n\nimport \"html\"\n", 1), "+ name +", "+ html.EscapeString(name) +", 1),
		"page_test.go": strings.Replace(flawTest, "KESTIRO-PROOF-abc123", marker, 1)}
	r, err := w.s.Begin(ctx, w.f, deliver.OriginPerson, "ada")
	if err != nil {
		t.Fatal(err)
	}
	res := w.fixed(change, nil)
	res.Regression = &fix.RegressionInfo{Path: "page_test.go", Command: []string{"go", "test", "-count=1", "./..."}, FailedBefore: true, Marker: marker}
	if r, err = w.s.Finish(ctx, r.ID, w.root, nil, res, nil); err != nil {
		t.Fatal(err)
	}
	if r, err = w.s.OpenPull(ctx, r.ID, "ada", false); err != nil {
		t.Fatal(err)
	}
	if _, err := w.host.Host().Merge(ctx, r.Pull.Number, codehost.MergeRequest{HeadSHA: r.Pull.HeadSHA, Message: r.Pull.Title}); err != nil {
		t.Fatal(err)
	}
	if r, err = w.s.Refresh(ctx, r.ID); err != nil || r.Status != deliver.StatusMerged {
		t.Fatalf("%v %+v", err, r)
	}
	if w.status() == core.StatusFixed {
		t.Error("a merge alone closed the finding")
	}
	// The same merge in the project folder, as git fetch brings it.
	if _, err := w.s.Update(ctx, r.ID, func(r *deliver.Record) error { r.Pull.MergeSHA = res.Commit; return nil }); err != nil {
		t.Fatal(err)
	}
	runner := verifytest.NewLocalRunner(t)
	run := deliver.DeployRun{ProjectID: w.pid, Root: w.root, By: "ada", Signer: signer, EvidenceDir: t.TempDir(), TempDir: t.TempDir(),
		Sandbox: &verify.Sandbox{Runners: []sandbox.Runner{runner}, DB: w.s.DB, Timeout: 3 * time.Minute, Home: t.TempDir()}}

	run.Commit = w.base
	list, err := w.s.Deployed(ctx, run)
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %d", err, len(list))
	}
	if c := list[0]; c.State != deliver.DeployStill || c.HasFix == nil || *c.HasFix || c.Reopened || c.Label != "Still in the deployed version" || !strings.Contains(c.Detail, "does not contain the merged fix yet") {
		t.Errorf("before the fix is out: %+v", c)
	}

	run.Commit = res.Branch
	if list, err = w.s.Deployed(ctx, run); err != nil || len(list) != 1 {
		t.Fatalf("%v %d", err, len(list))
	}
	c := list[0]
	if c.State != deliver.DeployFixed || c.HasFix == nil || !*c.HasFix || c.Label != "Fixed in the deployed version" || c.Commit != res.Commit || w.status() != core.StatusFixed {
		t.Errorf("after the fix is out: %+v (%s)", c, w.status())
	}
	if rep := evidence.Verify(c.Proof, []ed25519.PublicKey{signer.Pub}); rep.Result != evidence.Valid {
		t.Errorf("the proof is %s", rep.Result)
	}
	if r, err = w.s.Get(ctx, r.ID); err != nil || r.Production == nil || r.Production.State != deliver.DeployFixed {
		t.Errorf("%v %+v", err, r.Production)
	}
	if n := strings.Count(git(t, w.root, "worktree", "list"), "\n"); n != 0 {
		t.Error("the copy of the deployed version was left behind")
	}
}

// Packages and settings are checked in the deployed version too.
func TestDeployedPackagesAndSettings(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, codehost.GitHub)
	packages(t, w)
	f := w.vulnerable("jinja2", "3.1.2", "3.1.3", core.SevHigh)
	also := w.vulnerable("requests", "2.31.0", "2.32.0", core.SevLow)
	signer, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	run := deliver.DeployRun{ProjectID: w.pid, Root: w.root, By: "ada", Signer: signer, EvidenceDir: t.TempDir(), TempDir: t.TempDir(), Commit: "HEAD", Findings: []string{f.ID}}
	list, err := w.s.Deployed(ctx, run)
	if err != nil || list[0].State != deliver.DeployStill || !strings.Contains(list[0].Detail, "jinja2 is still at 3.1.2") {
		t.Fatalf("%v %+v", err, list)
	}
	w.f = f
	res := w.fixed(map[string]string{"requirements.txt": strings.Replace(w.files["requirements.txt"], "3.1.2", "3.1.4", 1)}, nil)
	run.Commit = res.Commit
	if list, err = w.s.Deployed(ctx, run); err != nil || list[0].State != deliver.DeployFixed || list[0].Status != core.StatusFixed {
		t.Fatalf("%v %+v", err, list)
	}
	// A merged upgrade that closes two findings brings both of them here.
	w.f = f
	r, err := w.s.Begin(ctx, f, deliver.OriginAdvisory, "ada")
	if err != nil {
		t.Fatal(err)
	}
	res.Candidates[0].Upgrade = &fix.Upgrade{Name: "jinja2", From: "3.1.2", To: "3.1.4", AlsoFixes: []string{also.ID}}
	if _, err := w.s.Update(ctx, r.ID, func(r *deliver.Record) error { r.Result, r.Status = res, deliver.StatusMerged; return nil }); err != nil {
		t.Fatal(err)
	}
	run.Findings = nil
	if list, err = w.s.Deployed(ctx, run); err != nil || len(list) != 2 || states(list)[also.ID].FixID != r.ID {
		t.Fatalf("%v %+v", err, list)
	}
	// The next version has the old package again.
	run.Commit, run.Findings = w.base, nil
	if list, err = w.s.Deployed(ctx, run); err != nil || len(list) != 2 || !states(list)[f.ID].Reopened || !states(list)[f.ID].Alarming() || w.status() != core.StatusOpen {
		t.Fatalf("%v %+v", err, list)
	}
	run.Commit = "no-such-version"
	if _, err = w.s.Deployed(ctx, run); code(err) != core.ExitUsage {
		t.Errorf("%v", err)
	}
}
