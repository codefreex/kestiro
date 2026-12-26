// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/ti"
)

// --- DSK-002 -------------------------------------------------------------------

func TestREQ_DSK002_OnlyConfirmedFindingsWithEnoughConfidenceBecomeReports(t *testing.T) {
	for _, c := range []struct {
		name string
		e    engine
		why  string
	}{
		{"not reproduced", engine{unproven: true}, "Not reproduced"},
		{"confidence too low", engine{confidence: 0.84}, "a report needs 0.85"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDesk(t)
			d.repo(ghRepo, nil)
			d.privateReports(true)
			c.e.d = d
			cp, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
			d.must(err)
			cp, err = d.RunResearch(d.ctx, cp.ID, &c.e, nil)
			d.must(err)
			rs, err := d.Reports(d.ctx, ReportFilter{})
			d.must(err)
			if len(rs) != 0 || len(cp.Held) != 1 || !strings.Contains(cp.Held[0].Why, c.why) {
				t.Fatalf("reports %d, held %+v", len(rs), cp.Held)
			}
		})
	}
	t.Run("confirmed at the limit", func(t *testing.T) {
		d := newDesk(t)
		if r := d.research(&engine{confidence: 0.85}); r.State != ReportReview || r.Confidence != 0.85 {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("a proof signed by someone else does not count", func(t *testing.T) {
		d := newDesk(t)
		r := d.research(&engine{})
		other, err := evidence.NewSigner()
		d.must(err)
		r.Evidence.Folder = d.bundle(d.ProofDir(), &findings.Finding{Finding: core.Finding{ID: "KST-1", RuleID: r.RuleID, Location: core.Location{File: r.File}}}, other)
		d.must(d.saveReport(d.ctx, r))
		v, err := d.View(d.ctx, r.ID)
		d.must(err)
		if v.Ready || v.Checks[1].OK {
			t.Fatal("a proof with an unknown signature passed the gate")
		}
	})
	t.Run("a changed proof does not count", func(t *testing.T) {
		d := newDesk(t)
		r := d.research(&engine{})
		d.must(os.WriteFile(filepath.Join(r.Evidence.Folder, "output.txt"), []byte("changed"), 0o600))
		v, err := d.View(d.ctx, r.ID)
		d.must(err)
		_, err = d.MarkReviewed(d.ctx, r.ID, v.Digest, alice)
		d.refused(err, "Signed proof")
	})
}

// --- DSK-003, GAP-048, DSK-009 ---------------------------------------------------

func (d *desk) hackerOne() {
	d.keys["disclose-hackerone"] = "me:secret-token"
	d.web.json("GET /v1/hackers/programs/acme", 200, `{"id":"9","type":"program","attributes":{"handle":"acme","name":"Acme","policy":"Rules.\nAutomated scanning with a declared user agent is welcome.\nSafe harbor: we will not pursue legal action for good faith research.","submission_state":"open"}}`)
	d.web.json("GET /v1/hackers/programs/acme/structured_scopes", 200, `{"data":[
		{"id":"101","attributes":{"asset_type":"WILDCARD","asset_identifier":"*.acme.example","eligible_for_bounty":true,"eligible_for_submission":true,"max_severity":"critical"}},
		{"id":"102","attributes":{"asset_type":"URL","asset_identifier":"pay.acme.example","eligible_for_submission":false}},
		{"id":"103","attributes":{"asset_type":"SOURCE_CODE","asset_identifier":"https://github.com/acme/leftish","eligible_for_submission":true}},
		{"id":"104","attributes":{"asset_type":"CIDR","asset_identifier":"8.8.4.0/24","eligible_for_submission":false}}],"links":{}}`)
	d.hosts["shop.acme.example"] = []string{"93.184.216.34"}
	d.hosts["pay.acme.example"] = []string{"93.184.216.35"}
	d.hosts["inside.acme.example"] = []string{"10.0.0.5"}
	d.hosts["excluded.acme.example"] = []string{"8.8.4.4"}
	d.hosts["acme.example"] = []string{"93.184.216.34"}
	d.hosts["other.example"] = []string{"93.184.216.34"}
}

// allow writes the rules down and confirms the permission.
func (d *desk) allow(id string) *Program {
	d.t.Helper()
	full, quote, rate := HarbourFull, "we will not pursue legal action for good faith research", 5.0
	_, err := d.SetRules(d.ctx, id, RulesEdit{Automation: &Rule{Answer: Yes, Quote: "Automated scanning with a declared user agent is welcome."}, SafeHarbour: &full, SafeHarbourQuote: &quote, RatePerSecond: &rate}, alice)
	d.must(err)
	var p *Program
	d.must(d.click(func(c Click) error {
		var err error
		p, err = d.Authorize(d.ctx, id, AuthorizeRequest{Quote: "Automated scanning with a declared user agent is welcome.", SafeHarbour: quote, Days: 30}, c.ApprovalID, c.By)
		return err
	}))
	return p
}

func TestREQ_DSK003_ScopeIsReadFromEveryPlatform(t *testing.T) {
	d := newDesk(t)
	d.hackerOne()
	d.keys["disclose-intigriti"] = "intigriti-token"
	d.web.json("GET /v1/programs", 200, `{"maxCount":1,"records":[{"id":"p-1","handle":"acme","name":"Acme"}]}`)
	d.web.json("GET /v1/programs/p-1", 200, `{"id":"p-1","handle":"acme","name":"Acme","status":{"id":3,"value":"Open"},"webLinks":{"detail":"https://app.intigriti.com/programs/acme/acme/detail"},
		"domains":{"content":[{"id":"d1","type":{"value":"Wildcard"},"endpoint":"*.acme.example","tier":{"value":"Tier 1"}},{"id":"d2","type":{"value":"Url"},"endpoint":"legacy.acme.example","tier":{"value":"Out Of Scope"}}]},
		"rulesOfEngagement":{"content":{"description":"Be nice.","testingRequirements":{"automatedTooling":3,"userAgent":"Intigriti-kestiro","requestHeader":"X-Intigriti-Username: me"},"safeHarbour":true}}}`)
	d.web.json("GET /programs/acme-public", 200, `{"title":"Acme","slug":"acme-public","rules":"No automated scanners please.","bounty":true,"scopes":[{"scope":"https://app.acme.example/","scope_type":"web-application"}],"out_of_scope":["https://blog.acme.example"]}`)

	h1, err := d.ImportFromPlatform(d.ctx, HackerOne, "acme", alice)
	d.must(err)
	if len(h1.Scope) != 4 || h1.Scope[0].Kind != "wildcard" || h1.Scope[1].InScope || h1.Scope[2].Kind != "repo" || h1.Rules.SafeHarbourQuote == "" || h1.Rules.Automation.Answer != Unknown {
		t.Fatalf("HackerOne: %+v", h1)
	}
	ig, err := d.ImportFromPlatform(d.ctx, Intigriti, "acme", alice)
	d.must(err)
	if len(ig.Scope) != 2 || !ig.Scope[0].InScope || ig.Scope[1].InScope || ig.Rules.RatePerSecond != 3 || ig.Rules.Headers["X-Intigriti-Username"] != "me" || ig.Rules.SafeHarbour != HarbourFull {
		t.Fatalf("Intigriti: %+v", ig)
	}
	yw, err := d.ImportFromPlatform(d.ctx, YesWeHack, "acme-public", alice)
	d.must(err)
	if yw.Rules.Automation.Answer != No || yw.Rules.Automation.Quote == "" || len(yw.Scope) != 2 || yw.Scope[1].InScope {
		t.Fatalf("YesWeHack: %+v", yw)
	}
	csvFile := "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\n*.beta.example,WILDCARD,,true,true,high\nold.beta.example,URL,Leave it,false,false,\nweird.beta.example,URL,,,,\n"
	fromCSV, err := d.ImportFromFile(d.ctx, HackerOne, "beta", []byte(csvFile), alice)
	d.must(err)
	if !fromCSV.Scope[0].InScope || fromCSV.Scope[1].InScope || fromCSV.Scope[2].InScope {
		t.Fatalf("CSV: %+v", fromCSV.Scope)
	}
	bc, err := d.ImportFromFile(d.ctx, Bugcrowd, "gamma", []byte(`{"data":{"brief":{"name":"Gamma","description":"<p>Hello</p>","safeHarborStatus":{"status":"full"}},"scope":[{"name":"In scope","inScope":true,"targets":[{"id":"t1","name":"api.gamma.example","uri":"https://api.gamma.example"}]},{"name":"Out","inScope":false,"targets":[{"name":"www.gamma.example"}]}]}}`), alice)
	d.must(err)
	if bc.Rules.SafeHarbour != HarbourFull || len(bc.Scope) != 2 || bc.Scope[1].InScope {
		t.Fatalf("Bugcrowd: %+v", bc)
	}
	own, err := d.ImportFromFile(d.ctx, Immunefi, "", []byte("handle: delta\nname: Delta\nautomation: yes\nin_scope: [app.delta.example]\nout_of_scope: [docs.delta.example]\n"), alice)
	d.must(err)
	if own.Platform != Immunefi || own.Rules.Automation.Answer == Yes {
		t.Fatalf("a file said yes in a person's place: %+v", own.Rules)
	}
	for _, r := range d.web.got {
		if strings.Contains(r.Query, "token") {
			t.Fatal("a token is in an address")
		}
	}
}

func TestREQ_DSK003_OutOfScopeTargetsAreRefusedBeforeAnyRequest(t *testing.T) {
	d := newDesk(t)
	d.hackerOne()
	p, err := d.ImportFromPlatform(d.ctx, HackerOne, "acme", alice)
	d.must(err)
	d.allow(p.ID)
	ok, err := d.CheckTarget(d.ctx, p.ID, "https://shop.acme.example/cart")
	d.must(err)
	if ok.Rate != 5 || !strings.Contains(ok.UserAgent, "Kestiro") || !ok.Decision.NonDestructiveOnly {
		t.Fatalf("%+v", ok)
	}
	for target, why := range map[string]string{
		"https://pay.acme.example/":            "out of scope",
		"https://other.example/":               "no entry of the programme covers it",
		"https://acme.example/":                "no entry of the programme covers it",
		"https://shop.acme.example:8443/":      "no entry of the programme covers it",
		"https://inside.acme.example/":         "never tested in a programme",
		"https://excluded.acme.example/":       "out of scope",
		"https://nowhere.acme.example/":        "no address",
		"https://shop.acme.example.evil.test/": "no entry of the programme covers it",
		"http://169.254.169.254/latest":        "no entry of the programme covers it",
	} {
		_, err := d.CheckTarget(d.ctx, p.ID, target)
		if err == nil {
			t.Fatalf("%s was allowed", target)
		}
		if !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %q does not say %q", target, err, why)
		}
	}
}

// tester notes whether it was called.
type tester struct {
	d     *desk
	calls int
	wait  bool
	perm  *Permission
}

func (l *tester) Test(ctx context.Context, p *Permission, root string) error {
	l.calls++
	l.perm = p
	if l.wait {
		<-ctx.Done()
		return context.Cause(ctx)
	}
	e := &engine{d: l.d}
	if err := e.Scan(ctx, root); err != nil {
		return err
	}
	proj, err := l.d.fnd.ProjectByRoot(ctx, root)
	if err != nil {
		return err
	}
	fs, err := l.d.fnd.List(ctx, findings.Filter{ProjectID: proj.ID})
	if err != nil {
		return err
	}
	return e.Prove(ctx, root, fs[0].UID)
}

func TestREQ_GAP048_NothingIsTestedWithoutTheWrittenPermission(t *testing.T) {
	d := newDesk(t)
	d.hackerOne()
	p, err := d.ImportFromPlatform(d.ctx, HackerOne, "acme", alice)
	d.must(err)
	l := &tester{d: d}
	const target = "https://shop.acme.example/"
	try := func(want string) {
		t.Helper()
		_, err := d.RunLive(d.ctx, p.ID, target, l, alice, nil)
		d.refused(err, want)
		if l.calls != 0 {
			t.Fatalf("a request was made although %s", want)
		}
	}
	try("Unknown counts as no")
	yes := &Rule{Answer: Yes, Quote: "Automated scanning with a declared user agent is welcome."}
	_, err = d.SetRules(d.ctx, p.ID, RulesEdit{Automation: &Rule{Answer: Yes}}, alice)
	if core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("a yes without the sentence was taken: %v", err)
	}
	_, err = d.SetRules(d.ctx, p.ID, RulesEdit{Automation: yes}, alice)
	d.must(err)
	try("safe harbour")
	full, quote := HarbourFull, "we will not pursue legal action for good faith research"
	_, err = d.SetRules(d.ctx, p.ID, RulesEdit{SafeHarbour: &full, SafeHarbourQuote: &quote}, alice)
	d.must(err)
	try("nobody has confirmed")
	// Without the device the permission is not given.
	req := AuthorizeRequest{Quote: yes.Quote, SafeHarbour: quote, Days: 30}
	_, err = d.Authorize(d.ctx, p.ID, req, "", alice)
	var nd *approvals.NeedsDevice
	if !errors.As(err, &nd) {
		t.Fatalf("no device was asked for: %v", err)
	}
	try("nobody has confirmed")
	d.allow(p.ID)
	c, err := d.RunLive(d.ctx, p.ID, target, l, alice, nil)
	d.must(err)
	if l.calls != 1 || len(c.Reports) != 1 || l.perm.UserAgent == "" {
		t.Fatalf("%+v", c)
	}
	l.calls = 0
	// The scope is too old, then it changed, then the permission ran out.
	d.clock.add(25 * time.Hour)
	try("more than a day ago")
	d.web.json("GET /v1/hackers/programs/acme/structured_scopes", 200, `{"data":[{"id":"101","attributes":{"asset_type":"WILDCARD","asset_identifier":"*.acme.example","eligible_for_submission":true}}],"links":{}}`)
	n, err := d.SyncDue(d.ctx)
	d.must(err)
	if n != 1 || d.heard("programme_changed") != 1 {
		t.Fatalf("read %d, alerts %d", n, d.heard("programme_changed"))
	}
	try("changed")
	_, err = d.AcceptChange(d.ctx, p.ID, alice)
	d.must(err)
	try("nobody has confirmed")
	d.allow(p.ID)
	for range 32 {
		d.clock.add(23 * time.Hour)
		_, err = d.Sync(d.ctx, p.ID, alice)
		d.must(err)
	}
	try("ran out")
	d.allow(p.ID)
	_, err = d.Revoke(d.ctx, p.ID, alice)
	d.must(err)
	try("nobody has confirmed")
	log, err := d.Log(d.ctx, p.ID, 100)
	d.must(err)
	n = 0
	for _, e := range log {
		if e.Kind == "target_refused" {
			n++
		}
	}
	if n < 7 {
		t.Fatalf("only %d refusals are in the log", n)
	}
}

func TestREQ_GAP048_TakingThePermissionBackEndsARunningTest(t *testing.T) {
	for _, how := range []string{"revoke", "stop"} {
		t.Run(how, func(t *testing.T) {
			d := newDesk(t)
			d.hackerOne()
			p, err := d.ImportFromPlatform(d.ctx, HackerOne, "acme", alice)
			d.must(err)
			d.allow(p.ID)
			started := make(chan struct{}, 4)
			done := make(chan error, 1)
			go func() {
				_, err := d.RunLive(d.ctx, p.ID, "https://shop.acme.example/", &tester{d: d, wait: true}, alice, func(Copy) { started <- struct{}{} })
				done <- err
			}()
			<-started
			at := time.Now()
			if how == "stop" {
				d.stop("test")
			} else if _, err := d.Revoke(d.ctx, p.ID, alice); err != nil {
				t.Fatal(err)
			}
			err = <-done
			if took := time.Since(at); took > time.Second {
				t.Fatalf("it took %s to stop", took)
			}
			if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestREQ_DSK009_AProgrammeThatForbidsAutomationGetsNothing(t *testing.T) {
	d := newDesk(t)
	d.hackerOne()
	d.repo(ghRepo, nil)
	d.web.json("GET /v1/hackers/programs/acme", 200, `{"attributes":{"handle":"acme","name":"Acme","policy":"The use of automated scanners is prohibited. Safe harbor applies.","submission_state":"open","gold_standard_safe_harbor":true}}`)
	p, err := d.ImportFromPlatform(d.ctx, HackerOne, "acme", alice)
	d.must(err)
	if p.Rules.Automation.Answer != No || !strings.Contains(p.Rules.Automation.Quote, "prohibited") {
		t.Fatalf("%+v", p.Rules)
	}
	l := &tester{d: d}
	_, err = d.RunLive(d.ctx, p.ID, "https://shop.acme.example/", l, alice, nil)
	d.refused(err, "does not allow automated tools")
	_, err = d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo, ProgramID: p.ID}, alice)
	d.refused(err, "does not allow automated tools")
	_, err = d.Authorize(d.ctx, p.ID, AuthorizeRequest{Quote: "0123456789", SafeHarbour: "0123456789"}, "", alice)
	d.refused(err, "does not allow automated tools")
	rs, _ := d.Reports(d.ctx, ReportFilter{})
	if l.calls != 0 || len(rs) != 0 {
		t.Fatalf("%d requests, %d drafts", l.calls, len(rs))
	}
	// A maintainer whose contribution guide turns AI reports away gets no
	// draft either.
	d.repo(ghRepo, map[string]string{"CONTRIBUTING.md": "We are friendly.\nAI-generated reports are not accepted.\n"})
	d.privateReports(true)
	c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
	d.must(err)
	e := &engine{d: d}
	c, err = d.RunResearch(d.ctx, c.ID, e, nil)
	d.refused(err, "AI help")
	if e.scans != 0 || c.State != CopyForbidden {
		t.Fatalf("scans %d, state %s", e.scans, c.State)
	}
}

func TestREQ_DSK009_KestiroSaysThatItIsAutomated(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	r := d.research(&engine{})
	d.read(r.ID)
	_, err := d.send(r.ID)
	d.must(err)
	if b := string(d.web.posts()[0].Body); !strings.Contains(b, "an automated security tool") {
		t.Fatal("the report hides that Kestiro is automated")
	}
}

// --- GAP-049 -----------------------------------------------------------------------

func TestREQ_GAP049_AFindingFromYourOwnProjectsCanNeverBeReadHere(t *testing.T) {
	d := newDesk(t)
	r := d.research(&engine{})
	// The customer's project lives in the main database.
	mine := findings.New(d.appDB, findings.Options{Now: d.clock.now})
	root := t.TempDir()
	add := func(st *findings.Store, root string) (string, string) {
		p, err := st.EnsureProject(d.ctx, root, "shop")
		d.must(err)
		sc, err := st.StartScan(d.ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}, Source: "kestiro"})
		d.must(err)
		res, err := st.Ingest(d.ctx, p.ID, sc.ID, []findings.Input{{Finding: core.Finding{Kind: "code", RuleID: "kestiro.js.sqli", CWE: "CWE-89", Title: "SQL injection in checkout", Severity: core.SevCritical, Label: core.LabelLikely, Confidence: 0.99,
			Location: core.Location{File: "pay.js", StartLine: 3}}, Source: "kestiro"}}, findings.IngestOptions{Actor: "me"})
		d.must(err)
		f, err := st.Get(d.ctx, p.ID, res.IDs[0])
		d.must(err)
		return f.UID, p.ID
	}
	uid, _ := add(mine, root)
	c, err := d.Copy(d.ctx, r.CopyID)
	d.must(err)
	if _, err := d.finding(d.ctx, c, uid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a finding of the main database was found: %v", err)
	}
	if _, err := d.intake(d.ctx, c, uid, nil, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("it could be drafted: %v", err)
	}
	// Even a project folder written into this database is refused, because it
	// is not a copy that was fetched here.
	uid, _ = add(d.fnd, root)
	if _, err := d.finding(d.ctx, c, uid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a finding of another folder was found: %v", err)
	}
	fake := &Copy{ID: "../../" + filepath.Base(root), Kind: KindCode, Repo: ghRepo, Key: "github.com/acme/leftish"}
	if _, err := d.copyProject(d.ctx, fake); err == nil {
		t.Fatal("a folder outside the copies was accepted")
	}
	// The user's own repository is refused before anything is fetched.
	d.own["github.com/me/shop"] = true
	_, err = d.StartResearch(d.ctx, ResearchRequest{Repo: "https://github.com/me/shop"}, alice)
	d.refused(err, "your own projects")
	_, err = d.StartResearch(d.ctx, ResearchRequest{Repo: "git@github.com:Me/Shop.git"}, alice)
	d.refused(err, "your own projects")
}

func TestREQ_GAP049_ThePackageHasNoWayToTheMainDatabase(t *testing.T) {
	// The only door is OwnRepo, which answers yes or no. This holds as long
	// as Options carry no findings store and no path to one.
	src, err := os.ReadFile("desk.go")
	if err != nil {
		t.Fatal(err)
	}
	opts := string(src)[strings.Index(string(src), "type Options struct"):]
	opts = opts[:strings.Index(opts, "\n}")]
	for _, bad := range []string{"findings.Store", "Home ", "Findings"} {
		if strings.Contains(opts, bad) {
			t.Fatalf("Options hold %q, a way to the findings of your own projects", bad)
		}
	}
}

// --- DSK-004 ------------------------------------------------------------------------

func TestREQ_DSK004_DraftsFollowThePlatformAndCanBeEdited(t *testing.T) {
	d := newDesk(t)
	r := d.research(&engine{})
	heads := map[Platform][]string{
		HackerOne:   {"## Summary", "## Steps To Reproduce", "## Supporting Material/References"},
		Bugcrowd:    {"## Overview of the Vulnerability", "## Business Impact", "## Steps to Reproduce", "## Proof of Concept (PoC)"},
		Intigriti:   {"## Description", "## Steps to reproduce", "## Proof of concept", "## Impact", "## Recommended solution"},
		YesWeHack:   {"## Description", "## Exploitation", "## PoC", "## Risk", "## Remediation"},
		Huntr:       {"## Description", "## Proof of Concept", "## Impact"},
		Immunefi:    {"## Brief/Intro", "## Vulnerability Details", "## Impact Details", "## Proof of Concept"},
		HackenProof: {"## Vulnerability details", "## Validation steps"},
		GitHub:      {"## Summary", "## Details", "## PoC", "## Impact"},
		Vendor:      {"## What is wrong", "## How to reproduce it", "## Proof", "## How to fix it"},
	}
	for _, i := range platforms {
		x := *r
		x.Platform = i.ID
		b := x.Body()
		for _, h := range heads[i.ID] {
			if !strings.Contains(b, h) {
				t.Errorf("%s: no %q", i.Name, h)
			}
		}
		if !strings.Contains(b, "KESTIRO-PROOF-1") || !strings.Contains(b, "node --test kestiro.test.js") || !strings.Contains(b, Attribution) {
			t.Errorf("%s: the proof, the steps or the attribution is missing", i.Name)
		}
		if len(fieldsFor(&Program{Name: "Acme"}, &x)) == 0 {
			t.Errorf("%s: no form fields", i.Name)
		}
	}
	d.read(r.ID)
	title := "Command injection in leftish through the name of a folder"
	got, err := d.EditReport(d.ctx, r.ID, ReportEdit{Title: &title}, alice)
	d.must(err)
	if got.Draft.Title != title || got.State != ReportReview || got.Reviewed != nil {
		t.Fatalf("%+v", got)
	}
	// The waiting request was withdrawn, and the severity cannot be raised.
	pend, err := d.app.List(d.ctx, approvals.Filter{Status: approvals.StatusPending})
	d.must(err)
	if len(pend) != 0 {
		t.Fatalf("%d requests still wait", len(pend))
	}
	up := "critical"
	_, err = d.EditReport(d.ctx, r.ID, ReportEdit{Severity: &up}, alice)
	d.refused(err, "the evidence supports high")
	todo := "TODO: write the impact"
	_, err = d.EditReport(d.ctx, r.ID, ReportEdit{Impact: &todo}, alice)
	d.must(err)
	v, err := d.View(d.ctx, r.ID)
	d.must(err)
	_, err = d.MarkReviewed(d.ctx, r.ID, v.Digest, alice)
	d.refused(err, "placeholder")
}

type scripted struct {
	text string
	reqs []router.Request
}

func (m *scripted) Complete(_ context.Context, r router.Request) (*router.Result, error) {
	m.reqs = append(m.reqs, r)
	return &router.Result{Text: m.text, Provider: "test", Model: "scripted"}, nil
}

func TestREQ_DSK004_AModelMayImproveWordingButNotFacts(t *testing.T) {
	good := &scripted{text: "```json\n{\"summary\":\"The folder name is put into a shell command without a check, in `src/run.js:2` of https://github.com/acme/leftish at commit `0123456789abcdef0123456789abcdef01234567`.\",\"impact\":\"x\"}\n```"}
	d := newDesk(t, func(o *Options) { o.Model = good })
	r := d.research(&engine{})
	if !strings.HasPrefix(r.Draft.Summary, "The folder name is put") || r.Draft.ModelUsed != "test:scripted" {
		t.Fatalf("%+v", r.Draft)
	}
	for _, x := range []string{
		"This critical flaw gives full system takeover of `src/run.js:2` at commit `0123456789abcdef0123456789abcdef01234567`, see the code.",
		"See https://evil.example for `src/run.js:2` at commit `0123456789abcdef0123456789abcdef01234567`, thanks a lot.",
		"Same as CVE-2020-12345 in `src/run.js:2` at commit `0123456789abcdef0123456789abcdef01234567`, thanks a lot.",
	} {
		b, _ := json.Marshal(map[string]string{"summary": x, "impact": x})
		d := newDesk(t, func(o *Options) { o.Model = &scripted{text: string(b)} })
		if r := d.research(&engine{}); r.Draft.ModelUsed != "" || strings.Contains(r.Draft.Summary, "evil") || strings.Contains(r.Draft.Summary, "takeover") {
			t.Fatalf("an invented fact was taken over: %s", r.Draft.Summary)
		}
	}
}

// --- DSK-005, GAP-047 ------------------------------------------------------------------

func TestREQ_DSK005_NothingIsSentWithoutOneConfirmedClick(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	r := d.research(&engine{})
	none := func() {
		t.Helper()
		if n := len(d.web.posts()); n != 0 {
			t.Fatalf("%d requests went out", n)
		}
	}
	_, err := d.ReleaseReport(d.ctx, r.ID, Click{By: alice})
	d.refused(err, "Read by a person")
	d.read(r.ID)
	_, err = d.ReleaseReport(d.ctx, r.ID, Click{})
	d.refused(err, "needs a person")
	_, err = d.ReleaseReport(d.ctx, r.ID, Click{By: alice, ApprovalID: "apr_made_up"})
	if err == nil {
		t.Fatal("an unknown approval was taken")
	}
	none()
	// The first click only asks for the device, and asks for the request
	// that waits on the Approvals page already.
	_, err = d.ReleaseReport(d.ctx, r.ID, Click{By: alice})
	var nd *approvals.NeedsDevice
	if !errors.As(err, &nd) {
		t.Fatalf("%v", err)
	}
	cur, _ := d.Report(d.ctx, r.ID)
	if nd.Request.ID != cur.ApprovalID || !nd.Request.Gate {
		t.Fatalf("a second request was made: %s and %s", nd.Request.ID, cur.ApprovalID)
	}
	// Approving without a device, or as Kestiro, does not work.
	if _, err := d.app.Decide(d.ctx, nd.Request.ID, approvals.Decision{Approve: true, By: alice}); !errors.Is(err, approvals.ErrStepUp) {
		t.Fatalf("%v", err)
	}
	if _, err := d.app.Decide(d.ctx, nd.Request.ID, approvals.Decision{Approve: true, By: requester}); !errors.Is(err, approvals.ErrSelfApproval) {
		t.Fatalf("%v", err)
	}
	_, err = d.ReleaseReport(d.ctx, r.ID, Click{By: alice, ApprovalID: nd.Request.ID})
	if !errors.Is(err, approvals.ErrNotApproved) {
		t.Fatalf("%v", err)
	}
	none()
	approvalstest.Approve(t, d.app, nd.Request.ID, alice)
	sent, err := d.ReleaseReport(d.ctx, r.ID, Click{By: alice, ApprovalID: nd.Request.ID})
	d.must(err)
	if len(d.web.posts()) != 1 || sent.State != ReportSent || sent.Sent.Reference != "GHSA-2222-3333-4444" || sent.Sent.By != alice || sent.Sent.Device == "" {
		t.Fatalf("%+v", sent.Sent)
	}
	// Once is once.
	_, err = d.ReleaseReport(d.ctx, r.ID, Click{By: alice, ApprovalID: nd.Request.ID})
	d.refused(err, "sent already")
	if len(d.web.posts()) != 1 {
		t.Fatal("it was sent twice")
	}
}

func TestREQ_DSK005_AnApprovalHoldsForExactlyOneText(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	a := d.research(&engine{})
	d.read(a.ID)
	_, err := d.ReleaseReport(d.ctx, a.ID, Click{By: alice})
	var nd *approvals.NeedsDevice
	if !errors.As(err, &nd) {
		t.Fatal(err)
	}
	approvalstest.Approve(t, d.app, nd.Request.ID, alice)
	// Someone changes the text after the confirmation.
	text := "The name of a folder goes into a shell command. It was changed after the confirmation."
	_, err = d.EditReport(d.ctx, a.ID, ReportEdit{Summary: &text}, alice)
	d.must(err)
	d.read(a.ID)
	_, err = d.ReleaseReport(d.ctx, a.ID, Click{By: alice, ApprovalID: nd.Request.ID})
	if !errors.Is(err, approvals.ErrDigestMismatch) {
		t.Fatalf("%v", err)
	}
	if len(d.web.posts()) != 0 {
		t.Fatal("a text nobody confirmed was sent")
	}
}

func TestREQ_DSK005_JobsNeverSend(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	r := d.research(&engine{})
	d.read(r.ID)
	for range 40 {
		d.clock.add(23 * time.Hour)
		d.must(d.Tick(d.ctx))
	}
	if n := len(d.web.posts()); n != 0 {
		t.Fatalf("the background work sent %d requests", n)
	}
	got, _ := d.Report(d.ctx, r.ID)
	if got.State != ReportReview || !strings.Contains(got.SendNote, "nobody confirmed it in time") {
		t.Fatalf("an unanswered request has to count as no: %s %q", got.State, got.SendNote)
	}
}

func TestREQ_DSK005_TheDailyLimitStopsTheClick(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	r := d.research(&engine{})
	for i := range DefaultCap {
		d.fakeSent(i, GitHub, "", d.now().Add(-time.Duration(i)*time.Hour))
	}
	d.read(r.ID)
	_, err := d.ReleaseReport(d.ctx, r.ID, Click{By: alice})
	d.refused(err, "3 of 3 reports")
	v, err := d.View(d.ctx, r.ID)
	d.must(err)
	if v.CanSend || !strings.Contains(v.SendProblem, "daily limit") {
		t.Fatalf("%+v", v.SendProblem)
	}
	_, err = d.SetCap(d.ctx, GitHub, 10, alice)
	d.refused(err, "Only accepted reports raise it")
	d.clock.add(25 * time.Hour)
	_, err = d.RecheckDuplicate(d.ctx, r.ID, alice)
	d.must(err)
	d.must(d.Settle(d.ctx))
	d.read(r.ID)
	_, err = d.send(r.ID)
	d.must(err)
	// 20 answers with 90 percent accepted raise it to 5.
	for i := range 20 {
		o := OutcomeAccepted
		if i%10 == 0 {
			o = OutcomeDuplicate
		}
		d.fakeSent(100+i, GitHub, o, d.now().AddDate(0, 0, -40))
	}
	c, err := d.Cap(d.ctx, GitHub)
	d.must(err)
	if c.Limit != 5 {
		t.Fatalf("%+v", c)
	}
	c, err = d.SetCap(d.ctx, GitHub, 1, alice)
	d.must(err)
	if c.Limit != 1 || c.Earned != 5 {
		t.Fatalf("%+v", c)
	}
}

// fakeSent stores a report that was sent before.
func (d *desk) fakeSent(n int, p Platform, outcome string, at time.Time) *Report {
	d.t.Helper()
	r := &Report{ID: core.NewID("rpt"), CopyID: "cpy_old", FindingU: core.NewID("f"), Platform: p, Channel: ChannelAPI, State: ReportSent, Kind: KindCode, CreatedAt: at, Severity: core.SevLow, Repo: fmt.Sprintf("https://github.com/old/repo%d", n),
		Sent: &Sent{At: at, By: alice, Via: ChannelForm}, Clock: &Clock{DeadlineAt: at.AddDate(0, 0, DeadlineDays)}, Draft: Draft{Title: "old"}}
	if outcome != "" {
		r.Outcome, r.OutcomeAt, r.State = outcome, &at, ReportClosed
	}
	d.must(d.saveReport(d.ctx, r))
	return r
}

func TestREQ_DSK005_HackerOneAndFormsAndMail(t *testing.T) {
	t.Run("HackerOne", func(t *testing.T) {
		d := newDesk(t)
		d.hackerOne()
		d.repo(ghRepo, nil)
		d.privateReports(true)
		d.web.json("GET /v1/hackers/hacktivity", 200, `{"data":[]}`)
		d.web.json("POST /v1/hackers/reports", 201, `{"data":{"id":"77001","type":"report","attributes":{"state":"new"}}}`)
		p, err := d.ImportFromPlatform(d.ctx, HackerOne, "acme", alice)
		d.must(err)
		d.allow(p.ID)
		c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo, ProgramID: p.ID}, alice)
		d.must(err)
		c, err = d.RunResearch(d.ctx, c.ID, &engine{d: d}, nil)
		d.must(err)
		id := c.Reports[0]
		d.read(id)
		r, err := d.send(id)
		d.must(err)
		var body struct {
			Data struct {
				Type       string
				Attributes map[string]any
			}
		}
		post := d.web.posts()[0]
		d.must(json.Unmarshal(post.Body, &body))
		if body.Data.Type != "report" || body.Data.Attributes["team_handle"] != "acme" || body.Data.Attributes["severity_rating"] != "high" || fmt.Sprint(body.Data.Attributes["structured_scope_id"]) != "103" || !strings.HasPrefix(post.Auth, "Basic ") {
			t.Fatalf("%s", post.Body)
		}
		if r.Sent.Reference != "77001" || r.Sent.URL != "https://hackerone.com/reports/77001" {
			t.Fatalf("%+v", r.Sent)
		}
		// The answer is read back.
		d.web.json("GET /v1/hackers/reports/77001", 200, `{"data":{"id":"77001","attributes":{"state":"duplicate"}}}`)
		r, err = d.ReadAnswer(d.ctx, id, alice)
		d.must(err)
		if r.Outcome != OutcomeDuplicate || r.State != ReportClosed {
			t.Fatalf("%s %s", r.Outcome, r.State)
		}
	})
	t.Run("a platform without an interface", func(t *testing.T) {
		d := newDesk(t)
		d.repo(ghRepo, nil)
		d.privateReports(true)
		yes, harbour := Rule{Answer: Yes, Quote: "You may use automated tools."}, "We will not take legal action."
		p, err := d.AddProgram(d.ctx, Program{Platform: Bugcrowd, Handle: "acme", Name: "Acme", SubmitURL: "https://bugcrowd.com/engagements/acme/submissions/new", Scope: []ScopeItem{{Value: ghRepo, InScope: true}},
			Rules: Rules{Automation: yes, SafeHarbour: HarbourFull, SafeHarbourQuote: harbour}}, alice)
		d.must(err)
		c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo, ProgramID: p.ID}, alice)
		d.must(err)
		c, err = d.RunResearch(d.ctx, c.ID, &engine{d: d}, nil)
		d.must(err)
		id := c.Reports[0]
		d.read(id)
		r, err := d.send(id)
		d.must(err)
		b, err := os.ReadFile(r.Sent.File)
		d.must(err)
		if r.State != ReportHanded || r.Clock != nil || !strings.Contains(string(b), "priority: P2") || len(d.web.posts()) != 0 {
			t.Fatalf("%s %s", r.State, b)
		}
		if _, err := d.Submitted(d.ctx, id, "", "", alice); core.CodeOf(err) != core.ExitUsage {
			t.Fatalf("%v", err)
		}
		r, err = d.Submitted(d.ctx, id, "a1b2c3", "https://bugcrowd.com/submissions/a1b2c3", alice)
		d.must(err)
		if r.State != ReportSent || r.Clock == nil {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("mail", func(t *testing.T) {
		m := &testMail{}
		d := newDesk(t, func(o *Options) { o.Mail = m })
		d.repo(ghRepo, map[string]string{"SECURITY.md": "Mail security@acme.test please.\n"})
		d.privateReports(false)
		r := d.research(&engine{})
		if r.Channel != ChannelEmail {
			t.Fatalf("%s", r.Channel)
		}
		d.read(r.ID)
		r, err := d.send(r.ID)
		d.must(err)
		if len(m.sent) != 1 || m.sent[0].To[0] != "security@acme.test" || !strings.Contains(m.sent[0].Msg, "fix.patch") || r.State != ReportSent {
			t.Fatalf("%+v", m.sent)
		}
	})
	t.Run("a failed send is said plainly", func(t *testing.T) {
		d := newDesk(t)
		r := d.research(&engine{})
		d.web.json("POST /repos/acme/leftish/security-advisories/reports", 403, `{"message":"Resource not accessible"}`)
		d.read(r.ID)
		if _, err := d.send(r.ID); err == nil {
			t.Fatal("no error")
		}
		got, _ := d.Report(d.ctx, r.ID)
		if got.State != ReportReview || got.Sent != nil || !strings.Contains(got.SendNote, "Not sent") || strings.Contains(got.SendNote, "test-token") {
			t.Fatalf("%s %q", got.State, got.SendNote)
		}
	})
}

// --- DSK-006, DSK-012 ---------------------------------------------------------------------

func TestREQ_DSK006_ADisclosureIsSentTrackedAndPublishedAtTheRightTime(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	r := d.research(&engine{})
	d.read(r.ID)
	_, err := d.ReleasePage(d.ctx, r.ID, Click{By: alice})
	d.refused(err, "have not been told yet")
	r, err = d.send(r.ID)
	d.must(err)
	if want := r.Sent.At.AddDate(0, 0, 90); !r.Clock.DeadlineAt.Equal(want) {
		t.Fatalf("deadline %s, want %s", r.Clock.DeadlineAt, want)
	}
	_, err = d.ReleasePage(d.ctx, r.ID, Click{By: alice})
	d.refused(err, "no fix yet")
	// Reminders come at 45, 14, 7 and 1 days, once each.
	d.web.json("GET /repos/acme/leftish/security-advisories/GHSA-2222-3333-4444", 200, `{"state":"triage"}`)
	for range 89 {
		d.clock.add(24 * time.Hour)
		d.must(d.Tick(d.ctx))
	}
	if n := d.heard("disclosure_deadline"); n != 4 {
		t.Fatalf("%d reminders", n)
	}
	// The maintainer asks for time.
	_, err = d.Extend(d.ctx, r.ID, r.Clock.DeadlineAt.AddDate(0, 0, 91), "They are working on it now", alice)
	d.refused(err, "at most")
	r, err = d.Extend(d.ctx, r.ID, r.Clock.DeadlineAt.AddDate(0, 0, 30), "They are working on it now", alice)
	d.must(err)
	d.clock.add(10 * 24 * time.Hour)
	_, err = d.ReleasePage(d.ctx, r.ID, Click{By: alice})
	d.refused(err, "no fix yet")
	// Then the fix comes out.
	d.web.json("GET /repos/acme/leftish/security-advisories/GHSA-2222-3333-4444", 200, map[string]any{"state": "published", "cve_id": "CVE-2027-12345", "published_at": d.now().Format(time.RFC3339), "html_url": "https://github.com/acme/leftish/security/advisories/GHSA-2222-3333-4444",
		"vulnerabilities": []any{map[string]any{"patched_versions": "1.4.3"}}})
	r, err = d.ReadAnswer(d.ctx, r.ID, alice)
	d.must(err)
	if r.Outcome != OutcomeAccepted || r.CVE.ID != "CVE-2027-12345" || r.Clock.FixVersion != "1.4.3" {
		t.Fatalf("%+v %+v", r, r.Clock)
	}
	d.clock.add(time.Second)
	// Publishing is a click of its own.
	_, err = d.ReleasePage(d.ctx, r.ID, Click{By: alice})
	var nd *approvals.NeedsDevice
	if !errors.As(err, &nd) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(d.PublicDir(), "index.html")); err == nil {
		t.Fatal("a page was made without the click")
	}
	approvalstest.Approve(t, d.app, nd.Request.ID, alice)
	r, err = d.ReleasePage(d.ctx, r.ID, Click{By: alice, ApprovalID: nd.Request.ID})
	d.must(err)
	entries, broken, err := d.CheckLog(d.ctx)
	d.must(err)
	if entries < 10 || broken != 0 {
		t.Fatalf("log: %d entries, broken at %d", entries, broken)
	}
}

func TestREQ_DSK006a_TheLogShowsAnyChange(t *testing.T) {
	d := newDesk(t)
	d.research(&engine{})
	n, broken, err := d.CheckLog(d.ctx)
	d.must(err)
	if broken != 0 || n < 3 {
		t.Fatalf("%d %d", n, broken)
	}
	_, err = d.db.ExecContext(d.ctx, `UPDATE desk_log SET actor='someone else' WHERE seq=2`)
	d.must(err)
	if _, broken, _ = d.CheckLog(d.ctx); broken != 2 {
		t.Fatalf("a changed entry was not found: %d", broken)
	}
	_, err = d.db.ExecContext(d.ctx, `DELETE FROM desk_log WHERE seq=2`)
	d.must(err)
	if _, broken, _ = d.CheckLog(d.ctx); broken == 0 {
		t.Fatal("a removed entry was not found")
	}
}

func TestREQ_DSK012_NothingIsPublicBeforeTheFixOrTheDate(t *testing.T) {
	d := newDesk(t)
	at := d.now()
	gh, vendor := &Program{ID: "p", Name: "Acme", Platform: GitHub, State: ProgramActive}, 0
	_ = vendor
	r := &Report{ID: "rpt_0123456789", Platform: GitHub, State: ReportSent, Sent: &Sent{At: at}, Clock: &Clock{DeadlineAt: at.AddDate(0, 0, 90)}}
	allowed := func(p *Program, want bool, name string) {
		t.Helper()
		if s := d.publishState(p, r); s.Allowed != want {
			t.Fatalf("%s: allowed=%t (%s)", name, s.Allowed, s.Why)
		}
	}
	allowed(gh, false, "on the first day")
	d.clock.add(90*24*time.Hour - time.Minute)
	allowed(gh, false, "a minute before the date")
	d.clock.add(2 * time.Minute)
	allowed(gh, true, "after the date")
	later := at.AddDate(0, 0, 120)
	r.Clock.ExtendedTo = &later
	allowed(gh, false, "moved")
	soon := d.now().Add(time.Hour)
	r.Clock.FixAt = &soon
	allowed(gh, false, "a fix that is announced")
	r.Clock.FixAt = timePtr(d.now().Add(-time.Hour))
	allowed(gh, true, "fixed")
	r.Outcome = OutcomeDuplicate
	allowed(gh, false, "not accepted")
	r.Outcome = OutcomeAccepted
	bounty := &Program{ID: "p", Name: "Acme", Platform: HackerOne, State: ProgramActive}
	r.Platform = HackerOne
	allowed(bounty, false, "a bounty programme that does not say")
	bounty.Rules.Publish = Rule{Answer: Yes, Quote: "You may publish after the fix."}
	allowed(bounty, true, "a bounty programme that allows it")
	r.Clock.FixAt = nil
	allowed(bounty, false, "a bounty programme without a fix, long after the date")
	bounty.Rules.Publish.Answer = No
	r.Clock.FixAt = timePtr(d.now().Add(-time.Hour))
	allowed(bounty, false, "a bounty programme that forbids it")
}

// --- DSK-007 --------------------------------------------------------------------------------

func TestREQ_DSK007_TheBrakePausesWhenQualityFalls(t *testing.T) {
	d := newDesk(t)
	r := d.research(&engine{})
	seed := func(p Platform, from, accepted, other int) {
		for i := range accepted {
			d.fakeSent(from+i, p, OutcomeAccepted, d.now().AddDate(0, 0, -5))
		}
		for i := range other {
			o := []string{OutcomeDuplicate, OutcomeNotApplicable, OutcomeInformative}[i%3]
			d.fakeSent(from+100+i, p, o, d.now().AddDate(0, 0, -5))
		}
	}
	// Nine answers say nothing yet.
	seed(HackerOne, 0, 0, 9)
	d.must(d.Tick(d.ctx))
	if p, _ := d.pausedFor(d.ctx, HackerOne); p != nil {
		t.Fatal("paused after 9 answers")
	}
	// 9 of 16 is 56 percent: this platform pauses, the others go on.
	seed(HackerOne, 1000, 9, 7-7)
	seed(GitHub, 2000, 8, 0)
	d.must(d.Tick(d.ctx))
	if p, _ := d.pausedFor(d.ctx, HackerOne); p == nil || p.Scope != "hackerone" {
		t.Fatalf("%+v", p)
	}
	if p, _ := d.pausedFor(d.ctx, GitHub); p != nil {
		t.Fatalf("GitHub paused too: %+v", p)
	}
	if d.heard("disclosure_paused") != 1 {
		t.Fatalf("%d alerts", d.heard("disclosure_paused"))
	}
	// Below half over everything pauses everything.
	seed(Bugcrowd, 3000, 0, 20)
	d.must(d.Tick(d.ctx))
	p, _ := d.pausedFor(d.ctx, GitHub)
	if p == nil || p.Scope != scopeAll {
		t.Fatalf("%+v", p)
	}
	v, err := d.View(d.ctx, r.ID)
	d.must(err)
	_, err = d.MarkReviewed(d.ctx, r.ID, v.Digest, alice)
	d.refused(err, "Paused")
	_, err = d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
	d.refused(err, "paused")
	// Only a person with a device and a reason ends it, not on the same day.
	_, err = d.Lift(d.ctx, p.ID, "We changed the rule that caused it.", "", alice)
	d.refused(err, "holds until")
	d.clock.add(25 * time.Hour)
	if _, err = d.Lift(d.ctx, p.ID, "ok", "", alice); core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("%v", err)
	}
	d.must(d.click(func(c Click) error {
		_, err := d.Lift(d.ctx, p.ID, "We changed the rule that caused it.", c.ApprovalID, c.By)
		return err
	}))
	// The window starts again, so it does not pause at once.
	d.must(d.brake(d.ctx))
	if p, _ := d.pausedFor(d.ctx, GitHub); p != nil {
		t.Fatalf("%+v", p)
	}
}

func TestREQ_DSK007_ManualPause(t *testing.T) {
	d := newDesk(t)
	p, err := d.PauseBy(d.ctx, "", "Holiday", alice)
	d.must(err)
	_, err = d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
	d.refused(err, "Holiday")
	_, err = d.Lift(d.ctx, p.ID, "", "", alice)
	d.must(err)
	if q, _ := d.pausedFor(d.ctx, ""); q != nil {
		t.Fatal("still paused")
	}
}

// --- DSK-008 --------------------------------------------------------------------------------

func TestREQ_DSK008_PublicPagesComeOnlyFromReleasedReports(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	e := &engine{d: d, extra: []findings.Input{{Finding: core.Finding{Kind: "code", RuleID: "kestiro.js.xss", CWE: "CWE-79", Title: "<script>alert(1)</script> unproven thing", Severity: core.SevMedium, Label: core.LabelLikely, Confidence: 0.5, Location: core.Location{File: "src/x.js", StartLine: 9}}, Source: "kestiro"}}}
	r := d.research(e)
	id := r.ID
	bad := "The name goes into a shell command. <img src=x onerror=alert(1)>"
	_, err := d.EditReport(d.ctx, r.ID, ReportEdit{Summary: &bad}, alice)
	d.must(err)
	d.read(r.ID)
	r, err = d.send(r.ID)
	d.must(err)
	_, err = d.RecordOutcome(d.ctx, r.ID, OutcomeEdit{Outcome: OutcomeAccepted, CVE: "CVE-2027-0042"}, alice)
	d.must(err)
	_, err = d.RecordFix(d.ctx, r.ID, FixEdit{Version: "1.4.3", URL: "https://github.com/acme/leftish/releases/tag/v1.4.3"}, alice)
	d.must(err)
	d.must(d.click(func(c Click) error { r, err = d.ReleasePage(d.ctx, id, c); return err }))
	l, err := d.Published()
	d.must(err)
	if l.CVEs != 1 || l.Projects != 1 || l.Fixes != 1 || l.Pages[0].CVE != "CVE-2027-0042" {
		t.Fatalf("%+v", l)
	}
	page, err := os.ReadFile(filepath.Join(d.PublicDir(), "research", r.Publication.Slug+".html"))
	d.must(err)
	if strings.Contains(string(page), "<img src=x") || !strings.Contains(string(page), "CVE-2027-0042") {
		t.Fatal("the page is not escaped or has no CVE")
	}
	for _, f := range []string{"index.html", "cves.json", "badge.json", "badge.svg", "research/" + r.Publication.Slug + ".md", "research/" + r.Publication.Slug + ".post.txt"} {
		b, err := os.ReadFile(filepath.Join(d.PublicDir(), f))
		d.must(err)
		if len(b) == 0 || strings.Contains(string(b), "unproven") {
			t.Fatalf("%s is empty or holds something that was not proven", f)
		}
	}
	_, err = d.Unpublish(d.ctx, r.ID, alice)
	d.must(err)
	if l, _ := d.Published(); len(l.Pages) != 0 {
		t.Fatal("the page is still there")
	}
}

// --- DSK-010 --------------------------------------------------------------------------------

func TestREQ_DSK010_OneScreenHoldsEverythingADecisionNeeds(t *testing.T) {
	d := newDesk(t)
	r := d.research(&engine{})
	d.Opened(d.ctx, r.ID, alice)
	d.clock.add(95 * time.Second)
	v, err := d.View(d.ctx, r.ID)
	d.must(err)
	if v.Report.Evidence.Test == "" || v.Report.Evidence.Output == "" || v.Report.ScopeEntry != ghRepo || v.Report.Patch.Diff == "" || v.Outgoing.Body == "" || len(v.Checks) < 10 || !v.Ready {
		t.Fatalf("something is missing: %+v", v.Checks)
	}
	got := d.read(r.ID)
	if got.Reviewed.Seconds != 95 {
		t.Fatalf("%d seconds", got.Reviewed.Seconds)
	}
	o, err := d.Overview(d.ctx)
	d.must(err)
	if o.MedianReview == nil || *o.MedianReview != 95 || o.Reports[ReportReady] != 1 {
		t.Fatalf("%+v", o)
	}
	// What was read is what is confirmed: an old digest is not taken.
	if _, err := d.MarkReviewed(d.ctx, r.ID, "0000", alice); err == nil {
		t.Fatal("a digest nobody saw was taken")
	}
}

// --- DSK-011 --------------------------------------------------------------------------------

// TestREQ_DSK002_FindingsBeyondTheNumberAreNamed: a run tries only so many
// findings. The others are listed, so nobody takes silence for an all-clear.
func TestREQ_DSK002_FindingsBeyondTheNumberAreNamed(t *testing.T) {
	d := newDesk(t)
	d.repo(ghRepo, map[string]string{"SECURITY.md": "Write to security@acme.test.\n"})
	d.privateReports(true)
	more := func(n int, sev core.Severity) (out []findings.Input) {
		for i := range n {
			out = append(out, findings.Input{Finding: core.Finding{Kind: "code", RuleID: "kestiro.js.path", CWE: "CWE-22", Title: fmt.Sprintf("Path %s %d", sev, i), Severity: sev, Label: core.LabelLikely, Confidence: 0.9,
				Location: core.Location{File: "src/run.js", StartLine: 10 + i}}, Source: "kestiro"})
		}
		return out
	}
	run := func(e *engine, max int) *Copy {
		t.Helper()
		e.d = d
		c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo, MaxProve: max}, alice)
		d.must(err)
		c, err = d.RunResearch(d.ctx, c.ID, e, nil)
		d.must(err)
		return c
	}
	c := run(&engine{extra: more(3, core.SevMedium), unproven: true}, 2)
	if c.Found != 4 || c.Tried != 2 || c.NotTried != 2 || len(c.Held) != 4 {
		t.Fatalf("%+v", c)
	}
	for i, h := range c.Held {
		want := "Not reproduced"
		if i > 1 {
			want = "Not tried: this run tries at most 2, the worst first"
		}
		if !strings.Contains(h.Why, want) || (i == 0) != (h.Severity == core.SevHigh) {
			t.Fatalf("%d: %+v", i, h)
		}
	}
	// It is kept with the run.
	if got, err := d.Copy(d.ctx, c.ID); err != nil || got.NotTried != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	// With a higher number nothing is left, and the list never grows without end.
	if c := run(&engine{extra: more(3, core.SevMedium), unproven: true}, 10); c.NotTried != 0 || c.Tried != 4 {
		t.Fatalf("%+v", c)
	}
	if c := run(&engine{extra: more(300, core.SevMedium), unproven: true}, 1); c.NotTried != 300 || len(c.Held) != 200 {
		t.Fatalf("%d not tried, %d listed", c.NotTried, len(c.Held))
	}
	_, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo, MaxProve: MostProve + 1}, alice)
	if core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("%v", err)
	}
}

func TestREQ_DSK011_OpenSourceReportsCarryATestedFix(t *testing.T) {
	d := newDesk(t)
	r := d.research(&engine{nofix: true})
	v, err := d.View(d.ctx, r.ID)
	d.must(err)
	_, err = d.MarkReviewed(d.ctx, r.ID, v.Digest, alice)
	d.refused(err, "no tested fix")
	p, _ := (&engine{}).Fix(d.ctx, "", "")
	bad := *p
	bad.FailedBefore = false
	_, err = d.SetPatch(d.ctx, r.ID, &bad, alice)
	d.refused(err, "fails before")
	_, err = d.SetPatch(d.ctx, r.ID, p, alice)
	d.must(err)
	d.advisoryAnswer()
	d.read(r.ID)
	r, err = d.send(r.ID)
	d.must(err)
	var body map[string]any
	d.must(json.Unmarshal(d.web.posts()[0].Body, &body))
	if body["start_private_fork"] != true || !strings.Contains(body["description"].(string), "execFile") {
		t.Fatalf("%v", body)
	}
	// The pull request in the private fork is a click of its own.
	fork := "/repos/acme/leftish-ghsa-2222-3333-4444"
	const base = "0123456789abcdef0123456789abcdef01234567"
	d.web.json("GET "+fork, 200, map[string]any{"full_name": "acme/leftish-ghsa-2222-3333-4444", "default_branch": "main"})
	d.web.json("GET "+fork+"/git/commits/"+base, 200, map[string]any{"sha": base, "tree": map[string]any{"sha": strings.Repeat("a", 40)}})
	d.web.json("POST "+fork+"/git/blobs", 201, map[string]any{"sha": strings.Repeat("b", 40)})
	d.web.json("POST "+fork+"/git/trees", 201, map[string]any{"sha": strings.Repeat("c", 40)})
	d.web.json("POST "+fork+"/git/commits", 201, map[string]any{"sha": strings.Repeat("d", 40)})
	d.web.json("POST "+fork+"/git/refs", 201, map[string]any{"ref": "refs/heads/kestiro/ghsa-2222-3333-4444"})
	d.web.json("POST "+fork+"/pulls", 201, map[string]any{"number": 1, "html_url": "https://github.com/acme/leftish-ghsa-2222-3333-4444/pull/1"})
	before := len(d.web.posts())
	_, err = d.ReleaseFix(d.ctx, r.ID, Click{By: alice})
	var nd *approvals.NeedsDevice
	if !errors.As(err, &nd) || len(d.web.posts()) != before {
		t.Fatalf("the fix went out without the click: %v", err)
	}
	approvalstest.Approve(t, d.app, nd.Request.ID, alice)
	r, err = d.ReleaseFix(d.ctx, r.ID, Click{By: alice, ApprovalID: nd.Request.ID})
	d.must(err)
	if r.Offered == nil || r.Offered.Reference != "#1" {
		t.Fatalf("%+v", r.Offered)
	}
}

func TestREQ_DSK006_ACVERequestIsOneClickToo(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	r := d.research(&engine{})
	id := r.ID
	_, err := d.ReleaseCVE(d.ctx, r.ID, false, Click{By: alice})
	d.refused(err, "was not sent")
	d.read(r.ID)
	r, err = d.send(r.ID)
	d.must(err)
	before := len(d.web.posts())
	_, err = d.ReleaseCVE(d.ctx, r.ID, true, Click{By: alice})
	var nd *approvals.NeedsDevice
	if !errors.As(err, &nd) || len(d.web.posts()) != before {
		t.Fatalf("%v", err)
	}
	// A confirmation to send a report is not one to ask for a number.
	_, err = d.ReleaseCVE(d.ctx, r.ID, true, Click{By: alice, ApprovalID: r.Sent.ApprovalID})
	if !errors.Is(err, approvals.ErrDigestMismatch) {
		t.Fatalf("%v", err)
	}
	d.must(d.click(func(c Click) error { r, err = d.ReleaseCVE(d.ctx, id, false, c); return err }))
	b, err := os.ReadFile(r.CVE.File)
	d.must(err)
	j, err := os.ReadFile(strings.TrimSuffix(r.CVE.File, ".md") + ".json")
	d.must(err)
	if !strings.Contains(string(b), "cveform.mitre.org") || !json.Valid(j) || !strings.Contains(string(j), `"dataVersion": "5.1"`) {
		t.Fatalf("%s", b)
	}
	r.CVE = nil
	d.must(d.saveReport(d.ctx, r))
	d.web.json("POST /repos/acme/leftish/security-advisories/GHSA-2222-3333-4444/cve", 202, `{}`)
	d.must(d.click(func(c Click) error { r, err = d.ReleaseCVE(d.ctx, id, true, c); return err }))
	if r.CVE.Via != "github" || len(d.web.posts()) != before+1 {
		t.Fatalf("%+v", r.CVE)
	}
}

// --- duplicates, the switch, security.txt -----------------------------------------------------

type advisories []ti.Advisory

func (a advisories) ForPackage(context.Context, string, string) ([]ti.Advisory, error) { return a, nil }

func TestREQ_DSK004_KnownFlawsNeedAReason(t *testing.T) {
	d := newDesk(t, func(o *Options) {
		o.Advisories = advisories{{ID: "GHSA-9999-9999-9999", Summary: "Command injection in leftish listing helper", Details: "The file src/run.js passes the name to a shell command.", CWEs: []string{"CWE-78"}}}
	})
	r := d.research(&engine{})
	if r.Duplicate.Score < DuplicateStop || r.Duplicate.Matches[0].Ref != "GHSA-9999-9999-9999" {
		t.Fatalf("%+v", r.Duplicate)
	}
	v, err := d.View(d.ctx, r.ID)
	d.must(err)
	_, err = d.MarkReviewed(d.ctx, r.ID, v.Digest, alice)
	d.refused(err, "looks like GHSA-9999-9999-9999")
	_, err = d.OverrideDuplicate(d.ctx, r.ID, "The advisory is about another function that was fixed in 1.2", alice)
	d.must(err)
	d.read(r.ID)
	// The same project again: the first report is the duplicate.
	d2 := d.research(&engine{line: 3})
	if d2.Duplicate.Score != 1 || d2.Duplicate.Matches[0].Source != "Your own reports" {
		t.Fatalf("%+v", d2.Duplicate)
	}
}

func TestREQ_DSK001_OffUntilAPersonTurnsItOn(t *testing.T) {
	d := newDesk(t)
	r := d.research(&engine{})
	d.read(r.ID)
	d.must(d.SetOn(d.ctx, false, alice))
	_, err := d.ReleaseReport(d.ctx, r.ID, Click{By: alice})
	d.refused(err, "off")
	_, err = d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
	d.refused(err, "off")
	d.must(d.SetOn(d.ctx, true, alice))
	d.stop("a person pressed it")
	_, err = d.ReleaseReport(d.ctx, r.ID, Click{By: alice})
	d.refused(err, "Stop agents is on")
	n := d.web.count()
	d.must(d.Tick(d.ctx))
	if d.web.count() != n {
		t.Fatal("something was read although Stop agents is on")
	}
	d.Refused(d.ctx, "an agent", "POST /v1/disclosure", "no person")
	if d.heard("refused") != 1 {
		t.Fatal("a refused attempt gives no alert")
	}
}

func TestREQ_DSK006_ASecurityTxtNamesTheContact(t *testing.T) {
	st, err := parseSecurityTxt("# hello\nContact: mailto:security@acme.example\nContact: https://acme.example/report\nPolicy: https://acme.example/policy\nExpires: 2027-06-01T00:00:00Z\n")
	if err != nil || len(st.Contacts) != 2 || st.Contacts[0].Value != "security@acme.example" || st.Policy == "" || st.Expires.IsZero() {
		t.Fatalf("%+v %v", st, err)
	}
	for _, bad := range []string{"", "Contact: javascript:alert(1)", "Contact: mailto:a@b.c\r\nBcc: x@y.z?"} {
		if st, err := parseSecurityTxt(bad); err == nil && len(st.Contacts) != 1 {
			t.Fatalf("%q was taken: %+v", bad, st)
		}
	}
	d := newDesk(t)
	d.hosts["inside.example"] = []string{"192.168.1.10"}
	_, err = d.ImportSecurityTxt(d.ctx, "inside.example", alice)
	if err == nil {
		t.Fatal("a page inside the network was read")
	}
}

func TestREQ_DSK003_ResearchNeedsAnOpenSourceLicence(t *testing.T) {
	d := newDesk(t)
	d.repo(ghRepo, map[string]string{"LICENSE": "", "package.json": `{"name":"x","private":true}`})
	d.privateReports(true)
	c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
	d.must(err)
	e := &engine{d: d}
	c, err = d.RunResearch(d.ctx, c.ID, e, nil)
	d.refused(err, "no open-source licence")
	if e.scans != 0 {
		t.Fatal("it was scanned")
	}
	if _, err := os.Stat(d.copyDir(c.ID)); !os.IsNotExist(err) {
		t.Fatal("the code was kept")
	}
}

func TestREQ_DSK005_StopAgentsEndsResearchInUnderASecond(t *testing.T) {
	d := newDesk(t)
	d.repo(ghRepo, nil)
	d.privateReports(true)
	c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
	d.must(err)
	at := make(chan struct{}, 8)
	done := make(chan error, 1)
	go func() {
		_, err := d.RunResearch(d.ctx, c.ID, &engine{d: d, hang: true}, func(c Copy) {
			if c.State == CopyScanning {
				at <- struct{}{}
			}
		})
		done <- err
	}()
	<-at
	start := time.Now()
	d.stop("test")
	err = <-done
	if took := time.Since(start); took > time.Second {
		t.Fatalf("it took %s", took)
	}
	d.refused(err, "Stop agents")
}

func TestPlatformErrorsHoldNoToken(t *testing.T) {
	d := newDesk(t)
	d.keys["disclose-hackerone"] = "me:very-secret-token-value"
	d.web.json("GET /v1/hackers/programs/acme", http.StatusUnauthorized, `{"errors":[{"title":"Unauthorized"}]}`)
	_, err := d.ImportFromPlatform(d.ctx, HackerOne, "acme", alice)
	if err == nil || strings.Contains(err.Error(), "very-secret") || !strings.Contains(err.Error(), "Connect it again") {
		t.Fatalf("%v", err)
	}
	d.web.Close()
	_, err = d.ImportFromPlatform(d.ctx, HackerOne, "acme", alice)
	if err == nil || strings.Contains(err.Error(), "very-secret") {
		t.Fatalf("%v", err)
	}
}

func TestScopeEntries(t *testing.T) {
	for _, c := range []struct {
		entry, host string
		want        bool
	}{{"*.a.example", "x.a.example", true}, {"*.a.example", "a.example", false}, {"*.example", "a.example", false}, {"a.example", "a.example", true}, {"a.example", "x.a.example", false}, {"*.a.example", "xa.example", false}, {"a.*.example", "a.b.example", false}} {
		if got := hostCovers(c.entry, c.host); got != c.want {
			t.Errorf("%s covers %s: %t", c.entry, c.host, got)
		}
	}
	for _, c := range []struct {
		entry, path string
		want        bool
	}{{"/app", "/app/x", true}, {"/app", "/apple", false}, {"/app", "/app/../admin", false}, {"/app", "/app/%2e%2e/admin", false}, {"", "/x", true}, {"/app", "/App/x", false}} {
		if !pathCovers("/app", "/APP/x", true) {
			t.Fatal("an exclusion must not depend on capitals")
		}
		if got := pathCovers(c.entry, c.path, false); got != c.want {
			t.Errorf("%s covers %s: %t", c.entry, c.path, got)
		}
	}
	if k, ok := repoKey("git@github.com:Acme/Leftish.git"); !ok || k != "github.com/acme/leftish" {
		t.Fatal(k)
	}
}

// Programmes write exclusions the way people talk. Whatever names an address
// there is kept away from, also when it is not a plain entry.
func TestREQ_DSK003_ExclusionsInAnyFormAreKept(t *testing.T) {
	for _, c := range []struct {
		out, target string
		blocked     bool
	}{
		{"dev-*.acme.example", "https://dev-7.acme.example/", true},
		{"dev-*.acme.example", "https://shop.acme.example/", false},
		{"*.dev.*.acme.example", "https://a.dev.eu.acme.example/", true},
		{"*staging*.acme.example", "https://old-staging2.acme.example/x", true},
		{"staging.acme.example (internal use)", "https://staging.acme.example/", true},
		{"blog.acme.example, forum.acme.example and *.press.acme.example", "https://forum.acme.example/", true},
		{"blog.acme.example, forum.acme.example and *.press.acme.example", "https://eu.press.acme.example/", true},
		{"blog.acme.example, forum.acme.example and *.press.acme.example", "https://shop.acme.example/", false},
		{"https://shop.acme.example/admin*", "https://shop.acme.example/administrator", true},
		{"https://shop.acme.example/*/billing", "https://shop.acme.example/eu/billing/1", true},
		{"https://shop.acme.example/*/billing", "https://shop.acme.example/cart", false},
		{"Everything on `pay.acme.example:8443`.", "https://pay.acme.example:8443/", true},
		{"Everything on `pay.acme.example:8443`.", "https://pay.acme.example/", false},
		{"Third-party services, e.g. our help desk", "https://shop.acme.example/", false},
		{"SHOP.acme.example.", "https://shop.acme.example/", true},
	} {
		for _, kind := range []string{"", "other", "url", "wildcard"} {
			p := &Program{Platform: Vendor, Handle: "acme", Scope: []ScopeItem{{Value: "*.acme.example", InScope: true}, {Value: "https://pay.acme.example:8443", InScope: true}, {Kind: kind, Value: c.out}}}
			if err := p.clean(); err != nil {
				t.Fatal(err)
			}
			tg, err := assets.ParseTarget(c.target)
			if err != nil {
				t.Fatal(err)
			}
			if m, why := p.match(tg); (m == nil) != c.blocked {
				t.Errorf("%q (%s) and %s: match %v, %s", c.out, kind, c.target, m, why)
			}
		}
	}
	// The other way round nothing is guessed: such an entry allows nothing.
	for _, in := range []string{"dev-*.acme.example", "staging.acme.example (internal use)", "blog.acme.example, forum.acme.example"} {
		p := &Program{Platform: Vendor, Handle: "acme", Scope: []ScopeItem{{Value: in, InScope: true}}}
		if err := p.clean(); err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"dev-7.acme.example", "staging.acme.example", "blog.acme.example"} {
			tg, _ := assets.ParseTarget(host)
			if m, _ := p.match(tg); m != nil {
				t.Errorf("%q allows %s", in, host)
			}
		}
	}
	p := &Program{Scope: []ScopeItem{{Value: "198.51.100.10-198.51.100.20"}, {Value: "203.0.113.5 - 9 (printers)"}, {Value: "our network 192.0.2.0/28"}}}
	for ip, blocked := range map[string]bool{"198.51.100.10": true, "198.51.100.15": true, "198.51.100.21": false, "203.0.113.9": true, "203.0.113.10": false, "192.0.2.14": true, "192.0.2.16": false} {
		if got := p.excludedIP(net.ParseIP(ip)); (got != "") != blocked {
			t.Errorf("%s: %q", ip, got)
		}
	}
}

func TestREQ_DSK009_TheReaderHearsANo(t *testing.T) {
	for _, text := range []string{
		"We will close any AI-generated reports.", "Reports produced by LLMs will not be accepted.", "We reject AI generated submissions.", "AI slop will get you banned.",
		"Please do not send us findings from ChatGPT or other language models.", "Submissions written by a large language model are closed without an answer.", "No LLM reports.",
		"Vulnerability reports created with generative AI are ignored.",
	} {
		r := Rules{Policy: "We like good reports.\n" + text}
		readRules(&r)
		if r.AIReports.Answer != No || !strings.Contains(text, strings.TrimSuffix(r.AIReports.Quote, ".")) {
			t.Errorf("%q: %+v", text, r.AIReports)
		}
	}
	for _, text := range []string{
		"Please avoid automated tools.", "Refrain from using automatic scanners.", "Vulnerability scanners are prohibited.", "Manual testing only.", "Automated scanning will get your address blocked.",
		"Automated tests are disallowed.", "Do not run scanners against our systems.",
	} {
		r := Rules{Policy: text}
		readRules(&r)
		if r.Automation.Answer != No {
			t.Errorf("%q: %+v", text, r.Automation)
		}
	}
	for _, text := range []string{"Our product uses AI to sort mail. Report flaws in it to us.", "Say if you used AI tools for your report.", "Automated testing is fine below 5 requests a second.", "We run automated tests on every change."} {
		r := Rules{Policy: text}
		readRules(&r)
		if r.AIReports.Answer == No || r.Automation.Answer == No {
			t.Errorf("%q was read as a no: %+v", text, r)
		}
	}
}

// What the maintainers wrote in the repository counts, whichever programme
// the research was started for.
func TestREQ_DSK009_TheRepositorysOwnPolicyCounts(t *testing.T) {
	d := newDesk(t)
	d.repo(ghRepo, map[string]string{"SECURITY.md": "# Security\n\nWe will close any AI-generated reports.\n"})
	d.privateReports(true)
	p, err := d.AddProgram(d.ctx, Program{Platform: Vendor, Handle: "acme", Name: "Acme", Scope: []ScopeItem{{Value: ghRepo, InScope: true}}}, alice)
	d.must(err)
	c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo, ProgramID: p.ID}, alice)
	d.must(err)
	e := &engine{d: d}
	c, _ = d.RunResearch(d.ctx, c.ID, e, nil)
	if e.scans != 0 || len(c.Reports) != 0 || !strings.Contains(c.Note, "AI-generated") {
		t.Fatalf("%d scans, %+v", e.scans, c)
	}
}

// A programme that Kestiro cannot read itself is compared by a person, once a
// day at most.
func TestREQ_GAP048_AWrittenDownProgrammeIsComparedByAPerson(t *testing.T) {
	d := newDesk(t)
	p, err := d.AddProgram(d.ctx, Program{Platform: Vendor, Handle: "acme", Name: "Acme", Scope: []ScopeItem{{Value: "shop.acme.example", InScope: true}}}, alice)
	d.must(err)
	d.clock.add(25 * time.Hour)
	if _, err := d.Sync(d.ctx, p.ID, alice); err == nil {
		t.Fatal("a written down programme was read over the network")
	}
	p, err = d.Recheck(d.ctx, p.ID, alice)
	d.must(err)
	if !p.SyncedAt.Equal(d.clock.now()) {
		t.Fatalf("%v", p.SyncedAt)
	}
	_, err = d.Recheck(d.ctx, p.ID, " ")
	d.refused(err, "a person")
}

// Research on the same version again completes a draft that waits for a fix
// and never reports the same flaw twice.
func TestREQ_DSK011_ResearchAgainAddsTheMissingFix(t *testing.T) {
	d := newDesk(t)
	first := d.research(&engine{nofix: true})
	if first.Patch.tested() {
		t.Fatal("there is a fix already")
	}
	again := d.research(&engine{})
	if again.ID != first.ID || !again.Patch.tested() || again.PatchNote != "" || !strings.Contains(again.Draft.Fix, "execFile") {
		t.Fatalf("%s then %s: %+v", first.ID, again.ID, again.Patch)
	}
	run := func(want string) {
		t.Helper()
		c, err := d.StartResearch(d.ctx, ResearchRequest{Repo: ghRepo}, alice)
		d.must(err)
		c, err = d.RunResearch(d.ctx, c.ID, &engine{d: d}, nil)
		d.must(err)
		if len(c.Reports) != 0 || len(c.Held) != 1 || !strings.Contains(c.Held[0].Why, want) || !strings.Contains(c.Held[0].Why, first.ID) {
			t.Fatalf("want %q: %+v", want, c)
		}
	}
	run("a draft about it already")
	_, err := d.Drop(d.ctx, first.ID, "Not worth it", alice)
	d.must(err)
	run("put the report about it away")
	_, err = d.Restore(d.ctx, first.ID, alice)
	d.must(err)
	d.advisoryAnswer()
	d.read(first.ID)
	_, err = d.send(first.ID)
	d.must(err)
	run("reported already")
	rs, err := d.Reports(d.ctx, ReportFilter{})
	d.must(err)
	if len(rs) != 1 {
		t.Fatalf("%d reports about one flaw", len(rs))
	}
}

// Any word from the vendor is a first reply, and its day never moves.
func TestREQ_DSK006_TheFirstReplyIsKept(t *testing.T) {
	d := newDesk(t)
	r := d.research(&engine{})
	d.advisoryAnswer()
	d.read(r.ID)
	_, err := d.send(r.ID)
	d.must(err)
	d.clock.add(48 * time.Hour)
	if _, err := d.RecordOutcome(d.ctx, r.ID, OutcomeEdit{}, alice); err == nil {
		t.Fatal("an empty answer was written down")
	}
	r, err = d.RecordOutcome(d.ctx, r.ID, OutcomeEdit{Note: "Thanks, we are looking into it"}, alice)
	d.must(err)
	at := d.clock.now()
	if r.Clock.RepliedAt == nil || !r.Clock.RepliedAt.Equal(at) || r.Outcome != "" || r.State != ReportSent {
		t.Fatalf("%+v", r)
	}
	d.web.json("GET /repos/acme/leftish/security-advisories/GHSA-2222-3333-4444", 200, map[string]any{"ghsa_id": "GHSA-2222-3333-4444", "state": "draft"})
	d.clock.add(24 * time.Hour)
	r, err = d.ReadAnswer(d.ctx, r.ID, alice)
	d.must(err)
	if r.Outcome != OutcomeAccepted || !r.Clock.RepliedAt.Equal(at) {
		t.Fatalf("%s, first reply %v", r.Outcome, r.Clock.RepliedAt)
	}
}

func TestREQ_DSK008_AMarkdownPageHoldsNoHTML(t *testing.T) {
	in := "The name <img src=x onerror=alert(1)> goes in.\n\n```diff\n-a <b>\n+a\n```\n`x\ny` <script>1</script>\n~~~\n``` <i>\n"
	out := mdText(in)
	for _, bad := range []string{"<img", "<script"} {
		if strings.Contains(out, bad) {
			t.Errorf("%s is left in %q", bad, out)
		}
	}
	if !strings.Contains(out, "-a <b>") || !strings.HasSuffix(out, "\n~~~") {
		t.Errorf("%q", out)
	}
	if v := mdText("```a`b\n<script>"); strings.Contains(v, "<script>") {
		t.Errorf("a line that opens no code hides HTML: %q", v)
	}
}

// A yes without the programme's own words is not a yes.
func TestREQ_GAP048_AYesNeedsTheSentence(t *testing.T) {
	d := newDesk(t)
	p, err := d.AddProgram(d.ctx, Program{Platform: Vendor, Handle: "acme", Name: "Acme", Rules: Rules{Automation: Rule{Answer: Yes}, AIReports: Rule{Answer: Yes, Quote: "ok"}, SafeHarbour: HarbourFull}, Scope: []ScopeItem{{Value: "shop.acme.example", InScope: true}}}, alice)
	d.must(err)
	if p.Rules.Automation.Answer != Unknown || p.Rules.AIReports.Answer != Unknown || p.Rules.SafeHarbour != HarbourUnknown {
		t.Fatalf("%+v", p.Rules)
	}
}

func TestPolicyReader(t *testing.T) {
	for text, want := range map[string]Answer{
		"Automated scanning is not allowed.":                                    No,
		"Do not use automated tools against our site.":                          No,
		"No automated scanners.":                                                No,
		"Automated testing is welcome if you stay below 5 requests per second.": Unknown,
		"":                          Unknown,
		"We love security research": Unknown,
	} {
		r := Rules{Policy: text}
		readRules(&r)
		if r.Automation.Answer.orUnknown() != want {
			t.Errorf("%q: %s", text, r.Automation.Answer)
		}
	}
}

func TestREQ_GAP048_EveryRequestOfATestStaysInTheScope(t *testing.T) {
	d := newDesk(t)
	p, err := d.AddProgram(d.ctx, Program{Platform: Vendor, Handle: "acme", Name: "Acme", Scope: []ScopeItem{{Value: "shop.acme.example", InScope: true}, {Value: "https://shop.acme.example/admin", InScope: false}}}, alice)
	d.must(err)
	var asked []string
	rt := (&Permission{Program: p, UserAgent: "Kestiro test", Headers: map[string]string{"X-Researcher": "me"}}).Transport(roundTrip(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.Path+" "+r.Header.Get("User-Agent")+" "+r.Header.Get("X-Researcher"))
		w := httptest.NewRecorder()
		if r.URL.Path == "/go" {
			w.Header().Set("Location", "/admin/users")
			w.WriteHeader(302)
		}
		return w.Result(), nil
	}))
	c := &http.Client{Transport: rt}
	for path, ok := range map[string]bool{"/cart": true, "/admin": false, "/admin/x": false, "/ADMIN/x": false, "/a/../admin": false, "/%61dmin": false, "/administrator": true, "/go": false} {
		res, err := c.Get("https://shop.acme.example" + path)
		if err == nil {
			res.Body.Close()
		}
		if (err == nil) != ok {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, a := range asked {
		if strings.HasPrefix(strings.ToLower(a), "/admin/") || !strings.HasSuffix(a, " Kestiro test me") {
			t.Errorf("sent: %s", a)
		}
	}
	if _, err := c.Get("https://other.example/"); err == nil {
		t.Error("another host was asked")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
