// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
	"github.com/codefreex/kestiro/pkg/desk/desktest"
)

// deskEnv is a console whose Disclosure pages work against servers on this
// computer. Every answer is checked against the contract.
type deskEnv struct {
	*testEnv
	lab    *desktest.Lab
	spec   *openAPI
	ops    map[string]apiOp // "GET /disclosure/..." as in the contract
	walked map[string]bool
}

func newDeskEnv(t *testing.T, opts ...func(*Options)) *deskEnv {
	t.Helper()
	d := &deskEnv{ops: map[string]apiOp{}, walked: map[string]bool{}, spec: loadMergedOpenAPI(t)}
	wire := func(o *Options) {
		d.lab = desktest.New(t, approvals.New(o.DB, approvals.Options{}), nil)
		o.Disclosure = &Disclosure{Service: d.lab.Service, Engine: func(*float64) desk.Engine { return d.lab.Engine }, Live: d.lab.Live,
			MailChannels: func(context.Context) ([]DisclosureMailChannel, error) {
				return []DisclosureMailChannel{{ID: "nch_mail", Name: "Work mail"}}, nil
			}}
	}
	d.testEnv = newTestEnv(t, append([]func(*Options){wire}, opts...)...)
	for _, op := range d.spec.ops() {
		if strings.HasPrefix(op.Path, "/disclosure") {
			d.ops[op.Method+" "+op.Path] = op
		}
	}
	return d
}

func fill(path string, id string) string {
	i, j := strings.Index(path, "{"), strings.Index(path, "}")
	if i < 0 {
		return path
	}
	return path[:i] + id + path[j+1:]
}

// call sends one operation of the contract and checks the answer against it.
func (d *deskEnv) call(op, id string, body map[string]any, into any) resp {
	d.t.Helper()
	return d.check(op, id, body, into, d.send)
}

// confirmed does the same for an operation that needs the person's device.
func (d *deskEnv) confirmed(op, id string, body map[string]any, into any) resp {
	d.t.Helper()
	if body == nil {
		body = map[string]any{}
	}
	return d.check(op, id, body, into, func(m, p string, b any) resp { return d.sendConfirmed(m, p, b.(map[string]any)) })
}

func (d *deskEnv) check(op, id string, body map[string]any, into any, send func(string, string, any) resp) resp {
	d.t.Helper()
	path, query, _ := strings.Cut(op, "?")
	o, ok := d.ops[path]
	if !ok {
		d.t.Fatalf("%s is not in the contract", path)
	}
	url := "/api/v1" + fill(o.Path, id)
	if query != "" {
		url += "?" + query
	}
	var b any
	if body != nil {
		b = body
	}
	r := send(o.Method, url, b)
	if r.StatusCode < 200 || r.StatusCode > 299 {
		d.t.Fatalf("%s: %d %s", op, r.StatusCode, r.body)
	}
	doc, ok := d.spec.response(o, r.StatusCode)
	if !ok || o.Op["x-kestiro-status"] != "implemented" {
		d.t.Fatalf("%s: %d is not in the contract", op, r.StatusCode)
	}
	if schema := d.spec.schemaFor(doc, r.Header.Get("Content-Type")); schema != nil {
		var v any
		if err := json.Unmarshal(r.body, &v); err != nil {
			d.t.Fatalf("%s: %v", op, err)
		}
		for _, m := range d.spec.validate(schema, v, "body") {
			d.t.Errorf("%s: %s", op, m)
		}
	} else if r.StatusCode != http.StatusNoContent {
		d.t.Errorf("%s: %d has no schema", op, r.StatusCode)
	}
	d.walked[path] = true
	if into != nil {
		r.json(d.t, into)
	}
	return r
}

// refusal sends a request that must be refused with this problem code.
func (d *deskEnv) refusal(method, path string, body any, code, want string) Problem {
	d.t.Helper()
	r := d.send(method, "/api/v1/disclosure"+path, body)
	p := problemOf(d.t, r)
	if p.Code != code || !strings.Contains(p.Detail, want) {
		d.t.Fatalf("%s %s: %s %q, want %s about %q", method, path, p.Code, p.Detail, code, want)
	}
	return p
}

func (d *deskEnv) ended(id string) desk.Copy {
	d.t.Helper()
	for range 400 {
		var page Page[desk.Copy]
		d.call("GET /disclosure/research", "", nil, &page)
		for _, c := range page.Items {
			if c.ID == id && (c.State == desk.CopyDone || c.State == desk.CopyStopped || c.State == desk.CopyFailed || c.State == desk.CopyForbidden) {
				return c
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	d.t.Fatal("the research did not end")
	return desk.Copy{}
}

// report runs research and returns the id of the report it drafts.
func (d *deskEnv) report(programme string) string {
	d.t.Helper()
	var c desk.Copy
	d.call("POST /disclosure/research", "", map[string]any{"repo": desktest.Repo, "program_id": programme}, &c)
	c = d.ended(c.ID)
	if len(c.Reports) != 1 {
		d.t.Fatalf("%s %s: %+v", c.State, c.Note, c.Held)
	}
	d.call("DELETE /disclosure/research/{copy_id}", c.ID, nil, nil)
	return c.Reports[0]
}

func (d *deskEnv) markRead(id string) desk.View {
	d.t.Helper()
	var v desk.View
	d.call("GET /disclosure/reports/{report_id}?open=true", id, nil, &v)
	d.call("POST /disclosure/reports/{report_id}/read", id, map[string]any{"digest": v.Digest}, &v)
	if !v.CanSend || v.Report.ApprovalID == "" {
		d.t.Fatalf("%+v", v.Checks)
	}
	return v
}

// TestDisclosure_ContractWalk goes the whole way from an empty list to a
// public page and calls every operation of desk.openapi.yaml.
func TestDisclosure_ContractWalk(t *testing.T) {
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	d := newDeskEnv(t)
	var o DisclosureOverview
	d.call("GET /disclosure", "", nil, &o)
	if o.On {
		t.Fatal("it is on after installation")
	}
	d.refusal("POST", "/research", map[string]any{"repo": desktest.Repo}, "conflict", "Turn it on")
	d.call("POST /disclosure/on", "", nil, nil)
	d.call("POST /disclosure/off", "", nil, nil)
	d.call("POST /disclosure/on", "", nil, &o)
	if !o.On || len(o.Platforms) != 9 {
		t.Fatalf("%+v", o)
	}
	d.call("PUT /disclosure/mail", "", map[string]any{"channel_id": "nch_mail"}, &o)
	if o.MailChannel != "nch_mail" || len(o.MailChannels) != 1 {
		t.Fatalf("%+v", o)
	}
	d.refusal("PUT", "/mail", map[string]any{"channel_id": "nch_other"}, "invalid", "")
	d.call("PUT /disclosure/mail", "", map[string]any{"channel_id": ""}, nil)
	var pause desk.Pause
	d.call("POST /disclosure/pauses", "", map[string]any{"platform": "huntr", "reason": "Holiday"}, &pause)
	d.call("POST /disclosure/pauses/{pause_id}/lift", pause.ID, map[string]any{"reason": "Back"}, nil)
	d.call("PUT /disclosure/platforms/{platform}/limit", "huntr", map[string]any{"limit": 1}, nil)
	d.refusal("PUT", "/platforms/huntr/limit", map[string]any{"limit": 50}, "conflict", "")
	d.call("PUT /disclosure/platforms/{platform}/key", "intigriti", map[string]any{"key": "a-key-for-the-local-server"}, nil)
	d.refusal("PUT", "/platforms/hackerone/key", map[string]any{"key": "no-identifier"}, "invalid", "")

	// A programme, its rules, its permission.
	d.lab.HackerOne()
	var p desk.Program
	d.call("POST /disclosure/programmes", "", map[string]any{"from": "platform", "platform": "hackerone", "handle": "acme"}, &p)
	d.call("GET /disclosure/programmes", "", nil, nil)
	d.call("GET /disclosure/programmes/{programme_id}", p.ID, nil, nil)
	target := map[string]any{"target": "https://shop.acme.example/"}
	var a desk.ScopeAnswer
	d.call("POST /disclosure/programmes/{programme_id}/check", p.ID, target, &a)
	if a.Allowed || !strings.Contains(a.Why, "Unknown counts as no") {
		t.Fatalf("%+v", a)
	}
	rules := map[string]any{"automation": map[string]any{"answer": "yes", "quote": "Automated scanning with a declared user agent is welcome."}, "safe_harbour": "full", "safe_harbour_quote": "we will not pursue legal action for good faith research"}
	d.call("PUT /disclosure/programmes/{programme_id}/rules", p.ID, rules, nil)
	allow := map[string]any{"quote": "Automated scanning with a declared user agent is welcome.", "safe_harbour": "we will not pursue legal action for good faith research", "days": 30}
	d.confirmed("POST /disclosure/programmes/{programme_id}/allow", p.ID, allow, &p)
	d.call("POST /disclosure/programmes/{programme_id}/check", p.ID, target, &a)
	if !a.Allowed || p.Authorization == nil {
		t.Fatalf("%+v", a)
	}
	d.lab.HackerOne(`{"id":"103","attributes":{"asset_type":"URL","asset_identifier":"new.acme.example","eligible_for_submission":true}}`)
	d.call("POST /disclosure/programmes/{programme_id}/sync", p.ID, nil, &p)
	if p.Change == nil || len(p.Change.Added) != 1 {
		t.Fatalf("%+v", p.Change)
	}
	d.refusal("POST", "/tests", map[string]any{"programme_id": p.ID, "target": "https://shop.acme.example/"}, "conflict", "changed")
	d.call("POST /disclosure/programmes/{programme_id}/accept-change", p.ID, nil, nil)
	d.confirmed("POST /disclosure/programmes/{programme_id}/allow", p.ID, allow, nil)

	// A live test inside the permission; its proof plays step by step.
	var c desk.Copy
	d.call("POST /disclosure/tests", "", map[string]any{"programme_id": p.ID, "target": "https://shop.acme.example/"}, &c)
	if c = d.ended(c.ID); c.State != desk.CopyDone || len(c.Reports) != 1 {
		t.Fatalf("%s %s %+v", c.State, c.Note, c.Held)
	}
	var proof PentestProof
	d.call("GET /disclosure/reports/{report_id}/proof", c.Reports[0], nil, &proof)
	if proof.Proof != "valid" || proof.Label != core.LabelVerified || len(proof.Steps) != 2 || proof.Steps[1].Status != 200 {
		t.Fatalf("%+v", proof)
	}
	var live desk.View
	d.call("GET /disclosure/reports/{report_id}", c.Reports[0], nil, &live)
	for _, want := range []string{"GET https://shop.acme.example/search?q=kestiro<svg", "status 200", "<p>kestiro<svg</p>"} {
		if !strings.Contains(live.Report.Draft.Steps, want) || !strings.Contains(live.Outgoing.Body, want) {
			t.Fatalf("the steps leave out %q: %s", want, live.Report.Draft.Steps)
		}
	}
	d.call("POST /disclosure/programmes/{programme_id}/revoke", p.ID, nil, nil)
	d.refusal("POST", "/tests", map[string]any{"programme_id": p.ID, "target": "https://shop.acme.example/"}, "conflict", "Nobody has confirmed")

	// Research that hangs, stopped by a person.
	d.lab.Engine.Hang = true
	d.call("POST /disclosure/research", "", map[string]any{"repo": desktest.Repo}, &c)
	time.Sleep(300 * time.Millisecond)
	d.call("POST /disclosure/research/{copy_id}/stop", c.ID, nil, nil)
	if c = d.ended(c.ID); c.State != desk.CopyStopped {
		t.Fatalf("%s %s", c.State, c.Note)
	}
	d.lab.Engine.Hang = false

	// A report to the maintainers, from the draft to the public page.
	id := d.report("")
	d.call("GET /disclosure/reports/{report_id}/proof", id, nil, &proof)
	if proof.Proof != "valid" || len(proof.Steps) != 3 || !strings.Contains(proof.Steps[1].ResponseExcerpt, "KESTIRO-PROOF-1") {
		t.Fatalf("%+v", proof)
	}
	var v desk.View
	d.call("PATCH /disclosure/reports/{report_id}", id, map[string]any{"title": "Command injection in leftish through the name"}, &v)
	d.call("POST /disclosure/reports/{report_id}/duplicate-check", id, nil, nil)
	d.call("POST /disclosure/reports/{report_id}/not-duplicate", id, map[string]any{"reason": "Nobody reported this function before."}, nil)
	d.call("POST /disclosure/reports/{report_id}/drop", id, map[string]any{"reason": "Not now"}, nil)
	d.call("POST /disclosure/reports/{report_id}/restore", id, nil, nil)
	d.markRead(id)
	d.confirmed("POST /disclosure/reports/{report_id}/submit", id, nil, &v)
	if v.Report.State != desk.ReportSent || v.Report.Sent.Reference != "GHSA-2222-3333-4444" || len(d.lab.Sent()) != 1 {
		t.Fatalf("%s %v", v.Report.State, d.lab.Sent())
	}
	if strings.Contains(string(d.get("/api/v1/disclosure/reports/"+id).body), `"content"`) {
		t.Fatal("the page gets the contents of the files")
	}
	d.confirmed("POST /disclosure/reports/{report_id}/offer-fix", id, nil, &v)
	if v.Report.Offered == nil {
		t.Fatal("no pull request")
	}
	d.confirmed("POST /disclosure/reports/{report_id}/cve", id, nil, nil)
	d.call("POST /disclosure/reports/{report_id}/answer", id, nil, nil)
	d.call("POST /disclosure/reports/{report_id}/extend", id, map[string]any{"until": time.Now().UTC().AddDate(0, 0, 100), "reason": "They asked for ten more days"}, nil)
	d.call("GET /disclosure/reports/{report_id}/preview", id, nil, nil)
	d.refusal("POST", "/reports/"+id+"/publish", nil, "conflict", "no fix yet")
	d.refusal("POST", "/reports/"+id+"/outcome", map[string]any{}, "invalid", "what they answered")
	d.call("POST /disclosure/reports/{report_id}/outcome", id, map[string]any{"note": "They are looking into it"}, &v)
	if v.Report.Clock.RepliedAt == nil || v.Report.Outcome != "" {
		t.Fatalf("%+v", v.Report.Clock)
	}
	d.call("POST /disclosure/reports/{report_id}/outcome", id, map[string]any{"outcome": "accepted", "cve": "CVE-2027-0007"}, nil)
	d.call("POST /disclosure/reports/{report_id}/fixed", id, map[string]any{"version": "1.4.3", "at": time.Now().UTC().Add(-time.Minute)}, &v)
	if !v.Publish.Allowed {
		t.Fatalf("%+v", v.Publish)
	}
	d.confirmed("POST /disclosure/reports/{report_id}/publish", id, nil, nil)
	var l desk.Ledger
	d.call("GET /disclosure/pages", "", nil, &l)
	if len(l.Pages) != 1 || l.CVEs != 1 {
		t.Fatalf("%+v", l)
	}
	d.call("DELETE /disclosure/reports/{report_id}/publish", id, nil, nil)

	// A platform without an interface: Kestiro prepares, the person submits.
	var form desk.Program
	d.call("POST /disclosure/programmes", "", map[string]any{"from": "file", "platform": "bugcrowd", "handle": "acme",
		"file": "handle: acme\nname: Acme\nin_scope: [\"https://github.com/acme/leftish\"]\nsubmit_url: https://bugcrowd.com/acme/submit\n"}, &form)
	d.call("PUT /disclosure/programmes/{programme_id}/rules", form.ID, map[string]any{"automation": map[string]any{"answer": "yes", "quote": "You may use automated tools."}, "safe_harbour": "full", "safe_harbour_quote": "We will not take legal action."}, nil)
	id = d.report(form.ID)
	d.markRead(id)
	d.confirmed("POST /disclosure/reports/{report_id}/submit", id, nil, &v)
	if v.Report.State != desk.ReportHanded {
		t.Fatalf("%s", v.Report.State)
	}
	d.call("POST /disclosure/reports/{report_id}/not-submitted", id, nil, nil)
	d.markRead(id)
	d.confirmed("POST /disclosure/reports/{report_id}/submit", id, nil, nil)
	d.call("POST /disclosure/reports/{report_id}/submitted", id, map[string]any{"reference": "a1b2c3"}, nil)
	d.call("GET /disclosure/reports?state=sent&platform=bugcrowd", "", nil, nil)

	var empty desk.Program
	d.call("POST /disclosure/programmes", "", map[string]any{"from": "manual", "platform": "vendor", "name": "Example Corp.", "email": "security@corp.example",
		"in_scope": []string{"https://shop.corp.example", desktest.Repo}, "out_of_scope": []string{"dev-*.corp.example"}}, &empty)
	if empty.Handle != "example-corp" || len(empty.Scope) != 3 || !empty.Scope[0].InScope || empty.Scope[2].InScope {
		t.Fatalf("%+v", empty)
	}
	// Kestiro cannot read it itself, so a person compares it and says so.
	d.refusal("POST", "/programmes/"+empty.ID+"/sync", nil, "invalid", "say that it still holds")
	was := *empty.SyncedAt
	time.Sleep(5 * time.Millisecond)
	d.call("POST /disclosure/programmes/{programme_id}/sync", empty.ID, map[string]any{"still_holds": true}, &empty)
	if !empty.SyncedAt.After(was) {
		t.Fatalf("%v then %v", was, empty.SyncedAt)
	}
	d.refusal("POST", "/programmes/"+p.ID+"/sync", map[string]any{"still_holds": true}, "invalid", "read over the network")
	d.call("DELETE /disclosure/programmes/{programme_id}", empty.ID, nil, nil)
	var log DisclosureLog
	d.call("GET /disclosure/log", "", nil, &log)
	if log.Broken != 0 || len(log.Entries) == 0 {
		t.Fatalf("%+v", log)
	}
	for name := range d.ops {
		if !d.walked[name] {
			t.Errorf("%s was not called", name)
		}
	}
	// What answers with an error stays an error of the documented kinds.
	d.refusal("GET", "/reports/rpt_nope", nil, "not_found", "no such")
	d.refusal("POST", "/pauses", map[string]any{"platform": "nowhere", "reason": "x"}, "invalid", "")
	d.refusal("POST", "/programmes", map[string]any{"from": "platform", "platform": "yeswehack", "handle": "none"}, "conflict", "YesWeHack")
}

// TestREQ_UI005_DisclosureIsApprovedOnTheApprovalsPage: a report that was
// read waits on the Approvals page. Approving it there with the device sends
// it in the same request, denying it puts it back with the reason, and an
// approval without the device does nothing.
func TestREQ_UI005_DisclosureIsApprovedOnTheApprovalsPage(t *testing.T) {
	d := newDeskEnv(t)
	d.call("POST /disclosure/on", "", nil, nil)
	id := d.report("")
	v := d.markRead(id)
	var list Page[Approval]
	d.get("/api/v1/approvals?state=pending").json(t, &list)
	var ap *Approval
	for i := range list.Items {
		if list.Items[i].Kind == "disclosure" {
			ap = &list.Items[i]
		}
	}
	if ap == nil || ap.ID != v.Report.ApprovalID || ap.OnTimeout != "deny" || ap.Subject == nil || ap.Subject.Type != "disclosure_report" || ap.Subject.ID != id || !strings.Contains(ap.Title, "Send this report") {
		t.Fatalf("%+v", ap)
	}
	if p := problemOf(t, d.send("POST", "/api/v1/approvals/"+ap.ID+"/decide", map[string]any{"decision": "approve"})); p.Code != "device_confirmation" || len(d.lab.Sent()) != 0 {
		t.Fatalf("%+v", p)
	}
	if r := d.send("POST", "/api/v1/approvals/"+ap.ID+"/decide", map[string]any{"decision": "deny", "reason": "The impact is not right yet"}); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	d.call("GET /disclosure/reports/{report_id}", id, nil, &v)
	if v.Report.State != desk.ReportReview || !strings.Contains(v.Report.SendNote, "The impact is not right yet") {
		t.Fatalf("%s %q", v.Report.State, v.Report.SendNote)
	}
	v = d.markRead(id)
	if r := d.approveWithDevice(v.Report.ApprovalID); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	var sent desk.View
	d.call("GET /disclosure/reports/{report_id}", id, nil, &sent)
	if sent.Report.State != desk.ReportSent || len(d.lab.Sent()) != 1 || sent.Report.Sent.By != "pat" || sent.Report.Sent.Device == "" {
		t.Fatalf("%s %v", sent.Report.State, d.lab.Sent())
	}
	// The platform says no: the person reads why.
	id = d.report("")
	v = d.markRead(id)
	d.lab.Answer("POST /repos/acme/leftish/security-advisories/reports", 403, `{"message":"Resource not accessible"}`)
	r := d.approveWithDevice(v.Report.ApprovalID)
	p := problemOf(t, r)
	if p.Title != "Approved, but not sent" || !strings.Contains(p.Detail, "GitHub") {
		t.Fatalf("%+v", p)
	}
	// The page asks again with the same confirmation. It hears the same reason,
	// nothing goes out a second time and it is no refused attempt.
	n := len(d.lab.Sent())
	again := problemOf(t, d.send("POST", "/api/v1/disclosure/reports/"+id+"/submit", map[string]any{"approval_id": v.Report.ApprovalID}))
	if again.Title != p.Title || again.Detail != p.Detail || len(d.lab.Sent()) != n || d.lab.Alerts("refused") != 0 {
		t.Fatalf("%+v, sent %d of %d, %d alerts", again, len(d.lab.Sent()), n, d.lab.Alerts("refused"))
	}
}

// TestREQ_DSK005_NoOtherRouteSends: a program without a browser, a console
// that no person started, a scheduled job, an answer given somewhere else and
// a confirmation for another report are all refused, written down and told to
// the person.
func TestREQ_DSK005_NoOtherRouteSends(t *testing.T) {
	d := newDeskEnv(t)
	d.call("POST /disclosure/on", "", nil, nil)
	id := d.report("")
	v := d.markRead(id)
	base := "/api/v1/disclosure/reports/" + id
	outs := []string{"/submit", "/cve", "/offer-fix", "/publish"}
	// Signed in, but not the page: no browser headers.
	for i, out := range outs {
		r := d.do(d.client, "POST", base+out, map[string]any{"approval_id": v.Report.ApprovalID}, map[string]string{"Sec-Fetch-Site": "none"})
		if p := problemOf(t, r); p.Code != "forbidden" {
			t.Fatalf("%s: %+v", out, p)
		}
		if n := d.lab.Alerts("refused"); n != i+1 {
			t.Fatalf("%s: %d alerts", out, n)
		}
	}
	// Not signed in: a key or token in the header opens nothing.
	for _, h := range []map[string]string{{"Authorization": "Bearer some-token"}, {"X-Api-Key": "some-token"}} {
		if r := d.do(&http.Client{}, "POST", base+"/submit", nil, h); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%v: %d", h, r.StatusCode)
		}
	}
	// There is no route for several, and none that takes a list.
	for _, p := range []string{"/submit", "/publish", "/reports/submit", "/reports/bulk", "/reports/publish"} {
		if r := d.send("POST", "/api/v1/disclosure"+p, map[string]any{"ids": []string{id}}); r.StatusCode != 404 && r.StatusCode != 405 {
			t.Fatalf("%s: %d %s", p, r.StatusCode, r.body)
		}
	}
	for name := range d.ops {
		if strings.Contains(strings.ToLower(name), "bulk") || strings.HasSuffix(name, "/reports/submit") {
			t.Fatalf("the contract has %s", name)
		}
	}
	// The hourly work leaves it alone.
	if err := d.lab.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Approved in another program (a phone): the console does not send it by
	// itself.
	approvalstest.Approve(t, approvals.New(d.db, approvals.Options{}), v.Report.ApprovalID, "pat")
	time.Sleep(2500 * time.Millisecond)
	if n := d.lab.Sent(); len(n) != 0 {
		t.Fatalf("sent without a click in this console: %v", n)
	}
	// That confirmation is not one for another report.
	other := d.report("")
	d.markRead(other)
	if p := problemOf(t, d.send("POST", "/api/v1/disclosure/reports/"+other+"/submit", map[string]any{"approval_id": v.Report.ApprovalID})); p.Status < 400 || len(d.lab.Sent()) != 0 {
		t.Fatalf("%+v", p)
	}
	// But the person can use it for its own report, once.
	if r := d.send("POST", base+"/submit", map[string]any{"approval_id": v.Report.ApprovalID}); r.StatusCode != 200 || len(d.lab.Sent()) != 1 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if r := d.send("POST", base+"/submit", map[string]any{"approval_id": v.Report.ApprovalID}); r.StatusCode != 200 || len(d.lab.Sent()) != 1 {
		t.Fatalf("a second time: %d, sent %d", r.StatusCode, len(d.lab.Sent()))
	}
}

// TestREQ_DSK001_OnlyThePersonAtTheConsole: a console started without a
// terminal, as an agent would start it, can look and stop, and nothing else.
func TestREQ_DSK001_OnlyThePersonAtTheConsole(t *testing.T) {
	d := newDeskEnv(t, func(o *Options) { o.Interactive = false })
	if err := d.lab.SetOn(context.Background(), true, "pat"); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, op := range d.ops {
		r := d.send(op.Method, "/api/v1"+fill(op.Path, "x"), map[string]any{})
		person := op.Op["x-kestiro-person-only"] == true
		if person {
			n++
			if p := problemOf(t, r); p.Code != "forbidden" || !strings.Contains(p.Detail, "without a terminal") {
				t.Errorf("%s: %d %+v", name, r.StatusCode, p)
			}
		} else if r.StatusCode == 403 {
			t.Errorf("%s: refused, but the contract does not say so", name)
		}
	}
	if n < 30 || d.lab.Alerts("refused") != n {
		t.Fatalf("%d routes, %d alerts", n, d.lab.Alerts("refused"))
	}
	if on, _ := d.lab.On(context.Background()); on {
		t.Fatal("turning it off is open to everybody at this console")
	}
}

// TestREQ_DSK001_AnotherAddressIsRefusedAndTold: Disclosure is served at the
// address of this console only. A request for another address, from another
// site or without the sign-in does nothing, and the person hears of it.
func TestREQ_DSK001_AnotherAddressIsRefusedAndTold(t *testing.T) {
	d := newDeskEnv(t)
	const base = "/api/v1/disclosure"
	told := func(want int, about string) {
		t.Helper()
		if n := d.lab.Alerts("refused"); n != want {
			t.Fatalf("%s: %d alerts, want %d", about, n, want)
		}
		es, err := d.lab.Log(context.Background(), "", 50)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range es {
			if e.Kind == "refused" {
				n++
			}
		}
		if n != want {
			t.Fatalf("%s: %d entries in the log, want %d", about, n, want)
		}
	}
	// Every operation of the contract, signed in, at other addresses.
	for name, op := range d.ops {
		for _, host := range []string{"admin.kestiro.example", "192.0.2.10:7420", "localhost:1"} {
			r := d.do(d.client, op.Method, "/api/v1"+fill(op.Path, "x"), map[string]any{}, map[string]string{"Host": host})
			if p := problemOf(t, r); p.Code != "forbidden" || !strings.Contains(p.Detail, "address is not served") {
				t.Fatalf("%s at %s: %+v", name, host, p)
			}
		}
	}
	told(1, "another address") // once a minute, however often it is tried
	// Other sites and programs that are not signed in.
	for _, h := range []map[string]string{{"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}, {"X-Kestiro-Request": ""}} {
		if p := problemOf(t, d.do(d.client, "POST", base+"/on", nil, h)); p.Code != "forbidden" && p.Code != "missing_request_header" {
			t.Fatalf("%v: %+v", h, p)
		}
	}
	told(2, "another site")
	if r := d.do(&http.Client{}, "POST", base+"/on", nil, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d", r.StatusCode)
	}
	// A page whose sign-in ran out keeps asking; that is no attempt.
	if r := d.do(&http.Client{}, "GET", base, nil, nil); r.StatusCode != http.StatusUnauthorized || strings.Contains(string(r.body), "programmes") {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	// The rest of the console says nothing here, and the person is let in.
	if p := problemOf(t, d.do(d.client, "GET", "/api/v1/findings", nil, map[string]string{"Host": "evil.example"})); p.Code != "forbidden" {
		t.Fatalf("%+v", p)
	}
	told(2, "in the end")
	if on, _ := d.lab.On(context.Background()); on {
		t.Fatal("one of them turned it on")
	}
	d.call("POST /disclosure/on", "", nil, nil)
	told(2, "the person")
}

// TestREQ_GAP049_TheConsoleKeepsYourFindingsApart: a finding of the user's
// own project is not known in Disclosure, and research does not show up among
// the user's findings.
func TestREQ_GAP049_TheConsoleKeepsYourFindingsApart(t *testing.T) {
	d := newDeskEnv(t)
	d.call("POST /disclosure/on", "", nil, nil)
	d.refusal("POST", "/research", map[string]any{"repo": desktest.OwnRepo}, "conflict", "your own projects")
	d.refusal("GET", "/reports/"+d.findingUID, nil, "not_found", "")
	d.refusal("POST", "/reports/"+d.findingUID+"/submit", nil, "not_found", "")
	d.report("")
	if body := string(d.get("/api/v1/findings").body); strings.Contains(body, "src/run.js") {
		t.Fatal("a finding of the research is among the user's findings")
	}
	if body := string(d.get("/api/v1/disclosure/reports").body); strings.Contains(body, d.findingUID) || strings.Contains(body, "app.py") {
		t.Fatal("a finding of the user is in Disclosure")
	}
}

// TestDisclosureNotAvailable: when the service could not be opened, the pages
// say so and the rest of the console works.
func TestDisclosureNotAvailable(t *testing.T) {
	e := newTestEnv(t)
	for _, p := range []string{"", "/reports", "/programmes", "/research"} {
		if pr := problemOf(t, e.get("/api/v1/disclosure"+p)); pr.Code != "engine_unavailable" {
			t.Fatalf("%q: %+v", p, pr)
		}
	}
}
