// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/posture/posturetest"
)

type (
	vendor  = posturetest.Vendor
	refusal = posturetest.Refusal
	obj     = posturetest.Obj
	list    = posturetest.List
)

const (
	labDirectory    = posturetest.Directory
	labProject      = posturetest.Project
	labSubscription = posturetest.Subscription
	day             = 24 * time.Hour
)

var labNow = posturetest.Now

func ago(d time.Duration) string                  { return posturetest.Ago(d) }
func entraLab(t *testing.T) *vendor               { return posturetest.Entra(t) }
func oktaLab(t *testing.T) *vendor                { return posturetest.Okta(t) }
func githubLab(t *testing.T) *vendor              { return posturetest.GitHub(t) }
func azureLab(t *testing.T) *vendor               { return posturetest.Azure(t) }
func gcpLab(t *testing.T) (*vendor, string)       { return packed(t, posturetest.GoogleCloud) }
func workspaceLab(t *testing.T) (*vendor, string) { return packed(t, posturetest.Workspace) }

// packed is a Google lab with its key file as it is kept.
func packed(t *testing.T, lab func(posturetest.T) (*vendor, string)) (*vendor, string) {
	t.Helper()
	v, file := lab(t)
	s, email, err := PackGoogleKey([]byte(file))
	if err != nil || email == "" {
		t.Fatal(email, err)
	}
	return v, s
}

func labOptions() Options { return Options{Now: func() time.Time { return labNow }} }

func entraAccount(base string) Account {
	return Account{Provider: Entra, Name: "Lab Entra", Ref: labDirectory, Owner: "it-team", Config: Config{BaseURL: base, ClientID: "client", ChangeWindow: "Mon-Fri 09:00-17:00 Europe/Berlin",
		Agents: []string{"Invoice Agent"}, AgentHosts: map[string][]string{"Invoice Agent": {"203.0.113.0/27"}}}}
}

func connectAndCheck(t *testing.T, b *bench, a Account, secret string) *Result {
	t.Helper()
	ctx := context.Background()
	a, err := b.Connect(ctx, a, secret, b.put)
	if err != nil {
		t.Fatal(err)
	}
	r, err := b.Check(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range r.Gaps {
		t.Logf("not read: %s: %s", g.What, g.Why)
	}
	return r
}

func TestREQ_EID004_EntraWeaknessesAndSignals(t *testing.T) {
	v := entraLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, entraAccount(v.URL), "app-secret")
	wantIssues(t, r.Issues, [][2]string{
		{"mfa-missing-admin", "Olivia"},
		{"mfa-missing", "Support Desk"},
		{"mfa-weak", "Nina"},
		{"mfa-optional", ""},
		{"old-sign-in", ""},
		{"admin-dormant", "Tom"},
		{"admin-standing", "Olivia"},
		{"guest-admin", "Extern"},
		{"key-long-lived", "Payroll Sync"},
		{"agent-shared", "Support Desk"},
		{"supplier-unproven", "Meeting Notes"},
		{"signal-travel", "Olivia"},
		{"signal-fatigue", "Nina"},
		{"signal-session", "Tom"},
		{"signal-admin", "Nina"},
		{"signal-agent", "Invoice Agent"},
	})
	wantNone(t, r.Issues, "supplier-unproven", "Acme CRM")
	wantNone(t, r.Issues, "supplier-broad", "Acme CRM")
	wantNone(t, r.Issues, "signal-session", "Extern")
	wantNone(t, r.Issues, "signal-admin", "Extern")
	wantNone(t, r.Issues, "mfa-missing", "Greta")
	if i := has(r.Issues, "signal-fatigue", "Nina"); i != nil && i.Severity != core.SevCritical {
		t.Errorf("one prompt was accepted in the end, but the severity is %s", i.Severity)
	}
	if i := has(r.Issues, "signal-agent", "Invoice Agent"); i != nil && (!strings.Contains(strings.Join(i.Facts, " "), "192.0.2.99") || strings.Contains(strings.Join(i.Facts, " "), "203.0.113.30")) {
		t.Errorf("the wrong address is named: %v", i.Facts)
	}
	for _, q := range v.Asked {
		if !strings.HasPrefix(q, "GET ") && !strings.HasPrefix(q, "POST /"+labDirectory+"/oauth2/v2.0/token") {
			t.Errorf("not a read: %s", q)
		}
	}
	// The same log is read again: nothing new is opened, and what a person
	// closed stays closed.
	ctx := context.Background()
	p, err := b.project(ctx, r.Account)
	if err != nil {
		t.Fatal(err)
	}
	id := has(r.Issues, "signal-travel", "Olivia").Finding
	if _, err := b.Findings.UpdateStatus(ctx, p.ID, id, findings.StatusChange{To: core.StatusFixed, Actor: "olivia", Reason: "it was a VPN"}); err != nil {
		t.Fatal(err)
	}
	r2, err := b.Check(ctx, r.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Check.Created != 0 {
		t.Errorf("%d findings were made from the same facts", r2.Check.Created)
	}
	f, err := b.Findings.Get(ctx, p.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != core.StatusFixed {
		t.Errorf("a closed signal is %s again", f.Status)
	}
}

func TestREQ_EID004_EntraWithoutPermissionSaysSo(t *testing.T) {
	v := entraLab(t)
	no := refusal{Status: 403, Body: obj{"error": obj{"code": "Authorization_RequestDenied", "message": "Insufficient privileges to complete the operation."}}}
	v.Routes["/v1.0/reports/authenticationMethods/userRegistrationDetails"] = no
	v.Routes["/beta/auditLogs/signIns"] = no
	v.Routes["/v1.0/auditLogs/signIns"] = no
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, entraAccount(v.URL), "app-secret")
	if r.Check.Status != StatusPartial {
		t.Errorf("status %s", r.Check.Status)
	}
	wantNone(t, r.Issues, "mfa-missing", "")
	wantNone(t, r.Issues, "mfa-missing-admin", "")
	var g []string
	for _, x := range r.Gaps {
		g = append(g, x.What)
	}
	if s := strings.Join(g, "; "); !strings.Contains(s, "second step") || !strings.Contains(s, "sign-ins") {
		t.Errorf("gaps: %s", s)
	}
}

func TestREQ_EID004_WorkspaceWeaknessesAndSignals(t *testing.T) {
	v, secret := workspaceLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, Account{Provider: Workspace, Name: "Lab Workspace", Ref: "lab.example", Config: Config{BaseURL: v.URL, AdminEmail: "admin@lab.example", ChangeWindow: "Mon-Fri 09:00-17:00 Europe/Berlin"}}, secret)
	wantIssues(t, r.Issues, [][2]string{
		{"mfa-missing-admin", "Olivia"}, {"mfa-optional", ""}, {"admin-dormant", "Hanna"}, {"mfa-weak-admin", "Hanna"},
		{"signal-travel", "Peter"}, {"supplier-broad", "Mail Merge Pro"}, {"signal-admin", "Peter"},
	})
	wantNone(t, r.Issues, "mfa-weak", "Peter")
	wantNone(t, r.Issues, "supplier-broad", "Old Survey")
}

func TestREQ_EID004_OktaWeaknessesAndSignals(t *testing.T) {
	v := oktaLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, Account{Provider: Okta, Name: "Lab Okta", Ref: "lab.okta.example", Config: Config{BaseURL: v.URL, ChangeWindow: "Mon-Tue 09:00-17:00"}}, "okta-token")
	wantIssues(t, r.Issues, [][2]string{
		{"mfa-missing-admin", "Ute"}, {"admin-dormant", "Ute"}, {"mfa-weak", "Ben"}, {"key-no-end", "old import"}, {"supplier-broad", "HR Suite"},
		{"signal-fatigue", "Ben"}, {"signal-session", "Ada"}, {"signal-travel", "Ada"}, {"signal-admin", "Ben"},
	})
	wantNone(t, r.Issues, "mfa-weak-admin", "Ada")
	for _, q := range v.Asked {
		if !strings.HasPrefix(q, "GET ") {
			t.Errorf("not a read: %s", q)
		}
	}
}

func githubAccount(base string) Account {
	return Account{Provider: GitHub, Name: "Lab GitHub", Ref: "lab-org", Config: Config{BaseURL: base}}
}

func TestREQ_EID004_GitHubWeaknesses(t *testing.T) {
	v := githubLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, githubAccount(v.URL), "gh-token")
	wantIssues(t, r.Issues, [][2]string{
		{"mfa-optional", ""}, {"mfa-missing-admin", "ben"}, {"mfa-weak", "greta.gone"}, {"base-write", ""}, {"admin-dormant", "ben"}, {"guest-admin", "freelancer"}, {"supplier-broad", "Code Robot"}, {"key-no-end", "laptop"},
	})
	wantNone(t, r.Issues, "admin-dormant", "ada")
	for _, q := range v.Asked {
		if !strings.HasPrefix(q, "GET ") {
			t.Errorf("not a read: %s", q)
		}
	}
}

// Somebody who left the company is found in every other place.
func TestREQ_EID004_PeopleWhoLeftAreFoundElsewhere(t *testing.T) {
	e, g := entraLab(t), githubLab(t)
	b := newBench(t, labOptions())
	gh := connectAndCheck(t, b, githubAccount(g.URL), "gh-token")
	wantNone(t, gh.Issues, "left-company", "")
	connectAndCheck(t, b, entraAccount(e.URL), "app-secret")
	sn, err := b.Store.Snapshot(context.Background(), gh.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	i := has(sn.Issues, "left-company", "greta.gone")
	if i == nil {
		t.Fatalf("greta.gone is closed in Entra and still a member on GitHub:\n%s", strings.Join(names(sn.Issues), "\n"))
	}
	if !i.Lead || i.Finding == "" {
		t.Errorf("only the name is the same, so a person must look; and it must be a finding: %+v", i)
	}
}

func TestChangeWindow(t *testing.T) {
	w, err := ParseWindow("Mon-Fri 09:00-17:00 Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for s, want := range map[string]bool{"2026-12-16T08:30:00Z": true, "2026-12-16T07:30:00Z": false, "2026-12-16T16:30:00Z": false, "2026-12-19T10:00:00Z": false, "2026-07-15T07:30:00Z": true} {
		at, _ := time.Parse(time.RFC3339, s)
		if w.Has(at) != want {
			t.Errorf("%s: %v", s, !want)
		}
	}
	night, err := ParseWindow("Fri 22:00-02:00")
	if err != nil {
		t.Fatal(err)
	}
	if !night.Has(time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)) || night.Has(time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)) {
		t.Error("a window over midnight belongs to the day it starts on")
	}
	for _, s := range []string{"", "always", "Mon-Fri", "Mon-Fri 9-17", "Mon-Fri 09:00-17:00 Berlin", "Xyz 09:00-17:00"} {
		if _, err := ParseWindow(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}
