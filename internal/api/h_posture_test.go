// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/posture/posturetest"
	"github.com/codefreex/kestiro/pkg/ti"
)

const postureBase = "/api/v1/posture"

type (
	jsonObj  = posturetest.Obj
	jsonList = posturetest.List
)

// postureEnv is a console whose key file has a passphrase.
func postureEnv(t *testing.T) *testEnv {
	t.Helper()
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "correct horse battery staple")
	return newTestEnv(t)
}

// connect connects an account from the page and checks it once.
func (e *testEnv) connect(in map[string]any) PostureAccountDetail {
	e.t.Helper()
	r := e.send("POST", postureBase+"/accounts", in)
	if r.StatusCode != http.StatusCreated {
		e.t.Fatalf("connect: %d %s", r.StatusCode, r.body)
	}
	var a PostureAccount
	r.json(e.t, &a)
	return e.checkAccount(a.ID)
}

func (e *testEnv) checkAccount(id string) PostureAccountDetail {
	e.t.Helper()
	r := e.send("POST", postureBase+"/accounts/"+id+"/check", nil)
	if r.StatusCode != http.StatusAccepted {
		e.t.Fatalf("check: %d %s", r.StatusCode, r.body)
	}
	var j Job
	r.json(e.t, &j)
	if j = e.waitJob(j.ID); j.Status != "done" {
		e.t.Fatalf("check: %+v", j)
	}
	var d PostureAccountDetail
	res := e.get(postureBase + "/accounts/" + id)
	res.json(e.t, &d)
	e.noNulls(postureBase+"/accounts/"+id, res.body)
	return d
}

// noNulls fails on a null that the types of the console do not allow. A list
// that is sent as null takes the whole page down.
func (e *testEnv) noNulls(what string, body []byte) {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "console", "src", "features", "posture", "types.ts"))
	if err != nil {
		e.t.Fatal(err)
	}
	may := map[string]bool{"next_cursor": true}
	for _, m := range regexp.MustCompile(`(?m)^\s*(\w+)\??: [^;]*\| null`).FindAllStringSubmatch(string(b), -1) {
		may[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`"(\w+)": ?null`).FindAllStringSubmatch(string(body), -1) {
		if !may[m[1]] {
			e.t.Errorf("%s sends %s as null", what, m[1])
		}
	}
}

func googleInput(v *posturetest.Vendor, key string) map[string]any {
	return map[string]any{"provider": "gcp", "ref": posturetest.Project, "name": "Shop", "owner": "cloud-team", "every_hours": 24, "secret": key, "config": map[string]any{"base_url": v.URL}}
}

func issueOf(d PostureAccountDetail, check, on string) *posture.Issue {
	for i := range d.Issues {
		if d.Issues[i].Check == check && strings.Contains(d.Issues[i].Name, on) {
			return &d.Issues[i]
		}
	}
	return nil
}

// From the page: read the steps, connect, check, see findings, people, data,
// the map and the coverage, and disconnect again.
func TestREQ_CON008_ConsoleConnectsAndChecks(t *testing.T) {
	e := postureEnv(t)
	v, key := posturetest.GoogleCloud(t)
	var s posture.Setup
	e.get(postureBase+"/setup/aws").json(t, &s)
	if !strings.HasPrefix(s.ExternalID, "kst-") || !strings.Contains(string(e.get(postureBase+"/setup/aws?external_id="+s.ExternalID).body), s.ExternalID) || len(s.Permissions) == 0 {
		t.Errorf("setup: %+v", s)
	}
	if r := e.get(postureBase + "/setup/other"); r.StatusCode != 404 {
		t.Errorf("an unknown kind of account: %d", r.StatusCode)
	}
	if r := e.send("POST", postureBase+"/accounts", map[string]any{"provider": "gcp", "ref": "x", "config": map[string]any{}, "secret": "{}"}); r.StatusCode != 422 {
		t.Errorf("a file that is no key: %d %s", r.StatusCode, r.body)
	}
	was := domainState(t, e, "cloud_kubernetes")
	d := e.connect(googleInput(v, key))
	if issueOf(d, "storage-public", "lab-brochures") == nil || d.Account.Open != len(d.Issues) || d.Reads == 0 || len(d.Checks) != 1 || d.TakenAt == nil {
		t.Fatalf("detail: %+v", d)
	}
	for _, q := range v.Asked {
		if strings.HasPrefix(q, "PUT ") || strings.HasPrefix(q, "PATCH ") || strings.HasPrefix(q, "DELETE ") {
			t.Errorf("a write: %s", q)
		}
	}
	for _, p := range []string{"/accounts", "/identities", "/suppliers", "/data", "/map", "/setup/aws", "/findings/" + d.Issues[0].FindingUID} {
		e.noNulls(p, e.get(postureBase+p).body)
	}
	if b := e.get(postureBase + "/accounts").body; strings.Contains(string(b), "PRIVATE KEY") || strings.Contains(string(b), "gk1|") {
		t.Error("the secret was sent back")
	}
	if r := e.send("POST", postureBase+"/accounts", googleInput(v, key)); r.StatusCode != 409 {
		t.Errorf("connected twice: %d", r.StatusCode)
	}
	// The secret stays when only the settings change.
	in := googleInput(v, "")
	in["name"] = "Shop project"
	r := e.send("PUT", postureBase+"/accounts/"+d.Account.ID, in)
	if r.StatusCode != 200 || !strings.Contains(string(r.body), "Shop project") {
		t.Fatalf("change: %d %s", r.StatusCode, r.body)
	}
	e.checkAccount(d.Account.ID)

	// The findings are ordinary findings with the owner and the steps.
	i := issueOf(d, "storage-public", "lab-brochures")
	var f FindingDetail
	e.get("/api/v1/findings/"+i.FindingUID).json(t, &f)
	if f.Label == "verified" || !strings.Contains(f.Remediation, "gcloud") {
		t.Errorf("finding: %s %q", f.Label, f.Remediation)
	}
	if now := domainState(t, e, "cloud_kubernetes"); now == was {
		t.Errorf("the coverage of the cloud did not change: %s", now)
	}
	if l := controlsIn(t, e, "cloud_kubernetes"); len(l) == 0 {
		t.Error("the connected account is not listed as a layer")
	}
	var m posture.Map
	e.get(postureBase+"/map").json(t, &m)
	if m.Accounts != 1 || len(m.Paths) == 0 || m.Kinds.Critical == 0 {
		t.Errorf("map: %+v", m)
	}
	var data PostureData
	e.get(postureBase+"/data").json(t, &data)
	if len(data.NotSearched) != 1 || data.Places == nil {
		t.Errorf("data: %+v", data)
	}
	if r := e.send("DELETE", postureBase+"/accounts/"+d.Account.ID, nil); r.StatusCode != 204 {
		t.Fatalf("disconnect: %d", r.StatusCode)
	}
	if r := e.get(postureBase + "/accounts/" + d.Account.ID); r.StatusCode != 404 {
		t.Errorf("still there: %d", r.StatusCode)
	}
	if e.srv.auditCount(context.Background(), "account.connected") != 1 || e.srv.auditCount(context.Background(), "account.disconnected") != 1 {
		t.Error("connecting and disconnecting are not in the history")
	}
}

func TestREQ_EID004_ConsoleListsPeopleAndPrograms(t *testing.T) {
	e := postureEnv(t)
	v := posturetest.Entra(t)
	d := e.connect(map[string]any{"provider": "entra", "ref": posturetest.Directory, "name": "Lab", "secret": "app-secret", "config": map[string]any{"base_url": v.URL, "client_id": "client", "agents": []string{"Invoice Agent"}, "change_window": "Mon-Fri 09:00-09:01"}})
	var all, p PostureIdentityPage
	e.get(postureBase+"/identities").json(t, &all)
	if len(all.Items) == 0 || all.Counts["all"] != len(all.Items) {
		t.Fatalf("%+v", all.Counts)
	}
	// Findings about a key of somebody, or about one sign-in, are shown with
	// the person or program too.
	keys, events := 0, 0
	for _, i := range d.Issues {
		for _, id := range all.Items {
			rest, ok := strings.CutPrefix(i.On, id.ID)
			if !ok || rest != "" && rest[0] != '#' && rest[0] != '@' {
				continue
			}
			if !slices.ContainsFunc(id.Issues, func(x posture.Issue) bool { return x.FindingUID == i.FindingUID }) {
				t.Errorf("%s is not listed with %s", i.Title, id.Name)
			}
			if strings.HasPrefix(rest, "#") {
				keys++
			} else if rest != "" {
				events++
			}
		}
	}
	if keys == 0 || events == 0 {
		t.Errorf("findings about keys: %d, about events: %d", keys, events)
	}
	for show, want := range map[string]string{"admins": "Olivia Admin", "no_second_step": "Olivia Admin", "unused": "Tom Dormant", "agents": "Invoice Agent", "keys": "Payroll Sync", "with_findings": "Olivia Admin"} {
		p = PostureIdentityPage{}
		e.get(postureBase+"/identities?show="+show).json(t, &p)
		found := false
		for _, i := range p.Items {
			found = found || i.Name == want
		}
		if !found || p.Counts[show] != len(p.Items) || len(p.Items) == len(all.Items) {
			t.Errorf("%s: %d of %d, %s is there: %v", show, len(p.Items), len(all.Items), want, found)
		}
	}
	e.get(postureBase+"/identities?q=olivia&limit=1").json(t, &p)
	if p.Counts["all"] != 1 || len(p.Items) != 1 || p.Items[0].Email != "olivia@lab.example" || !p.Items[0].Admin || p.Items[0].MFA != posture.MFANone {
		t.Errorf("search: %+v", p)
	}
	if r := e.get(postureBase + "/identities?show=everyone"); r.StatusCode != 422 {
		t.Errorf("an unknown filter: %d", r.StatusCode)
	}
}

// A supplier was broken into: every right it still has is listed, and is a
// finding, until the person says that it is dealt with.
func TestREQ_EID014_ConsoleSuppliersAndBreachNews(t *testing.T) {
	e := postureEnv(t)
	v := posturetest.GitHub(t)
	e.connect(map[string]any{"provider": "github", "ref": "lab-org", "name": "Lab", "secret": "gh-token", "config": map[string]any{"base_url": v.URL}})
	var s PostureSuppliers
	e.get(postureBase+"/suppliers").json(t, &s)
	if len(s.Suppliers) == 0 || !s.NewsOn || s.NewsSource == "" {
		t.Fatalf("suppliers: %+v", s)
	}
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.ContentLength > 0 {
			t.Errorf("something was sent: %s", r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"Name":"CodeRobot","Title":"Code Robot","Domain":"coderobot.example","BreachDate":"` + time.Now().AddDate(0, 0, -9).Format("2006-01-02") + `","AddedDate":"` + time.Now().Format(time.RFC3339) + `","Description":"Tokens were taken.","IsVerified":true},
			{"Name":"Other","Title":"Other","Domain":"other.example","BreachDate":"2026-12-01","AddedDate":"2026-12-05T00:00:00Z","Description":"x","IsVerified":true}]`))
	}))
	defer feed.Close()
	e.srv.posture.feed = feed.URL
	if err := ti.Open(e.db).SetSourceEnabled(context.Background(), posture.BreachSource, false); err != nil {
		t.Fatal(err)
	}
	if r := e.send("POST", postureBase+"/breaches/news", nil); r.StatusCode != 409 {
		t.Errorf("a source that is off: %d", r.StatusCode)
	}
	if err := ti.Open(e.db).SetSourceEnabled(context.Background(), posture.BreachSource, true); err != nil {
		t.Fatal(err)
	}
	r := e.send("POST", postureBase+"/breaches/news", nil)
	var got ItemList[posture.Breach]
	r.json(t, &got)
	if r.StatusCode != 200 || len(got.Items) != 1 || !strings.Contains(got.Items[0].Supplier, "Robot") {
		t.Fatalf("news: %d %s", r.StatusCode, r.body)
	}
	e.get(postureBase+"/suppliers").json(t, &s)
	n := 0
	for _, x := range s.Suppliers {
		if len(x.Breaches) > 0 {
			n += len(x.Grants)
			for _, g := range x.Grants {
				if g.Revoke == "" {
					t.Errorf("no way to take %s away", g.App)
				}
			}
		}
	}
	if n == 0 {
		t.Errorf("no right of the supplier is listed: %+v", s.Suppliers)
	}
	var b posture.Breach
	r = e.send("POST", postureBase+"/breaches", map[string]any{"supplier": "old-vendor.example", "happened": "2026-12-20", "detail": "their notice"})
	r.json(t, &b)
	if r.StatusCode != 201 || b.ID == "" {
		t.Fatalf("add: %d %s", r.StatusCode, r.body)
	}
	if r := e.send("POST", postureBase+"/breaches", map[string]any{"supplier": "x", "happened": "last week"}); r.StatusCode != 422 {
		t.Errorf("a date that is none: %d", r.StatusCode)
	}
	if r := e.send("POST", postureBase+"/breaches/"+b.ID+"/close", nil); r.StatusCode != 204 {
		t.Errorf("close: %d %s", r.StatusCode, r.body)
	}
	if r := e.send("POST", postureBase+"/breaches/"+b.ID+"/close", nil); r.StatusCode != 404 {
		t.Errorf("closed twice: %d", r.StatusCode)
	}
	if r := e.send("POST", postureBase+"/suppliers/names", map[string]any{"was": s.Suppliers[0].Name, "name": "Our CI company"}); r.StatusCode != 200 || !strings.Contains(string(r.body), "Our CI company") {
		t.Errorf("name: %d %s", r.StatusCode, r.body)
	}
}

// Register the account, prove it with the cloud role, try a finding from
// outside, take the proof away: nothing is tried any more.
func TestREQ_ENT011_ConsoleProvesWithTheCloudRole(t *testing.T) {
	e := postureEnv(t)
	v, key := posturetest.GoogleCloud(t)
	v.Open = map[string]any{"/storage/v1/b/lab-brochures/o": jsonObj{"kind": "storage#objects", "items": jsonList{jsonObj{"name": "a.pdf"}}}}
	d := e.connect(googleInput(v, key))
	prove := postureBase + "/findings/" + issueOf(d, "storage-public", "lab-brochures").FindingUID + "/prove"
	if r := e.send("POST", prove, nil); r.StatusCode < 400 {
		t.Fatalf("tried without proof of ownership: %d %s", r.StatusCode, r.body)
	}
	uid := issueOf(d, "storage-public", "lab-brochures").FindingUID
	var pf PostureFinding
	e.get(postureBase+"/findings/"+uid).json(t, &pf)
	if pf.Account.ID != d.Account.ID || pf.Issue == nil || pf.Issue.FindingUID != uid || !pf.CanTry || !slices.Contains(d.CanTry, uid) {
		t.Fatalf("the account of the finding: %+v", pf)
	}
	if r := e.send("POST", "/api/v1/findings/"+uid+"/verify", nil); r.StatusCode != 409 || !strings.Contains(string(r.body), "Try from outside") {
		t.Errorf("verify by running code: %d %s", r.StatusCode, r.body)
	}
	var a Asset
	e.send("POST", "/api/v1/assets", map[string]any{"kind": "cloud_account", "value": "gcp:" + posturetest.Project, "env": "production"}).json(t, &a)
	var s posture.Setup
	e.get(postureBase+"/setup/gcp?ref="+posturetest.Project).json(t, &s)
	tok := regexp.MustCompile(`kestiro-verify=([\w-]+)`).FindStringSubmatch(s.Prove)
	if tok == nil {
		t.Fatalf("the steps do not have the mark: %q", s.Prove)
	}
	var res AssetVerifyResult
	e.send("POST", "/api/v1/assets/"+a.ID+"/verify", map[string]any{"method": "cloud"}).json(t, &res)
	if res.Verified || len(res.Problems) != 1 {
		t.Fatalf("read access alone proved it, or the reason is not given once: %+v", res)
	}
	labels := v.Routes["/v1/projects/"+posturetest.Project].(jsonObj)["labels"].(jsonObj)
	set := func(x string) {
		v.Mu.Lock()
		defer v.Mu.Unlock()
		labels["kestiro-verify"] = x
	}
	set(tok[1])
	res = AssetVerifyResult{}
	e.send("POST", "/api/v1/assets/"+a.ID+"/verify", map[string]any{"method": "cloud"}).json(t, &res)
	if !res.Verified || res.Asset.ProofMethod != "cloud_role" {
		t.Fatalf("with the mark: %+v", res)
	}
	var o posture.Outcome
	if r := e.send("POST", prove, nil); r.StatusCode != 409 || !strings.Contains(string(r.body), "in production") {
		t.Fatalf("a production system without the person's word: %d %s", r.StatusCode, r.body)
	}
	mine := map[string]any{"i_own_this_production_system": true}
	r := e.send("POST", prove, mine)
	r.json(t, &o)
	if r.StatusCode != 200 || !o.Confirmed {
		t.Fatalf("try: %d %s", r.StatusCode, r.body)
	}
	set("gone")
	if r := e.send("POST", prove, mine); r.StatusCode < 400 {
		t.Errorf("the proof is gone and it was tried: %d %s", r.StatusCode, r.body)
	}
}

// Only a person connects, and Stop agents ends checks and starts no new ones.
func TestREQ_CON008_OnlyAPersonConnectsAndStopEndsChecks(t *testing.T) {
	e := postureEnv(t)
	v, key := posturetest.GoogleCloud(t)
	script := map[string]string{"Sec-Fetch-Site": "none"}
	if r := e.do(e.client, "POST", postureBase+"/accounts", googleInput(v, key), script); r.StatusCode != 403 {
		t.Errorf("a script connected an account: %d", r.StatusCode)
	}
	d := e.connect(googleInput(v, key))
	for _, x := range [][2]string{{"PUT", "/accounts/" + d.Account.ID}, {"DELETE", "/accounts/" + d.Account.ID}, {"POST", "/breaches"}, {"POST", "/suppliers/names"}, {"POST", "/findings/KST-1/prove"}} {
		if r := e.do(e.client, x[0], postureBase+x[1], map[string]any{}, script); r.StatusCode != 403 {
			t.Errorf("a script: %s %s: %d", x[0], x[1], r.StatusCode)
		}
	}
	// A slow answer, and Stop agents in the middle of it.
	wait, begun := make(chan struct{}), make(chan struct{}, 8)
	v.Answer = func(r *http.Request, _ string) (any, bool) { return nil, false }
	v.Files = func(w http.ResponseWriter, r *http.Request) bool {
		select {
		case begun <- struct{}{}:
		default:
		}
		select {
		case <-wait:
		case <-r.Context().Done():
		}
		return false
	}
	var j Job
	e.send("POST", postureBase+"/accounts/"+d.Account.ID+"/check", nil).json(t, &j)
	<-begun
	at := time.Now()
	if r := e.send("POST", "/api/v1/guard/kill", map[string]any{"scope": "global", "reason": "test stop"}); r.StatusCode >= 300 {
		t.Fatalf("stop: %d %s", r.StatusCode, r.body)
	}
	j = e.waitJob(j.ID)
	if j.Status == "done" || time.Since(at) > time.Second {
		t.Errorf("the check went on for %s: %+v", time.Since(at), j)
	}
	close(wait)
	if r := e.send("POST", postureBase+"/accounts/"+d.Account.ID+"/check", nil); r.StatusCode != 409 {
		t.Errorf("a check while Stop agents is on: %d", r.StatusCode)
	}
}

// A finding is repaired in the Terraform code without a model, and what the
// code does not manage is said before anything starts.
func TestREQ_EID005_ConsoleFixesInTheCode(t *testing.T) {
	e := postureEnv(t)
	v, key := posturetest.GoogleCloud(t)
	repo := t.TempDir()
	if err := os.CopyFS(repo, os.DirFS(filepath.Join("..", "..", "pkg", "posture", "testdata", "terraform", "gcp"))); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]string{{"init", "-q", "-b", "main"}, {"config", "core.autocrlf", "false"}, {"config", "user.name", "Lab"}, {"config", "user.email", "lab@lab.example"}, {"add", "-A"}, {"commit", "-q", "-m", "first"}} {
		c := exec.Command("git", a...)
		c.Dir = repo
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, out)
		}
	}
	d := e.connect(googleInput(v, key))
	fix := func(check, on string) resp {
		return e.send("POST", "/api/v1/findings/"+issueOf(d, check, on).FindingUID+"/fix", map[string]any{})
	}
	if r := fix("storage-public", "lab-brochures"); r.StatusCode != 409 || !strings.Contains(string(r.body), "not linked to code") {
		t.Fatalf("no code: %d %s", r.StatusCode, r.body)
	}
	in := googleInput(v, "")
	in["code"] = repo
	if r := e.send("PUT", postureBase+"/accounts/"+d.Account.ID, in); r.StatusCode != 200 {
		t.Fatalf("link: %d %s", r.StatusCode, r.body)
	}
	// The findings moved to the project of the code, and kept their links.
	var moved FindingDetail
	e.get("/api/v1/findings/"+issueOf(d, "storage-public", "lab-brochures").FindingUID).json(t, &moved)
	if n := len(moved.History); n < 2 || !strings.Contains(moved.History[n-1].Reason, "moved here from Connected accounts") {
		t.Errorf("history: %+v", moved.History)
	}
	if r := fix("key-unused", "k-idle"); r.StatusCode < 400 {
		t.Errorf("a key is not in the code: %d %s", r.StatusCode, r.body)
	}
	r := fix("storage-public", "lab-brochures")
	if r.StatusCode != http.StatusAccepted {
		t.Fatalf("fix: %d %s", r.StatusCode, r.body)
	}
	var f Fix
	r.json(t, &f)
	until := time.Now().Add(60 * time.Second)
	for f.Status != "ready" && f.Status != "failed" && time.Now().Before(until) {
		time.Sleep(50 * time.Millisecond)
		e.get("/api/v1/fixes/"+f.ID).json(t, &f)
	}
	if f.Status != "ready" {
		t.Fatalf("fix: %+v", f)
	}
	t.Logf("checks of the changed files: %+v", f.Candidates)
	if len(f.Candidates) != 1 || f.Candidates[0].FilesChanged != 1 || f.SpentUSD != nil && *f.SpentUSD > 0 {
		t.Errorf("one small change without a model: %+v", f)
	}
}

// TestPosture_GoTypesMatchConsoleTypes keeps the console's types in step with
// these Go types (field names and which ones may be absent).
func TestPosture_GoTypesMatchConsoleTypes(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "console", "src", "features", "posture", "types.ts"))
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
	field := regexp.MustCompile(`(?m)^\s*(\w+)(\?)?\s*:`)
	for name, v := range map[string]any{"PostureConfig": posture.Config{}, "PostureAccount": PostureAccount{}, "PostureAccountInput": PostureAccountInput{}, "PostureIssue": posture.Issue{}, "PostureGap": posture.Gap{},
		"PostureCheck": posture.Check{}, "PostureAccountDetail": PostureAccountDetail{}, "PostureIdentity": PostureIdentity{}, "PostureIdentityPage": PostureIdentityPage{}, "PostureSetupField": posture.SetupField{},
		"PostureSetupText": posture.CopyText{}, "PostureSetupStep": posture.SetupStep{}, "PostureSetup": posture.Setup{}, "SupplierGrant": posture.GrantRow{}, "SupplierBreach": posture.Breach{}, "Supplier": posture.Supplier{},
		"SupplierChange": posture.GrantChange{}, "PostureSuppliers": PostureSuppliers{}, "SensitiveHit": posture.DataHit{}, "SensitiveReader": posture.Reader{}, "SensitivePlace": posture.DataPlace{},
		"UnsearchedAccount": posture.Unsearched{}, "PostureData": PostureData{}, "PathStep": posture.Step{}, "AttackPath": posture.Way{}, "PathChoke": posture.Choke{}, "ExposureKinds": posture.Kinds{},
		"ExposureGap": posture.AccountGap{}, "ExposureMap": posture.Map{}, "OutsideTry": posture.Tried{}, "OutsideTest": posture.Outcome{}, "PostureFinding": PostureFinding{}} {
		m := regexp.MustCompile(`export interface ` + name + `(?: extends [^{]+)?\s*\{([^}]*)\}`).FindStringSubmatch(src)
		if m == nil {
			t.Errorf("the console type %s is missing", name)
			continue
		}
		ts := map[string]bool{}
		for _, fm := range field.FindAllStringSubmatch(m[1], -1) {
			ts[fm[1]] = fm[2] == "?"
		}
		gf := goFields(reflect.TypeOf(v))
		for k, omit := range gf {
			if opt, ok := ts[k]; !ok || omit && !opt {
				t.Errorf("%s.%s: in the console %v, may be absent %v, in Go it may be absent %v", name, k, ok, opt, omit)
			}
		}
		for k := range ts {
			if _, ok := gf[k]; !ok {
				t.Errorf("%s.%s is not sent by the server", name, k)
			}
		}
	}
}
