// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
)

// awsAsks answers the two AWS requests that moto does not know, the way AWS
// documents them: may this identity do this, and what happened.
func awsAsks(allowed map[string]bool) func(*http.Request, []byte) (answer, bool) {
	return func(r *http.Request, body []byte) (answer, bool) {
		f, _ := url.ParseQuery(string(body))
		if f.Get("Action") == "SimulatePrincipalPolicy" {
			d := "implicitDeny"
			who := f.Get("PolicySourceArn")
			if allowed[who[strings.LastIndex(who, "/")+1:]+" "+f.Get("ActionNames.member.1")] {
				d = "allowed"
			}
			return answer{Status: 200, Type: "text/xml", Body: `<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>` + f.Get("ActionNames.member.1") + `</EvalActionName><EvalDecision>` + d + `</EvalDecision></member></EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>`}, true
		}
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".LookupEvents") {
			return answer{Status: 200, Type: "application/x-amz-json-1.1", Body: `{"Events":[]}`}, true
		}
		return answer{}, false
	}
}

func resolver(hosts map[string][]string) assets.Resolver { return labResolver(hosts) }

type labResolver map[string][]string

func (l labResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, s := range l[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	if out == nil {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func (l labResolver) LookupTXT(_ context.Context, host string) ([]string, error) {
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func cloudRegistry(t *testing.T, b *bench, hosts map[string][]string) *assets.Registry {
	t.Helper()
	reg := assets.New(b.Store.DB)
	reg.Now = func() time.Time { return labNow }
	reg.Resolver = resolver(hosts)
	reg.CloudWorker = false
	assets.RegisterVerifier(assets.KindCloudAccount, &CloudProof{Store: b.Store, Options: b.Options, Verified: func(ctx context.Context) ([]assets.Asset, error) {
		l, err := reg.List(ctx)
		var out []assets.Asset
		for _, a := range l {
			if a.Kind == assets.KindCloudAccount && a.StatusAt(labNow, reg.MachineID) == assets.StatusVerified {
				out = append(out, a)
			}
		}
		return out, err
	}})
	t.Cleanup(func() { assets.RegisterVerifier(assets.KindCloudAccount, nil) })
	return reg
}

func TestREQ_ENT011_CloudRoleProvesOwnership(t *testing.T) {
	ctx := context.Background()
	g, secret := gcpLab(t)
	az := azureLab(t)
	o := labOptions()
	o.HTTP = realHosts(g, az)
	b := newBench(t, o)
	reg := cloudRegistry(t, b, map[string][]string{"shop.lab.example": {"203.0.114.80"}, "other.lab.example": {"203.0.115.1"}})
	refused := func(what, target string, o ...assets.Option) {
		t.Helper()
		if _, err := reg.ScopeCheck(ctx, target, o...); core.CodeOf(err) != core.ExitRefused {
			t.Errorf("%s: %s can be tested (%v)", what, target, err)
		}
	}
	allowed := func(what, target string, o ...assets.Option) {
		t.Helper()
		if _, err := reg.ScopeCheck(ctx, target, o...); err != nil {
			t.Errorf("%s: %s is refused: %v", what, target, err)
		}
	}
	add := func(target string) assets.Asset {
		t.Helper()
		k := assets.KindHost
		if strings.Contains(target, ":") {
			k = assets.KindCloudAccount
		}
		a, err := reg.Add(ctx, assets.AddRequest{Target: target, Kind: k, Env: assets.EnvStaging})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	cloud := add("gcp:" + labProject)
	refused("registered only", "gcp:"+labProject)
	if _, err := reg.Verify(ctx, cloud.ID, assets.MethodCloud); err == nil || !strings.Contains(err.Error(), "kestiro accounts connect") {
		t.Fatalf("an account that is not connected: %v", err)
	}
	r := connectAndCheck(t, b, gcpAccount(""), secret)
	// Reading an account is not owning it: many people can read one.
	if _, err := reg.Verify(ctx, cloud.ID, assets.MethodCloud); err == nil || !strings.Contains(err.Error(), "kestiro-verify") {
		t.Fatalf("reading an account counted as owning it: %v", err)
	}
	refused("read access without the mark", "gcp:"+labProject)
	labels := g.Routes["/v1/projects/"+labProject].(obj)["labels"].(obj)
	g.Mu.Lock()
	labels["kestiro-verify"] = cloud.Token
	g.Mu.Unlock()
	if res, err := reg.Verify(ctx, cloud.ID, assets.MethodAuto); err != nil || !res.Verified {
		t.Fatalf("with the label: %+v %v", res, err)
	}
	allowed("proven", "gcp:"+labProject)

	// A server of the proven account needs no record of its own.
	shop, other := add("shop.lab.example"), add("other.lab.example")
	if _, err := reg.Verify(ctx, other.ID, assets.MethodCloud); err == nil {
		t.Error("a host outside the account was proven through it")
	}
	refused("not a server of the account", "other.lab.example")
	if _, err := reg.Verify(ctx, shop.ID, assets.MethodCloud); err != nil {
		t.Fatalf("a server of the account: %v", err)
	}
	allowed("a server of the account", "shop.lab.example", assets.WithRecheck())
	// Once the server gave up the address, it is somebody else's.
	inst := g.Routes["/compute/v1/projects/"+labProject+"/zones/europe-west3-a/instances/shop-1"].(obj)
	g.Mu.Lock()
	was := inst["networkInterfaces"]
	inst["networkInterfaces"] = list{obj{"accessConfigs": list{obj{"natIP": "203.0.114.99"}}}}
	g.Mu.Unlock()
	refused("the server has a new address", "shop.lab.example", assets.WithRecheck())
	g.Mu.Lock()
	inst["networkInterfaces"] = was
	g.Mu.Unlock()
	if _, err := reg.Verify(ctx, shop.ID, assets.MethodCloud); err != nil {
		t.Fatal(err)
	}

	// Taking the proof away blocks the next test, of the account and of its servers.
	g.Mu.Lock()
	delete(labels, "kestiro-verify")
	g.Mu.Unlock()
	refused("its account is no longer proven", "shop.lab.example", assets.WithRecheck())
	refused("the label was removed", "gcp:"+labProject, assets.WithRecheck())
	g.Mu.Lock()
	labels["kestiro-verify"] = cloud.Token
	g.Mu.Unlock()
	if _, err := reg.Verify(ctx, cloud.ID, assets.MethodAuto); err != nil {
		t.Fatal(err)
	}
	if err := b.Store.DeleteAccount(ctx, r.Account.ID); err != nil {
		t.Fatal(err)
	}
	refused("the account was disconnected", "gcp:"+labProject, assets.WithRecheck())

	// Azure keeps the mark in the tags of the subscription.
	as := add("azure:" + labSubscription)
	connectAndCheck(t, b, azureAccount(""), "app-secret")
	if _, err := reg.Verify(ctx, as.ID, assets.MethodCloud); err == nil {
		t.Error("another person's mark counted")
	}
	az.Mu.Lock()
	az.Routes["/subscriptions/"+labSubscription].(obj)["tags"] = obj{"kestiro-verify": as.Token}
	az.Mu.Unlock()
	if _, err := reg.Verify(ctx, as.ID, assets.MethodCloud); err != nil {
		t.Errorf("azure: %v", err)
	}
	allowed("azure", "azure:"+labSubscription)
}

func TestREQ_ENT011_AWSRoleTagProvesOwnership(t *testing.T) {
	b, a, _ := awsLab(t)
	ctx := context.Background()
	if err := b.Options.Owns(ctx, a, labSecret, "labtoken"); err != nil {
		t.Errorf("the role has the tag: %v", err)
	}
	if err := b.Options.Owns(ctx, a, labSecret, "somebody-elses"); err == nil {
		t.Error("a mark that is not there was accepted")
	}
	a.Ref = "999999999999"
	if err := b.Options.Owns(ctx, a, labSecret, "labtoken"); err == nil || !strings.Contains(err.Error(), "123456789012") {
		t.Errorf("the sign-in of another account was accepted: %v", err)
	}
}

// labCompany connects everything the lab company has.
func labCompany(t *testing.T) (*bench, dome.ProofChecker) {
	t.Helper()
	p, base := newTape(t, "aws", "KESTIRO_TEST_AWS")
	p.hook = awsAsks(map[string]bool{"deploy-bot s3:GetObject": true, "deploy-bot s3:PutObject": true, "deploy-bot secretsmanager:GetSecretValue": true, "web-server s3:GetObject": true, "web-server secretsmanager:GetSecretValue": true, "metrics-vendor s3:GetObject": true, "deploy-bot sts:AssumeRole": true})
	b := newBench(t, Options{HTTP: p.client(), Now: func() time.Time { return labNow.AddDate(1, 0, 0) }})
	connectAndCheck(t, b, awsAccount(base), labSecret)
	b.Options.HTTP = nil
	b.Options.Now = func() time.Time { return labNow }
	b.Store.Now = b.Options.Now
	g, secret := gcpLab(t)
	connectAndCheck(t, b, gcpAccount(g.URL), secret)
	connectAndCheck(t, b, azureAccount(azureLab(t).URL), "app-secret")
	connectAndCheck(t, b, entraAccount(entraLab(t).URL), "app-secret")
	connectAndCheck(t, b, githubAccount(githubLab(t).URL), "gh-token")
	return b, dome.SignedProof(b.trusted())
}

func (b *bench) graph(t *testing.T, check dome.ProofChecker) (*dome.Graph, []*Snapshot) {
	t.Helper()
	ctx := context.Background()
	snaps, err := b.Store.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := b.Store.Proofs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Live(snaps, proofs, check)
	if err != nil {
		t.Fatal(err)
	}
	return g, snaps
}

func pathNames(ways []Way) []string {
	var out []string
	for _, w := range ways {
		s := w.Start
		for _, st := range w.Steps {
			s += " > " + st.ToName
		}
		l := "possible"
		if w.Label == dome.PathEvidenceBacked {
			l = "proven"
		}
		out = append(out, l+": "+s)
	}
	slices.Sort(out)
	return out
}

func TestREQ_EID001_EverySeededPathIsFoundAndLabelled(t *testing.T) {
	b, check := labCompany(t)
	g, snaps := b.graph(t, check)
	if len(Assume(g, snaps)) != 0 {
		t.Error("the lab names its important systems, so nothing may be assumed")
	}
	paths, _ := g.PathsToCriticalLimited(check, 500)
	ways, chokes := Explain(g, Distinct(paths), ClosedBy(snaps))
	got := pathNames(ways)
	t.Logf("%d paths:\n%s", len(got), strings.Join(got, "\n"))
	has := func(label string, parts ...string) {
		t.Helper()
		for _, l := range got {
			ok := strings.HasPrefix(l, label+": ")
			for _, p := range parts {
				ok = ok && strings.Contains(l, p)
			}
			if ok {
				return
			}
		}
		t.Errorf("not found: a %s path through %v", label, parts)
	}
	// Every path that was seeded, with the label it must have.
	has("possible", "Anyone on the internet", "Database shop-db")                                           // an open database still needs a password
	has("possible", "Anyone on the internet", "Server shop-web", "web-server", "Storage lab-customer-data") // the server must be broken into first
	has("possible", "Anyone on the internet", "Function resize-image", "resize", "Secret shop/payment")
	has("possible", "Anyone on the internet", "Kubernetes cluster shop", "Storage lab-orders")
	has("possible", "Anyone on the internet", "deployer", "Storage lab-orders")
	has("possible", "Anyone on the internet", "Server shop-vm", "Storage labsafe")
	has("proven", "Supplier Datadog", "metrics-vendor", "Storage lab-customer-data") // AWS states both steps
	has("proven", "Supplier robot-inc", "Repository lab-org/shop")
	has("possible", "stolen password", "olivia", "Database shop-db")
	has("possible", "stolen password", "Olivia Admin", "Azure account Lab Azure", "Storage labsafe") // from the directory into the cloud
	has("possible", "stolen password", "ben", "Repository lab-org/shop")
	for i := range got {
		if i > 0 && got[i] == got[i-1] {
			t.Errorf("listed twice: %s", got[i])
		}
	}
	for _, w := range ways {
		proven := true
		for _, s := range w.Steps {
			proven = proven && s.Proven
			if s.Text == "" || s.FromName == "" || s.ToName == "" {
				t.Errorf("a step without words: %+v", s)
			}
		}
		if proven != (w.Label == dome.PathEvidenceBacked) {
			t.Errorf("the label %s does not follow from the steps: %+v", w.Label, w.Steps)
		}
	}
	if len(chokes) == 0 {
		t.Error("no step was named whose repair closes several paths")
	}

	// With a record that somebody changed, nothing is proven any more.
	proofs, err := b.Store.Proofs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range proofs {
		f := filepath.Join(p.Record, factsFile)
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, append(raw, ' '), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fresh := dome.SignedProof(b.trusted())
	g, _ = b.graph(t, fresh)
	paths, _ = g.PathsToCriticalLimited(fresh, 500)
	for _, p := range paths {
		if p.Label == dome.PathEvidenceBacked {
			t.Fatalf("a path is proven by a changed record: %v", p.Nodes)
		}
	}
}

func TestREQ_EID001_ProofFromAnotherKeyDoesNotCount(t *testing.T) {
	b, _ := labCompany(t)
	other, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	b.signer = other
	check := dome.SignedProof(b.trusted())
	g, _ := b.graph(t, check)
	paths, _ := g.PathsToCriticalLimited(check, 500)
	if len(paths) == 0 {
		t.Fatal("no paths")
	}
	for _, p := range paths {
		if p.Label == dome.PathEvidenceBacked {
			t.Fatal("a record signed by an unknown key proves a path")
		}
	}
}

// A site with a proven flaw leads on into the cloud account behind it.
func TestREQ_EID001_TestedSiteLeadsIntoTheCloud(t *testing.T) {
	b, check := labCompany(t)
	g, snaps := b.graph(t, check)
	ip := ""
	for _, s := range snaps {
		for _, r := range s.Resources {
			if r.Name == "shop-web" {
				ip = r.Attrs["ip"]
			}
		}
	}
	if ip == "" {
		t.Fatal("the web server has no address")
	}
	proofs, _ := b.Store.Proofs(context.Background())
	site := &dome.Graph{Nodes: []dome.Node{{ID: "internet", Kind: dome.NodeEntry, Name: "Internet"}, {ID: "issue:shop:1", Kind: dome.NodeFinding, Name: "Command injection"}}, Edges: []dome.Edge{{From: "internet", To: "issue:shop:1", Technique: "send a request"}}}
	join := JoinTargets(snaps, proofs, []Target{{Node: "asset:shop", Host: "shop.lab.example", IPs: []string{ip}, Issues: map[string]string{"issue:shop:1": ""}}}, check)
	all, err := dome.Merge(site, g, join)
	if err != nil {
		t.Fatal(err)
	}
	paths, _ := all.PathsToCriticalLimited(check, 1000)
	for _, p := range paths {
		if slices.Contains(p.Nodes, "issue:shop:1") && strings.Contains(p.Target, "lab-customer-data") {
			return
		}
	}
	t.Error("no path from the flaw in the site to the customer data")
}

// The map joins accounts, tested sites, code, findings and controls.
func TestREQ_EID001_MapJoinsEverySource(t *testing.T) {
	ctx := context.Background()
	b, _ := labCompany(t)
	snaps, err := b.Store.Snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ip := ""
	for _, s := range snaps {
		for _, r := range s.Resources {
			if r.Name == "shop-web" {
				ip = r.Attrs["ip"]
			}
		}
	}
	p, err := b.Findings.EnsureProject(ctx, t.TempDir(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Store.DB.ExecContext(ctx, `UPDATE projects SET repo_url='git@github.com:lab-org/shop.git' WHERE id=?`, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Findings.Ingest(ctx, p.ID, "", []findings.Input{{Source: "kestiro", Finding: core.Finding{Kind: "deps", RuleID: "deps-1", Title: "Old library", Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: "go.mod"}}}}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	runs := t.TempDir()
	for name, started := range map[string]string{"old": "2026-12-01T10:00:00Z", "new": "2026-12-10T10:00:00Z"} {
		dir := filepath.Join(runs, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		title := "Command injection"
		if name == "old" {
			title = "Gone since then"
		}
		if err := os.WriteFile(filepath.Join(dir, "pentest-run.json"), []byte(`{"target":"https://shop.lab.example","started_at":"`+started+`","results":[{"title":"`+title+`","cwe":"CWE-78","severity":"critical","label":"verified"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, g, err := b.Map(ctx, MapOptions{Trusted: b.trusted(), Runs: runs, Resolve: func(_ context.Context, h string) []string {
		if h != "shop.lab.example" {
			t.Errorf("looked up %s", h)
		}
		return []string{ip}
	}, Critical: []dome.CriticalSystem{{Name: "Nobody has this"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range g.Nodes {
		if n.Name == "Gone since then" {
			t.Error("an old test of the site is in the map")
		}
	}
	k := m.Kinds
	if k.Entries < 3 || k.Assets == 0 || k.Identities == 0 || k.Software == 0 || k.Findings < 2 || k.Controls < 3 || k.Data == 0 || k.Critical == 0 {
		t.Errorf("the map does not join every source: %+v", k)
	}
	if len(m.Unknown) != 1 || len(m.Assumed) != 0 || m.Accounts != len(snaps) {
		t.Errorf("unknown %v, assumed %v, %d accounts", m.Unknown, m.Assumed, m.Accounts)
	}
	joined, watched := false, false
	for _, w := range m.Paths {
		var l []string
		for _, s := range w.Steps {
			l = append(l, s.ToName)
		}
		line := strings.Join(l, " | ")
		joined = joined || strings.Contains(line, "Command injection") && strings.Contains(line, "shop-web") && strings.Contains(line, "lab-customer-data")
		watched = watched || len(w.Controls) > 0
	}
	if !joined {
		t.Error("no path from the tested site into the cloud")
	}
	if !watched {
		t.Error("no path says which protection is in its way")
	}
}

// Whoever can change a repository can use the cloud role of its automation,
// but only for the repositories that the role names.
func TestREQ_EID001_RepositoryLeadsToTheRoleOfItsAutomation(t *testing.T) {
	aws := &Snapshot{AccountID: "a", Provider: AWS, Ref: "123456789012", Identities: []Identity{{ID: "role", Kind: IDRole, Name: "deploy", Active: true}},
		Grants: []Grant{{Key: "oidc:deploy", Supplier: "GitHub", Kind: "role", Scopes: []string{"repo:lab-org/shop*:ref:refs/heads/main"}, Reaches: []string{"role"}}}}
	gh := &Snapshot{AccountID: "g", Provider: GitHub, Ref: "lab-org", Resources: []Resource{{ID: "github://lab-org/shop", Kind: ResRepo, Name: "lab-org/shop"}, {ID: "github://lab-org/site", Kind: ResRepo, Name: "lab-org/site"}}}
	g := workflows([]*Snapshot{aws, gh}, map[string]AccountProofs{}, func(string) bool { return true })
	if len(g.Edges) != 1 || g.Edges[0].From != "github://lab-org/shop" || g.Edges[0].To != "role" || g.Edges[0].Proof != "" {
		t.Errorf("%+v", g.Edges)
	}
}

func (b *bench) trusted() []ed25519.PublicKey { return []ed25519.PublicKey{b.signer.Pub} }

func TestREQ_EID005_ConfirmedOnlyAfterItWorkedFromOutside(t *testing.T) {
	ctx := context.Background()
	v, secret := gcpLab(t)
	v.Open = map[string]any{"/storage/v1/b/lab-brochures/o": obj{"kind": "storage#objects", "items": list{obj{"name": "price-list-2026.pdf"}}}}
	b := newBench(t, labOptions())
	b.Findings = findings.New(b.Store.DB, findings.Options{Trusted: b.trusted()})
	r := connectAndCheck(t, b, gcpAccount(v.URL), secret)
	i := has(r.Issues, "storage-public", "lab-brochures")
	if i == nil || i.Finding == "" {
		t.Fatal("not found")
	}
	p, err := b.project(ctx, r.Account)
	if err != nil {
		t.Fatal(err)
	}
	level := func() string {
		t.Helper()
		f, err := b.Findings.Get(ctx, p.ID, i.Finding)
		if err != nil {
			t.Fatal(err)
		}
		return string(f.Label)
	}
	if l := level(); l == string(core.LabelVerified) {
		t.Fatalf("a finding is %s before anybody tried it", l)
	}
	no := func(context.Context, string) error { return core.Refused("prove that the account is yours first") }
	n := len(v.Asked)
	if _, err := b.Prove(ctx, r.Account.ID, i.Finding, no); core.CodeOf(err) != core.ExitRefused {
		t.Errorf("tried without proof of ownership: %v", err)
	}
	if len(v.Asked) != n {
		t.Error("a request was sent although the account is not proven")
	}
	yes := func(context.Context, string) error { return nil }
	out, err := b.Prove(ctx, r.Account.ID, i.Finding, yes)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Confirmed || level() != string(core.LabelVerified) {
		t.Fatalf("%+v, %s", out, level())
	}
	raw, err := os.ReadFile(filepath.Join(out.Tried[0].Folder, "exchange.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "price-list") {
		t.Error("the names of the files were kept")
	}
	if rep := evidence.Verify(out.Tried[0].Folder, b.trusted()); rep.Result != evidence.Valid {
		t.Errorf("the proof does not check out: %v", rep.Result)
	}
	// Closed in the meantime: it says so and does not call it wrong.
	v.Open = nil
	out, err = b.Prove(ctx, r.Account.ID, i.Finding, yes)
	if err != nil {
		t.Fatal(err)
	}
	if out.Confirmed || !strings.HasPrefix(out.Message, "Not reproduced") {
		t.Errorf("%+v", out)
	}
}

func TestREQ_EID005_TryingAPortSendsNothing(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan int, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("SSH-2.0-Lab\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _ := c.Read(make([]byte, 100))
		got <- n
	}()
	o := labOptions()
	r, record := o.try(context.Background(), Probe{Address: l.Addr().String(), Way: "tcp"}, Account{})
	if !r.Open || !strings.Contains(record, "SSH-2.0-Lab") {
		t.Errorf("%+v %s", r, record)
	}
	if n := <-got; n != 0 {
		t.Errorf("%d bytes were sent to the server", n)
	}
	l.Close()
	if r, _ := o.try(context.Background(), Probe{Address: l.Addr().String(), Way: "tcp"}, Account{}); r.Open {
		t.Error("a closed port counted as open")
	}
}

func TestREQ_EID014_BreachListsEveryTokenAndGrant(t *testing.T) {
	ctx := context.Background()
	e, g := entraLab(t), githubLab(t)
	// The same company has an app in Entra and two in GitHub.
	sps := e.Routes["/v1.0/servicePrincipals"].(obj)
	sps["value"] = append(sps["value"].(list), obj{"id": "sp-robot", "appId": "app-robot", "displayName": "Code Robot Sign-in", "appOwnerOrganizationId": "99999999-0000-0000-0000-000000000009", "verifiedPublisher": obj{"displayName": "Robot Inc"}, "homepage": "https://app.coderobot.example"})
	gr := e.Routes["/v1.0/oauth2PermissionGrants"].(obj)
	gr["value"] = append(gr["value"].(list), obj{"clientId": "sp-robot", "consentType": "AllPrincipals", "scope": "User.Read.All offline_access"})
	g.Routes["/orgs/lab-org/hooks"] = list{obj{"id": 9, "active": true, "created_at": "2024-01-01T00:00:00Z", "events": list{"push"}, "config": obj{"url": "https://hooks.coderobot.example/push"}}}
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list{
			obj{"Name": "CodeRobot", "Title": "Code Robot", "Domain": "coderobot.example", "BreachDate": "2026-12-01", "AddedDate": "2026-12-14T08:00:00Z", "DataClasses": list{"Access tokens"}},
			obj{"Name": "Unrelated", "Title": "Unrelated Shop", "Domain": "unrelated.example", "BreachDate": "2026-12-01", "AddedDate": "2026-12-14T08:00:00Z"},
			obj{"Name": "Robot", "Title": "Robo", "Domain": "robo.example", "BreachDate": "2026-12-01", "AddedDate": "2026-12-14T08:00:00Z"},
			obj{"Name": "Acme", "Title": "Acme", "Domain": "acme.example", "BreachDate": "2026-12-01", "AddedDate": "2026-12-14T08:00:00Z", "IsFabricated": true}})
	}))
	defer feed.Close()
	b := newBench(t, labOptions())
	en := connectAndCheck(t, b, entraAccount(e.URL), "app-secret")
	gh := connectAndCheck(t, b, githubAccount(g.URL), "gh-token")
	news, err := b.Store.UpdateBreaches(ctx, b.Options, feed.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(news) != 1 || news[0].Supplier != "Code Robot" {
		t.Fatalf("only the supplier that is connected counts: %+v", news)
	}
	if again, err := b.Store.UpdateBreaches(ctx, b.Options, feed.URL); err != nil || len(again) != 0 {
		t.Errorf("the same news came twice: %v %v", again, err)
	}
	var got []string
	for _, r := range []*Result{en, gh} {
		r2, err := b.Check(ctx, r.Account.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range r2.Issues {
			if i.Check != "supplier-breach" {
				continue
			}
			got = append(got, i.Name)
			if fix := strings.ToLower(strings.Join(i.Fix, " ")); !strings.Contains(fix, "revoke") && !strings.Contains(fix, "uninstall") && !strings.Contains(fix, "delete") {
				t.Errorf("%s does not say how to take the access away: %v", i.Name, i.Fix)
			}
			if i.Finding == "" {
				t.Errorf("%s is no finding", i.Name)
			}
		}
	}
	slices.Sort(got)
	t.Logf("to revoke: %v", got)
	if len(got) != 3 {
		t.Errorf("the supplier has three ways in, %d are listed: %v", len(got), got)
	}
	sup, err := b.Store.Suppliers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range sup {
		if len(s.Breaches) > 0 {
			n += len(s.Grants)
		}
	}
	if n != 3 {
		t.Errorf("the supplier list shows %d ways in: %+v", n, sup)
	}
	if err := b.Store.CloseBreach(ctx, news[0].ID, "olivia"); err != nil {
		t.Fatal(err)
	}
	r2, err := b.Check(ctx, gh.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantNone(t, r2.Issues, "supplier-breach", "")
}

func TestREQ_EID014_ChangesOfSupplierAccessAreKept(t *testing.T) {
	ctx := context.Background()
	g := githubLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, githubAccount(g.URL), "gh-token")
	first, err := b.Store.Changes(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	inst := g.Routes["/orgs/lab-org/installations"].(obj)["installations"].(list)
	inst[0].(obj)["permissions"] = obj{"contents": "read", "metadata": "read"}
	g.Routes["/orgs/lab-org/hooks"] = list{}
	if _, err := b.Check(ctx, r.Account.ID); err != nil {
		t.Fatal(err)
	}
	all, err := b.Store.Changes(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, c := range all[:len(all)-len(first)] {
		kinds = append(kinds, c.Kind+" "+c.App)
	}
	s := strings.Join(kinds, "; ")
	if !strings.Contains(s, "changed Code Robot") || !strings.Contains(s, "removed ") {
		t.Errorf("changes: %s", s)
	}
}

func TestREQ_EID004_AWSSignInLogIsRead(t *testing.T) {
	p, base := newTape(t, "aws", "KESTIRO_TEST_AWS")
	now := labNow.AddDate(1, 0, 0)
	asks := awsAsks(nil)
	event := func(at time.Duration, name, user, ip string, more obj) obj {
		e := obj{"eventTime": now.Add(-at).Format(time.RFC3339), "eventName": name, "sourceIPAddress": ip, "userAgent": "aws-cli/2", "userIdentity": obj{"type": "IAMUser", "userName": user, "arn": "arn:aws:iam::123456789012:user/" + user}}
		for k, v := range more {
			e[k] = v
		}
		raw, _ := json.Marshal(e)
		return obj{"EventId": name + ip, "EventName": name, "EventTime": now.Add(-at).Unix(), "Username": user, "CloudTrailEvent": string(raw)}
	}
	p.hook = func(r *http.Request, body []byte) (answer, bool) {
		if !strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".LookupEvents") {
			return asks(r, body)
		}
		var l list
		switch {
		case strings.Contains(string(body), `"AttachUserPolicy"`):
			l = list{event(60*time.Hour, "AttachUserPolicy", "olivia", "198.51.100.7", obj{"requestParameters": obj{"userName": "peter", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}})}
		case strings.Contains(string(body), `"Username"`), strings.Contains(string(body), `"AccessKeyId"`):
			l = list{event(3*time.Hour, "ListBuckets", "deploy-bot", "192.0.2.55", nil), event(2*time.Hour, "ListBuckets", "deploy-bot", "203.0.113.6", nil)}
		}
		b, _ := json.Marshal(obj{"Events": l})
		return answer{Status: 200, Type: "application/x-amz-json-1.1", Body: string(b)}, true
	}
	b := newBench(t, Options{HTTP: p.client(), Now: func() time.Time { return now }})
	a := awsAccount(base)
	a.Config.ChangeWindow = "Mon-Fri 09:00-17:00"
	a.Config.Agents, a.Config.AgentHosts = []string{"deploy-bot"}, map[string][]string{"deploy-bot": {"203.0.113.0/24"}}
	r := connectAndCheck(t, b, a, labSecret)
	wantIssues(t, r.Issues, [][2]string{{"signal-admin", "peter"}, {"signal-agent", "deploy-bot"}})
}
