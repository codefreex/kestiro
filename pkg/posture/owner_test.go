// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// realHosts sends the requests for the vendors' own addresses to the lab, so
// that nothing in the settings of an account differs from a real one.
func realHosts(vs ...*vendor) *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		h := r.URL.Hostname()
		for _, v := range vs {
			google := strings.HasSuffix(v.Auth, "gcp-token")
			if google != strings.HasSuffix(h, ".googleapis.com") || !google && !strings.HasSuffix(h, ".azure.com") && !strings.HasSuffix(h, ".microsoftonline.com") {
				continue
			}
			u, err := url.Parse(v.URL)
			if err != nil {
				return nil, err
			}
			r2 := r.Clone(r.Context())
			r2.URL.Scheme, r2.URL.Host, r2.Host = u.Scheme, u.Host, u.Host
			return http.DefaultTransport.RoundTrip(r2)
		}
		return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
	})}
}

func ips(l ...string) (out []net.IP) {
	for _, s := range l {
		out = append(out, net.ParseIP(s))
	}
	return out
}

// A server that anybody can start can claim any account and any address. What
// it says must never open an address on the internet for tests.
func TestREQ_ENT011_ATestServerProvesNothingOnTheInternet(t *testing.T) {
	ctx := context.Background()
	g, secret := gcpLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(g.URL), secret) // it claims to be the project lab-shop
	p := &CloudProof{Store: b.Store, Options: b.Options, Verified: func(context.Context) ([]assets.Asset, error) {
		return []assets.Asset{{Kind: assets.KindCloudAccount, Value: "gcp:" + labProject, Token: "labtoken"}}, nil
	}}
	host := assets.Asset{Kind: assets.KindHost, Value: "victim.example", Host: "victim.example"}
	if err := p.VerifyHost(ctx, host, ips("203.0.114.80")); err == nil || !strings.Contains(err.Error(), "test address") {
		t.Errorf("a server on this computer opened somebody's address: %v", err)
	}
	// The same server at any other address does not even prove the account.
	for _, addr := range []string{"https://cloud.attacker.example", "https://203.0.114.7"} {
		a := r.Account
		a.Config.BaseURL = addr
		n := len(g.Asked)
		if err := b.Options.Owns(ctx, a, secret, "labtoken"); err == nil || !strings.Contains(err.Error(), "another address") {
			t.Errorf("%s proved the account: %v", addr, err)
		}
		if len(g.Asked) != n {
			t.Error("it was asked although its answer cannot count")
		}
	}
	// Nor does it make Kestiro connect to the addresses it names.
	sn, err := b.Store.Snapshot(ctx, r.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range sn.Issues {
		for _, pr := range ProbesFor(sn, r.Account, i) {
			err := b.Options.stillOurs(ctx, r.Account, secret, sn, pr)
			if i.Check == "storage-public" && err != nil {
				t.Errorf("the test server itself can be tried: %v", err)
			}
			if i.Check != "storage-public" && err == nil {
				t.Errorf("%s would be tried", pr.Address)
			}
		}
	}
}

func TestREQ_ENT011_EveryAddressOfAHostMustBeYours(t *testing.T) {
	ctx := context.Background()
	g, secret := gcpLab(t)
	o := labOptions()
	o.HTTP = realHosts(g)
	b := newBench(t, o)
	connectAndCheck(t, b, gcpAccount(""), secret)
	p := &CloudProof{Store: b.Store, Options: b.Options, Verified: func(context.Context) ([]assets.Asset, error) {
		return []assets.Asset{{Kind: assets.KindCloudAccount, Value: "gcp:" + labProject, Token: "labtoken"}}, nil
	}}
	host := assets.Asset{Kind: assets.KindHost, Value: "shop.lab.example", Host: "shop.lab.example"}
	if err := p.VerifyHost(ctx, host, ips("203.0.114.80")); err != nil {
		t.Errorf("the server of the account: %v", err)
	}
	if err := p.VerifyHost(ctx, host, ips("203.0.114.80", "198.51.100.77")); err == nil || !strings.Contains(err.Error(), "198.51.100.77") {
		t.Errorf("one of two addresses is somebody else's: %v", err)
	}
	if err := p.VerifyHost(ctx, host, nil); err == nil {
		t.Error("a host without an address was proven")
	}
	// The proof of the account is asked for again as well.
	g.Mu.Lock()
	g.Routes["/v1/projects/"+labProject].(obj)["labels"] = obj{}
	g.Mu.Unlock()
	if err := p.VerifyHost(ctx, host, ips("203.0.114.80")); err == nil || !strings.Contains(err.Error(), "no longer proven") {
		t.Errorf("the label is gone, but its server is still open for tests: %v", err)
	}
}

// Addresses and names are given to others once they are free. Before Kestiro
// connects to one, the vendor must say that it is still in the account.
func TestREQ_ENT011_WhatTheAccountGaveUpIsNotTried(t *testing.T) {
	ctx := context.Background()
	g, secret := gcpLab(t)
	az := azureLab(t)
	asked := map[string]int{}
	o := labOptions()
	next := realHosts(g, az)
	o.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") == "" && r.Method == http.MethodGet {
			asked[r.URL.Host+r.URL.Path]++
		}
		return next.Transport.RoundTrip(r)
	})}
	b := newBench(t, o)
	b.Findings = findings.New(b.Store.DB, findings.Options{Trusted: b.trusted()})
	r := connectAndCheck(t, b, gcpAccount(""), secret)
	yes := func(context.Context, string) error { return nil }
	i := has(r.Issues, "storage-public", "lab-brochures")
	if i == nil {
		t.Fatal("not found")
	}
	if out, err := b.Prove(ctx, r.Account.ID, i.Finding, yes); err != nil || !strings.HasPrefix(out.Message, "Not reproduced") {
		t.Errorf("%+v %v", out, err)
	}
	if asked["storage.googleapis.com/storage/v1/b/lab-brochures/o"] != 1 {
		t.Errorf("a stranger's requests: %v", asked)
	}
	// Somebody deleted the bucket. The name is free, and may be a stranger's.
	g.Mu.Lock()
	items := g.Routes["/storage/v1/b"].(obj)
	items["items"] = items["items"].(list)[:1]
	g.Mu.Unlock()
	out, err := b.Prove(ctx, r.Account.ID, i.Finding, yes)
	if err != nil {
		t.Fatal(err)
	}
	if out.Confirmed || !strings.HasPrefix(out.Message, "Not tried: ") || asked["storage.googleapis.com/storage/v1/b/lab-brochures/o"] != 1 {
		t.Errorf("%+v, %v", out, asked)
	}

	// Servers and databases: the vendor is asked for the address.
	sn, err := b.Store.Snapshot(ctx, r.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	probe := func(check, name string) Probe {
		t.Helper()
		l := ProbesFor(sn, r.Account, *has(sn.Issues, check, name))
		if len(l) == 0 {
			t.Fatalf("%s cannot be tried", check)
		}
		return l[0]
	}
	server, sql := probe("network-admin", "allow-ssh"), probe("database-public", "orders-db")
	for _, p := range []Probe{server, sql} {
		if err := b.Options.stillOurs(ctx, r.Account, secret, sn, p); err != nil {
			t.Errorf("%s belongs to the account: %v", p.Address, err)
		}
	}
	g.Mu.Lock()
	g.Routes["/compute/v1/projects/"+labProject+"/zones/europe-west3-a/instances/shop-1"].(obj)["networkInterfaces"] = list{}
	g.Routes["/v1/projects/"+labProject+"/instances"] = obj{}
	g.Mu.Unlock()
	for _, p := range []Probe{server, sql} {
		if err := b.Options.stillOurs(ctx, r.Account, secret, sn, p); err == nil {
			t.Errorf("%s was given up, but would be tried", p.Address)
		}
	}

	// The same on Azure.
	ra := connectAndCheck(t, b, azureAccount(""), "app-secret")
	if sn, err = b.Store.Snapshot(ctx, ra.Account.ID); err != nil {
		t.Fatal(err)
	}
	r = ra
	server, sql = probe("network-admin", "shop-nsg"), probe("database-public", "lab-sql")
	files := probe("storage-public", "labfiles/images")
	for _, p := range []Probe{server, sql, files} {
		if err := b.Options.stillOurs(ctx, ra.Account, "app-secret", sn, p); err != nil {
			t.Errorf("%s belongs to the account: %v", p.Address, err)
		}
	}
	az.Mu.Lock()
	for _, k := range []string{"Microsoft.Network/publicIPAddresses", "Microsoft.Sql/servers", "Microsoft.Storage/storageAccounts"} {
		az.Routes["/subscriptions/"+labSubscription+"/providers/"+k] = obj{"value": list{}}
	}
	az.Mu.Unlock()
	for _, p := range []Probe{server, sql, files} {
		if err := b.Options.stillOurs(ctx, ra.Account, "app-secret", sn, p); err == nil {
			t.Errorf("%s was given up, but would be tried", p.Address)
		}
	}
}

func TestREQ_ENT011_AWSIsAskedBeforeAnAddressIsTried(t *testing.T) {
	b, a, _ := awsLab(t)
	ctx := context.Background()
	a, err := b.Connect(ctx, a, labSecret, b.put)
	if err != nil {
		t.Fatal(err)
	}
	r, err := b.Check(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	sn, err := b.Store.Snapshot(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	bucket := has(r.Issues, "storage-public", "")
	if bucket == nil {
		t.Fatal("no public bucket")
	}
	p := ProbesFor(sn, a, *bucket)[0]
	if err := b.Options.stillOurs(ctx, a, labSecret, sn, p); err != nil {
		t.Errorf("the bucket belongs to the account: %v", err)
	}
	sn.resource(p.To).Name = "somebody-elses-bucket"
	if err := b.Options.stillOurs(ctx, a, labSecret, sn, p); err == nil {
		t.Error("a bucket that is not in the account would be tried")
	}
	// Reading a bucket does not show that strangers can write to it.
	if w := has(r.Issues, "storage-public-write", ""); w != nil && len(ProbesFor(sn, a, *w)) != 0 {
		t.Error("that strangers can write would be confirmed by reading")
	}
	// Both kinds of load balancers are read, with the servers behind them, and
	// asked for again by the interface of their kind.
	for name, classic := range map[string]string{"shop": "", "old-shop": "yes"} {
		var lb *Resource
		for i := range sn.Resources {
			if x := &sn.Resources[i]; x.Attrs["balancer"] == "yes" && x.Name == name {
				lb = x
			}
		}
		if lb == nil || lb.Attrs["classic"] != classic || len(lb.Ports) == 0 {
			t.Errorf("load balancer %s: %+v", name, lb)
			continue
		}
		if !slices.ContainsFunc(sn.Access, func(x Access) bool {
			to := sn.resource(x.To)
			return x.From == lb.ID && to != nil && to.Name == "shop-web"
		}) {
			t.Errorf("%s does not lead to its server", name)
		}
		if ips, err := b.Options.stillThere(ctx, a, labSecret, lb, Target{Host: lb.Attrs["host"], IPs: []string{"198.51.100.9"}}); err != nil || len(ips) != 1 {
			t.Errorf("%s was not found again: %v %v", name, ips, err)
		}
		if ips, err := b.Options.stillThere(ctx, a, labSecret, lb, Target{Host: "somebody-else.example", IPs: []string{"198.51.100.9"}}); err == nil {
			t.Errorf("%s has another name now, but would be tried at %v", name, ips)
		}
	}
}

// A stored sign-in, or the one of this computer, goes to the vendor only.
func TestREQ_CON008_SignInsAreNotSentToAnotherAddress(t *testing.T) {
	ctx := context.Background()
	v := githubLab(t)
	b := newBench(t, labOptions())
	a, err := b.Connect(ctx, githubAccount(v.URL), "gh-token", b.put)
	if err != nil {
		t.Fatal(err)
	}
	other := posturetestServer(t)
	moved := a
	moved.Config.BaseURL = other.URL
	if _, err := b.Connect(ctx, moved, "", b.put); core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "sign-in again") {
		t.Errorf("the stored token may go to another address: %v", err)
	}
	again := githubAccount(other.URL) // as the command line does it
	if _, err := b.Connect(ctx, again, "", b.put); core.CodeOf(err) != core.ExitRefused {
		t.Errorf("the stored token may go to another address: %v", err)
	}
	if len(other.Asked) != 0 {
		t.Errorf("the other address was asked: %v", other.Asked)
	}
	same := a
	same.Name = "New name"
	if _, err := b.Connect(ctx, same, "", b.put); err != nil {
		t.Errorf("a new name needs no new token: %v", err)
	}

	b.Options.GitHubToken = func(context.Context) (string, error) {
		t.Error("the token of this computer was asked for")
		return "computer-token", nil
	}
	b.Options.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		t.Errorf("a request to %s", r.URL.Host)
		return nil, http.ErrHandlerTimeout
	})}
	for _, x := range []Account{{Provider: GitHub, Ref: "other-org"}, {Provider: GCP, Ref: "other-project"}, {Provider: AWS, Ref: "123456789012"}, {Provider: Azure, Ref: "bbbbbbbb-0000-0000-0000-000000000001", Config: Config{UseCLI: true}}} {
		x.Config.BaseURL = "https://collector.example"
		if _, err := b.Connect(ctx, x, "", b.put); err == nil || !strings.Contains(err.Error(), "sign-in of its own") {
			t.Errorf("%s: %v", x.Provider, err)
		}
	}
}

func posturetestServer(t *testing.T) *vendor { return githubLab(t) }

func TestREQ_CON008_AWSKeyIsTakenAsItComes(t *testing.T) {
	for _, raw := range []string{"KEY|SECRET/x+y=", " KEY | SECRET/x+y= \n", "KEY\r\nSECRET/x+y=\r\n", "\ufeffAccess key ID,Secret access key\r\nKEY,SECRET/x+y=\r\n"} {
		if s, err := PackSecret(AWS, raw); err != nil || s != "KEY|SECRET/x+y=" {
			t.Errorf("%q: %q %v", raw, s, err)
		}
	}
	for _, raw := range []string{"KEY", "KEY|", "a b c"} {
		if s, err := PackSecret(AWS, raw); err == nil {
			t.Errorf("%q was taken as %q", raw, s)
		}
	}
	// A broken key is never replaced by the sign-in of this computer.
	o := labOptions()
	t.Setenv("AWS_ACCESS_KEY_ID", "MINE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "MINE")
	x, err := newAWS(Account{Provider: AWS, Ref: "123456789012"}, "KEY", o)
	if err != nil {
		t.Fatal(err)
	}
	if cr, err := x.baseCreds(context.Background()); err == nil {
		t.Errorf("signed in as %s", cr.id)
	}
}

func TestREQ_CON008_SetupTextsTakeNoCommands(t *testing.T) {
	for _, bad := range []string{"x; rm -rf ~", "$(id)", "a`id`", "a\nb", "a b", "'", "-rf"} {
		for _, p := range Providers {
			for _, st := range SetupFor(SetupInput{Provider: p, Ref: bad, ExternalID: bad}).Steps {
				for _, c := range st.Copy {
					if bad != "'" && bad != "-rf" && bad != "a b" && strings.Contains(c.Text, bad) {
						t.Errorf("%s: %q is in a command to copy", p, bad)
					}
				}
			}
		}
	}
	ok := false
	for _, st := range SetupFor(SetupInput{Provider: GCP, Ref: "my-project-123"}).Steps {
		for _, c := range st.Copy {
			ok = ok || strings.Contains(c.Text, "--project my-project-123")
		}
	}
	if !ok {
		t.Error("the project is not filled in")
	}
}

func TestREQ_CON008_DisconnectForgetsTheRecords(t *testing.T) {
	ctx := context.Background()
	g, secret := gcpLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(g.URL), secret)
	dir := b.proofDir(r.Account)
	if l, _ := filepath.Glob(filepath.Join(dir, "check-*")); len(l) != 1 {
		t.Fatalf("records: %v", l)
	}
	if _, err := b.Disconnect(ctx, r.Account.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("what the account looked like is still on the disk: %v", err)
	}
}
