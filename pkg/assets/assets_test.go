// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package assets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// fakeResolver answers from maps. Each host may have a sequence of answers
// so DNS rebinding (a changing answer) can be simulated.
type fakeResolver struct {
	mu    sync.Mutex
	ips   map[string][][]string
	txt   map[string][]string
	calls map[string]int
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{ips: map[string][][]string{}, txt: map[string][]string{}, calls: map[string]int{}}
}

func (f *fakeResolver) setIPs(host string, answers ...[]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ips[host] = answers
}

func (f *fakeResolver) setTXT(name string, recs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(recs) == 0 {
		delete(f.txt, name)
		return
	}
	f.txt[name] = recs
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seq, ok := f.ips[host]
	if !ok || len(seq) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	n := f.calls[host]
	f.calls[host] = n + 1
	if n >= len(seq) {
		n = len(seq) - 1
	}
	var out []net.IPAddr
	for _, s := range seq[n] {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	return out, nil
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.txt[name]; ok {
		return r, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// fakeFetcher serves proof files from a map keyed by URL.
type fakeFetcher struct {
	mu    sync.Mutex
	files map[string]string
	seen  []string
}

func (f *fakeFetcher) Fetch(_ context.Context, u *url.URL, ip net.IP) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, u.String()+"@"+ip.String())
	if b, ok := f.files[u.String()]; ok {
		return []byte(b), nil
	}
	return nil, fmt.Errorf("the server answered with status 404")
}

type fixture struct {
	reg *Registry
	res *fakeResolver
	fet *fakeFetcher
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	f := &fixture{res: newFakeResolver(), fet: &fakeFetcher{files: map[string]string{}}, now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	f.reg = &Registry{db: db, Resolver: f.res, Fetcher: f.fet, MachineID: "machine-a"}
	f.reg.Now = func() time.Time { return f.now }
	return f
}

func (f *fixture) add(t *testing.T, target string, k Kind, e Env) Asset {
	t.Helper()
	a, err := f.reg.Add(context.Background(), AddRequest{Target: target, Kind: k, Env: e})
	if err != nil {
		t.Fatalf("add %s: %v", target, err)
	}
	return a
}

func (f *fixture) verifyDNS(t *testing.T, a Asset) {
	t.Helper()
	f.res.setTXT(a.Host, "v=spf1 -all", a.ProofRecord())
	if _, err := f.reg.Verify(context.Background(), a.ID, MethodDNS); err != nil {
		t.Fatalf("verify %s: %v", a.Value, err)
	}
}

func wantRefusal(t *testing.T, err error, reason Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected refusal %s, got allowed", reason)
	}
	if core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("expected exit code %d, got %d (%v)", core.ExitRefused, core.CodeOf(err), err)
	}
	r, ok := AsRefusal(err)
	if !ok {
		t.Fatalf("expected *Refusal, got %T: %v", err, err)
	}
	if r.Reason != reason {
		t.Fatalf("expected reason %s, got %s: %s", reason, r.Reason, r.Msg)
	}
}

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in       string
		wantErr  bool
		host     string
		port     int
		path     string
		ident    string
		kind     Kind
		hadCreds bool
	}{
		{in: "example.com", host: "example.com", kind: KindDomain},
		{in: "Example.COM.", host: "example.com", kind: KindDomain},
		{in: "https://staging.example.com", host: "staging.example.com", kind: KindHost},
		{in: "https://staging.example.com/", host: "staging.example.com", kind: KindHost},
		{in: "https://staging.example.com:8443/app/", host: "staging.example.com", port: 8443, path: "/app", kind: KindURL},
		{in: "10.0.0.5", host: "10.0.0.5", kind: KindHost},
		{in: "10.0.0.5:8080", host: "10.0.0.5", port: 8080, kind: KindHost},
		{in: "[::1]:3000", host: "::1", port: 3000, kind: KindHost},
		{in: "[fd00:ec2::254]", host: "fd00:ec2::254", kind: KindHost},
		{in: "aws:123456789012", ident: "aws:123456789012", kind: KindCloudAccount},
		{in: "postgres://admin:s3cret@db.example.com:5432/shop", host: "db.example.com", port: 5432, path: "/shop", kind: KindDB, hadCreds: true},
		{in: "2852039166", wantErr: true},          // decimal form of 169.254.169.254
		{in: "0xa9fea9fe", wantErr: true},          // hex form
		{in: "0251.0376.0251.0376", wantErr: true}, // octal form
		{in: "exa mple.com", wantErr: true},
		{in: "bücher.de", wantErr: true},
		{in: "example.com/path", wantErr: true},
		{in: "", wantErr: true},
		{in: "https://example.com:99999", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseTarget(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Host != tc.host || got.Port != tc.port || got.Path != tc.path || got.Ident != tc.ident {
				t.Fatalf("got host=%q port=%d path=%q ident=%q", got.Host, got.Port, got.Path, got.Ident)
			}
			if k := InferKind(got); k != tc.kind {
				t.Fatalf("kind = %s, want %s", k, tc.kind)
			}
			if got.HadCredentials != tc.hadCreds {
				t.Fatalf("HadCredentials = %v", got.HadCredentials)
			}
			if strings.Contains(got.String(), "s3cret") {
				t.Fatalf("credentials leaked into %q", got.String())
			}
		})
	}
}

func TestClassifyIP(t *testing.T) {
	tests := []struct {
		ip   string
		want AddrClass
	}{
		{"169.254.169.254", ClassMetadata},
		{"::ffff:169.254.169.254", ClassMetadata},
		{"64:ff9b::a9fe:a9fe", ClassMetadata}, // NAT64 form
		{"2002:a9fe:a9fe::1", ClassMetadata},  // 6to4 form
		{"fd00:ec2::254", ClassMetadata},
		{"169.254.170.2", ClassMetadata},
		{"100.100.100.200", ClassMetadata},
		{"169.254.10.1", ClassLinkLocal},
		{"fe80::1", ClassLinkLocal},
		{"127.0.0.1", ClassLoopback},
		{"127.8.9.10", ClassLoopback},
		{"::1", ClassLoopback},
		{"10.1.2.3", ClassPrivate},
		{"172.16.0.1", ClassPrivate},
		{"172.31.255.255", ClassPrivate},
		{"192.168.1.1", ClassPrivate},
		{"100.64.0.1", ClassPrivate},
		{"fd12:3456::1", ClassPrivate},
		{"0.0.0.0", ClassUnspecified},
		{"::", ClassUnspecified},
		{"0.1.2.3", ClassUnspecified},
		{"224.0.0.1", ClassReserved},
		{"255.255.255.255", ClassReserved},
		{"192.0.2.10", ClassReserved},
		{"2001:db8::1", ClassReserved},
		{"8.8.8.8", ClassPublic},
		{"172.32.0.1", ClassPublic},
		{"2606:4700::1111", ClassPublic},
	}
	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			if got := ClassifyIP(net.ParseIP(tc.ip)); got != tc.want {
				t.Fatalf("ClassifyIP(%s) = %s, want %s", tc.ip, got, tc.want)
			}
		})
	}
}

func TestREQ_ENT011_UnverifiedTargetRefusedUntilProven(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.res.setIPs("staging.example.com", []string{"203.0.114.10"})
	a := f.add(t, "https://staging.example.com", "", EnvStaging)
	if a.Kind != KindHost || a.Value != "staging.example.com" || len(a.Token) != 32 {
		t.Fatalf("unexpected asset %+v", a)
	}

	_, err := f.reg.ScopeCheck(ctx, "https://staging.example.com/login")
	wantRefusal(t, err, ReasonNotVerified)

	// Wrong token in DNS is not a proof.
	f.res.setTXT("staging.example.com", TXTPrefix+"0000")
	if _, err := f.reg.Verify(ctx, "staging.example.com", MethodDNS); err == nil {
		t.Fatal("verification with a wrong token must fail")
	}
	_, err = f.reg.ScopeCheck(ctx, "https://staging.example.com/login")
	wantRefusal(t, err, ReasonNotVerified)

	f.verifyDNS(t, a)
	d, err := f.reg.ScopeCheck(ctx, "https://staging.example.com/login")
	if err != nil {
		t.Fatalf("verified asset refused: %v", err)
	}
	if d.PinnedIP.String() != "203.0.114.10" || d.Env != EnvStaging || d.NonDestructiveOnly {
		t.Fatalf("unexpected decision %+v", d)
	}
}

func TestREQ_ENT011_ProofMethods(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		kind    Kind
		setup   func(f *fixture, a Asset)
		method  Method
		wantOK  bool
		wantPrf ProofMethod
	}{
		{
			name: "dns txt on host", target: "app.example.com", kind: KindHost, method: MethodAuto, wantOK: true, wantPrf: ProofDNS,
			setup: func(f *fixture, a Asset) { f.res.setTXT("app.example.com", a.ProofRecord()) },
		},
		{
			name: "dns txt on _kestiro-verify name", target: "cdn.example.com", kind: KindHost, method: MethodDNS, wantOK: true, wantPrf: ProofDNS,
			setup: func(f *fixture, a Asset) { f.res.setTXT("_kestiro-verify.cdn.example.com", a.ProofRecord()) },
		},
		{
			name: "https file", target: "https://shop.example.com", kind: "", method: MethodAuto, wantOK: true, wantPrf: ProofFile,
			setup: func(f *fixture, a Asset) {
				f.res.setIPs("shop.example.com", []string{"203.0.114.20"})
				f.fet.files["https://shop.example.com/.well-known/kestiro-verify.txt"] = "# kestiro\n" + a.ProofRecord() + "\n"
			},
		},
		{
			name: "file with bare token", target: "https://api.example.com:8443/v1", kind: "", method: MethodFile, wantOK: true, wantPrf: ProofFile,
			setup: func(f *fixture, a Asset) {
				f.res.setIPs("api.example.com", []string{"203.0.114.21"})
				f.fet.files["https://api.example.com:8443/.well-known/kestiro-verify.txt"] = a.Token
			},
		},
		{
			name: "file refused on metadata address", target: "https://evil.example.com", method: MethodFile, wantOK: false,
			setup: func(f *fixture, a Asset) {
				f.res.setIPs("evil.example.com", []string{"169.254.169.254"})
				f.fet.files["https://evil.example.com/.well-known/kestiro-verify.txt"] = a.ProofRecord()
			},
		},
		{
			name: "file refused on private address outside a lab", target: "https://intranet.example.com", method: MethodFile, wantOK: false,
			setup: func(f *fixture, a Asset) {
				f.res.setIPs("intranet.example.com", []string{"10.0.0.8"})
				f.fet.files["https://intranet.example.com/.well-known/kestiro-verify.txt"] = a.ProofRecord()
			},
		},
		{
			name: "file refused on shared hosting root", target: "https://github.io", kind: KindHost, method: MethodFile, wantOK: false,
			setup: func(f *fixture, a Asset) {
				f.res.setIPs("github.io", []string{"185.199.108.153"})
				f.fet.files["https://github.io/.well-known/kestiro-verify.txt"] = a.ProofRecord()
			},
		},
		{
			name: "domain needs dns in auto mode", target: "example.org", kind: KindDomain, method: MethodAuto, wantOK: false,
			setup: func(f *fixture, a Asset) {
				f.res.setIPs("example.org", []string{"203.0.114.30"})
				f.fet.files["https://example.org/.well-known/kestiro-verify.txt"] = a.ProofRecord()
			},
		},
		{
			name: "cloud account without connector", target: "aws:123456789012", method: MethodAuto, wantOK: false,
			setup: func(*fixture, Asset) {},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			a := f.add(t, tc.target, tc.kind, EnvStaging)
			tc.setup(f, a)
			res, err := f.reg.Verify(context.Background(), a.ID, tc.method)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("verify: %v (%+v)", err, res)
				}
				if res.Asset.ProofMethod != tc.wantPrf {
					t.Fatalf("proof = %s, want %s", res.Asset.ProofMethod, tc.wantPrf)
				}
				if got := res.Asset.ExpiresAt().Sub(res.Asset.VerifiedAt); got != ReverifyAfter {
					t.Fatalf("expiry window %v", got)
				}
				return
			}
			if err == nil || core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("expected refusal, got %v", err)
			}
			got, _ := f.reg.Get(context.Background(), a.ID)
			if got.ProofMethod != ProofNone || !got.VerifiedAt.IsZero() || got.LastError == "" {
				t.Fatalf("failed verification must leave the asset unproven with a reason: %+v", got)
			}
		})
	}
}

type stubVerifier struct{ err error }

func (s stubVerifier) Verify(context.Context, Asset) (ProofMethod, error) {
	return ProofCloudRole, s.err
}

func TestREQ_ENT011_CloudAccountVerifier(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(t, "aws:123456789012", "", EnvStaging)
	if _, err := f.reg.ScopeCheck(ctx, "aws:123456789012"); err == nil {
		t.Fatal("unverified cloud account allowed")
	}
	RegisterVerifier(KindCloudAccount, stubVerifier{})
	t.Cleanup(func() {
		verifierMu.Lock()
		delete(verifiers, KindCloudAccount)
		verifierMu.Unlock()
	})
	if _, err := f.reg.Verify(ctx, a.ID, MethodAuto); err != nil {
		t.Fatalf("verify with connector: %v", err)
	}
	d, err := f.reg.ScopeCheck(ctx, "aws:123456789012")
	if err != nil {
		t.Fatalf("verified cloud account refused: %v", err)
	}
	if d.Asset.ProofMethod != ProofCloudRole {
		t.Fatalf("proof %s", d.Asset.ProofMethod)
	}
	// Role removed: the connector now fails, so the proof is withdrawn.
	RegisterVerifier(KindCloudAccount, stubVerifier{err: errors.New("the role no longer exists")})
	_, err = f.reg.ScopeCheck(ctx, "aws:123456789012", WithRecheck())
	wantRefusal(t, err, ReasonProofMissing)
}

func TestREQ_ENT011_RemovingProofBlocksTests(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.res.setIPs("staging.example.com", []string{"203.0.114.10"})
	a := f.add(t, "staging.example.com", KindHost, EnvStaging)
	f.verifyDNS(t, a)
	if _, err := f.reg.ScopeCheck(ctx, "staging.example.com", WithRecheck()); err != nil {
		t.Fatalf("recheck with proof in place: %v", err)
	}

	// The DNS record is deleted the next day.
	f.now = f.now.Add(24 * time.Hour)
	f.res.setTXT("staging.example.com")
	_, err := f.reg.ScopeCheck(ctx, "staging.example.com", WithRecheck())
	wantRefusal(t, err, ReasonProofMissing)

	// The withdrawal sticks: later checks without a recheck are refused too.
	_, err = f.reg.ScopeCheck(ctx, "staging.example.com")
	wantRefusal(t, err, ReasonNotVerified)

	// Removing the asset blocks it as unregistered.
	if _, err := f.reg.Remove(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	_, err = f.reg.ScopeCheck(ctx, "staging.example.com")
	wantRefusal(t, err, ReasonNotRegistered)

	evs, err := f.reg.Events(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, e := range evs {
		actions[e.Action]++
	}
	for _, want := range []string{"added", "verified", "verify_failed", "refused", "removed", "allowed"} {
		if actions[want] == 0 {
			t.Fatalf("history is missing %q: %v", want, actions)
		}
	}
}

func TestREQ_SEC002_ProofExpiresAfter30Days(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.res.setIPs("staging.example.com", []string{"203.0.114.10"})
	a := f.add(t, "staging.example.com", KindHost, EnvStaging)
	f.verifyDNS(t, a)

	steps := []struct {
		after time.Duration
		ok    bool
	}{
		{29 * 24 * time.Hour, true},
		{30*24*time.Hour - time.Second, true},
		{30 * 24 * time.Hour, false},
		{45 * 24 * time.Hour, false},
	}
	start := f.now
	for _, s := range steps {
		f.now = start.Add(s.after)
		_, err := f.reg.ScopeCheck(ctx, "staging.example.com")
		if s.ok && err != nil {
			t.Fatalf("after %v: unexpected refusal %v", s.after, err)
		}
		if !s.ok {
			wantRefusal(t, err, ReasonProofExpired)
		}
	}
	// Verifying again restores access for another 30 days.
	if _, err := f.reg.Verify(ctx, a.ID, MethodAuto); err != nil {
		t.Fatal(err)
	}
	if _, err := f.reg.ScopeCheck(ctx, "staging.example.com"); err != nil {
		t.Fatalf("after re-verification: %v", err)
	}
}

func TestREQ_DSK003_OutOfScopeTargetBlocked(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, h := range []string{"example.com", "api.example.com", "deep.api.example.com", "app.example.net", "other.example.net", "shop.example.org", "evil-example.com"} {
		f.res.setIPs(h, []string{"203.0.114.40"})
	}
	dom := f.add(t, "example.com", KindDomain, EnvStaging) // DNS proof: covers sub-domains
	f.verifyDNS(t, dom)
	u := f.add(t, "https://app.example.net/admin", KindURL, EnvStaging)
	f.verifyDNS(t, u)
	shop := f.add(t, "example.org", KindDomain, EnvStaging) // file proof: exact host only
	f.res.setIPs("example.org", []string{"203.0.114.41"})
	f.fet.files["https://example.org/.well-known/kestiro-verify.txt"] = shop.ProofRecord()
	if _, err := f.reg.Verify(ctx, shop.ID, MethodFile); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		target string
		reason Reason // empty = allowed
	}{
		{"example.com", ""},
		{"https://api.example.com/v1/users", ""},
		{"deep.api.example.com:8443", ""},
		{"https://app.example.net/admin", ""},
		{"https://app.example.net/admin/users", ""},
		{"https://app.example.net/administrator", ReasonOutOfScope},
		{"https://app.example.net/", ReasonOutOfScope},
		{"other.example.net", ReasonNotRegistered},
		{"evil-example.com", ReasonNotRegistered},
		{"example.org", ""},
		{"shop.example.org", ReasonOutOfScope},
		{"unknown.test", ReasonNotRegistered},
		{"8.8.8.8", ReasonNotRegistered},
		{"not a host", ReasonInvalidTarget},
	}
	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			_, err := f.reg.ScopeCheck(ctx, tc.target)
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("expected allowed, got %v", err)
				}
				return
			}
			wantRefusal(t, err, tc.reason)
		})
	}
}

func TestREQ_DSK003_ProductionNeedsConfirmationAndMatchingEnv(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.res.setIPs("www.example.com", []string{"203.0.114.50"})
	a := f.add(t, "www.example.com", KindHost, "") // default: production
	if a.Env != EnvProduction {
		t.Fatalf("default env = %s", a.Env)
	}
	f.verifyDNS(t, a)

	_, err := f.reg.ScopeCheck(ctx, "www.example.com")
	wantRefusal(t, err, ReasonProductionConfirm)
	_, err = f.reg.ScopeCheck(ctx, "www.example.com", WithEnv(EnvStaging), WithProductionConfirmed())
	wantRefusal(t, err, ReasonEnvMismatch)

	d, err := f.reg.ScopeCheck(ctx, "www.example.com", WithProductionConfirmed())
	if err != nil {
		t.Fatal(err)
	}
	if !d.NonDestructiveOnly || d.DestructiveAllowed {
		t.Fatalf("production must be non-destructive: %+v", d)
	}
}

func TestREQ_SEC003_ForbiddenAddressesRefused(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// A public name the user really owns, later pointed at internal addresses.
	f.res.setIPs("rebind.example.com", []string{"169.254.169.254"})
	f.res.setIPs("internal.example.com", []string{"10.20.30.40"})
	f.res.setIPs("mixed.example.com", []string{"203.0.114.60", "127.0.0.1"})
	f.res.setIPs("v6meta.example.com", []string{"fd00:ec2::254"})
	for _, h := range []string{"rebind.example.com", "internal.example.com", "mixed.example.com", "v6meta.example.com"} {
		a := f.add(t, h, KindHost, EnvStaging)
		f.res.setTXT(h, a.ProofRecord())
		if _, err := f.reg.Verify(ctx, a.ID, MethodDNS); err != nil {
			t.Fatalf("verify %s: %v", h, err)
		}
	}

	tests := []struct {
		target string
		reason Reason
	}{
		{"169.254.169.254", ReasonMetadata},
		{"http://169.254.169.254/latest/meta-data/", ReasonMetadata},
		{"[fd00:ec2::254]", ReasonMetadata},
		{"http://[::ffff:169.254.169.254]/", ReasonMetadata},
		{"metadata.google.internal", ReasonMetadata},
		{"http://metadata.google.internal/computeMetadata/v1/", ReasonMetadata},
		{"0.0.0.0", ReasonForbiddenAddress},
		{"rebind.example.com", ReasonMetadata},
		{"v6meta.example.com", ReasonMetadata},
		{"internal.example.com", ReasonLabOnlyAddress},
		{"mixed.example.com", ReasonLabOnlyAddress},
		{"127.0.0.1", ReasonNotRegistered},
		{"10.0.0.0", ReasonNotRegistered},
	}
	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			_, err := f.reg.ScopeCheck(ctx, tc.target)
			wantRefusal(t, err, tc.reason)
		})
	}

	// Registering metadata or private addresses outside a lab is refused.
	for _, target := range []string{"169.254.169.254", "metadata.google.internal", "http://[fd00:ec2::254]/"} {
		if _, err := f.reg.Add(ctx, AddRequest{Target: target, Env: EnvLab}); core.CodeOf(err) != core.ExitRefused {
			t.Fatalf("add %s: expected refusal, got %v", target, err)
		}
	}
	if _, err := f.reg.Add(ctx, AddRequest{Target: "10.0.0.9", Env: EnvStaging}); core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("private address outside a lab must need --env lab, got %v", err)
	}
}

func TestREQ_SEC003_LocalLabBoundToThisMachine(t *testing.T) {
	ctx := context.Background()
	// A real proof file served on loopback, verified with the real pinned fetcher.
	var token string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == VerifyFilePath {
			io.WriteString(w, TXTPrefix+token+"\n")
			return
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	f := newFixture(t)
	f.reg.Fetcher = &PinnedFetcher{Timeout: 5 * time.Second}
	f.res.setIPs("lab.test", []string{"127.0.0.1"})
	a := f.add(t, "http://lab.test:"+port, "", EnvLab)
	token = a.Token
	if a.MachineID != "machine-a" {
		t.Fatalf("lab not bound to this machine: %q", a.MachineID)
	}
	if _, err := f.reg.Verify(ctx, a.ID, MethodFile); err != nil {
		t.Fatalf("verify lab over loopback: %v", err)
	}
	d, err := f.reg.ScopeCheck(ctx, "http://lab.test:"+port+"/api", WithEnv(EnvLab))
	if err != nil {
		t.Fatalf("lab refused on its own machine: %v", err)
	}
	if !d.LocalLab || !d.DestructiveAllowed || d.PinnedIP.String() != "127.0.0.1" {
		t.Fatalf("unexpected lab decision %+v", d)
	}

	// Same registry copied to another machine.
	f.reg.MachineID = "machine-b"
	_, err = f.reg.ScopeCheck(ctx, "http://lab.test:"+port+"/api")
	wantRefusal(t, err, ReasonOtherMachine)

	// On a Kestiro Cloud worker labs are always refused.
	f.reg.MachineID = "machine-a"
	f.reg.CloudWorker = true
	_, err = f.reg.ScopeCheck(ctx, "http://lab.test:"+port+"/api")
	wantRefusal(t, err, ReasonCloudWorkerLab)
	f.reg.CloudWorker = false

	// Even a lab can never reach a metadata address.
	f.res.setIPs("lab.test", []string{"169.254.169.254"})
	_, err = f.reg.ScopeCheck(ctx, "http://lab.test:"+port+"/api")
	wantRefusal(t, err, ReasonMetadata)
}

func TestREQ_SEC004_DNSRebindingPinnedAddress(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/app/elsewhere":
			http.Redirect(w, r, "http://attacker.test:1/steal", http.StatusFound)
		case "/app/outside":
			http.Redirect(w, r, "/other-app", http.StatusFound)
		default:
			io.WriteString(w, "ok")
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	f := newFixture(t)
	// First answer: loopback lab. Every later answer: the metadata address.
	f.res.setIPs("lab.test", []string{"127.0.0.1"}, []string{"169.254.169.254"})
	a := f.add(t, "http://lab.test:"+port+"/app", KindURL, EnvLab)
	f.res.setTXT("lab.test", a.ProofRecord())
	if _, err := f.reg.Verify(ctx, a.ID, MethodDNS); err != nil {
		t.Fatal(err)
	}
	d, err := f.reg.ScopeCheck(ctx, "http://lab.test:"+port+"/app")
	if err != nil {
		t.Fatal(err)
	}
	if d.PinnedIP.String() != "127.0.0.1" {
		t.Fatalf("pinned %s", d.PinnedIP)
	}
	client := d.HTTPClient(5 * time.Second)

	// The DNS answer has changed, but requests still go to the pinned address.
	resp, err := client.Get("http://lab.test:" + port + "/app/x")
	if err != nil {
		t.Fatalf("pinned request: %v", err)
	}
	resp.Body.Close()
	if hits.Load() != 1 {
		t.Fatalf("pinned request did not reach the lab server")
	}

	tests := []struct {
		name string
		url  string
	}{
		{"redirect to another host", "http://lab.test:" + port + "/app/elsewhere"},
		{"redirect outside the registered path", "http://lab.test:" + port + "/app/outside"},
		{"request outside the registered path", "http://lab.test:" + port + "/admin"},
		{"direct request to another host", "http://attacker.test:" + port + "/app"},
		{"direct request to another address", "http://127.0.0.2:" + port + "/app"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := hits.Load()
			resp, err := client.Get(tc.url)
			if tc.name != "redirect to another host" && tc.name != "redirect outside the registered path" && hits.Load() != before {
				t.Fatalf("out-of-scope request reached the server")
			}
			if err == nil {
				resp.Body.Close()
				t.Fatalf("expected refusal for %s", tc.url)
			}
			if _, ok := AsRefusal(err); !ok {
				t.Fatalf("expected a scope refusal, got %v", err)
			}
		})
	}

	// A raw dial by host name also uses the pinned address.
	conn, err := d.DialContext(ctx, "tcp", "lab.test:"+port)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if got := conn.RemoteAddr().String(); got != "127.0.0.1:"+port {
		t.Fatalf("dialled %s", got)
	}
	conn.Close()

	// A fresh check sees the new (metadata) answer and refuses.
	_, err = f.reg.ScopeCheck(ctx, "http://lab.test:"+port+"/app")
	wantRefusal(t, err, ReasonMetadata)
}

func TestRegistryAddListGetRemove(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a := f.add(t, "https://staging.example.com", "", EnvStaging)
	if _, err := f.reg.Add(ctx, AddRequest{Target: "https://staging.example.com", Env: EnvStaging}); core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("duplicate add: %v", err)
	}
	db := f.add(t, "postgres://admin:hunter2@db.example.com:5432/shop", "", EnvStaging)
	if strings.Contains(db.Value, "hunter2") || db.Kind != KindDB {
		t.Fatalf("db asset %+v", db)
	}
	list, err := f.reg.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %v %d", err, len(list))
	}
	for _, ref := range []string{a.ID, "staging.example.com", "https://staging.example.com"} {
		got, err := f.reg.Get(ctx, ref)
		if err != nil || got.ID != a.ID {
			t.Fatalf("get %q: %v %+v", ref, err, got)
		}
	}
	if _, err := f.reg.Get(ctx, "nope.example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing asset: %v", err)
	}
	if _, err := f.reg.Remove(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.reg.Get(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed asset still found: %v", err)
	}
	for _, bad := range []AddRequest{
		{Target: "example.com", Kind: KindCloudAccount},
		{Target: "https://example.com/x", Kind: KindDomain},
		{Target: "example.com", Kind: KindURL},
	} {
		if _, err := f.reg.Add(ctx, bad); core.CodeOf(err) != core.ExitUsage {
			t.Fatalf("add %+v: expected usage error, got %v", bad, err)
		}
	}
}

func TestMachineIDParsers(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	reg := "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n    MachineGuid    REG_SZ    3f2a-11\r\n"
	if got := parseRegValue(reg, "MachineGuid"); got != "3f2a-11" {
		t.Fatalf("reg parse %q", got)
	}
	io := `  | "IOPlatformSerialNumber" = "C02"` + "\n" + `  | "IOPlatformUUID" = "ABCD-1234"` + "\n"
	if got := parseIORegUUID(io); got != "ABCD-1234" {
		t.Fatalf("ioreg parse %q", got)
	}
	if hashMachineID("abc") == hashMachineID("abd") || len(hashMachineID("abc")) != 32 {
		t.Fatal("machine hash")
	}
	if id, err := MachineID(); err != nil || id == "" {
		t.Fatalf("MachineID on this host: %q %v", id, err)
	}
}

func TestFileURLs(t *testing.T) {
	tests := []struct {
		a    Asset
		want []string
	}{
		{Asset{Kind: KindHost, Host: "a.example.com", Env: EnvStaging}, []string{"https://a.example.com" + VerifyFilePath}},
		{Asset{Kind: KindHost, Host: "a.example.com", Port: 8443, Env: EnvStaging}, []string{"https://a.example.com:8443" + VerifyFilePath}},
		{Asset{Kind: KindURL, Scheme: "http", Host: "a.example.com", Env: EnvStaging}, []string{"https://a.example.com" + VerifyFilePath}},
		{Asset{Kind: KindHost, Host: "10.0.0.5", Env: EnvLab}, []string{"https://10.0.0.5" + VerifyFilePath, "http://10.0.0.5" + VerifyFilePath}},
		{Asset{Kind: KindHost, Host: "::1", Port: 80, Env: EnvLab}, []string{"https://[::1]:80" + VerifyFilePath, "http://[::1]:80" + VerifyFilePath}},
	}
	for i, tc := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			var got []string
			for _, u := range fileURLs(tc.a) {
				got = append(got, u.String())
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
