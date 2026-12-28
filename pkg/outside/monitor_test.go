// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package outside

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
)

type told struct {
	events []notify.Event
	fail   error
}

func (o *told) tell(_ context.Context, e notify.Event) error {
	if o.fail != nil {
		return o.fail
	}
	if err := e.Validate(); err != nil {
		return err
	}
	o.events = append(o.events, e)
	return nil
}

func (o *told) types() string {
	var l []string
	for _, e := range o.events {
		l = append(l, e.Type)
	}
	return strings.Join(l, " ")
}

func newMonitor(t *testing.T, db *store.DB, reg *assets.Registry, o Options) (*Monitor, *told) {
	t.Helper()
	out := &told{}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Online == nil {
		o.Online = func(context.Context) bool { return true }
	}
	return &Monitor{DB: db, Registry: reg, Findings: findings.New(db, findings.Options{}), Home: t.TempDir(), Tell: out.tell, Logf: t.Logf,
		Options: o, wait: time.Millisecond}, out
}

func (m *Monitor) rounds(t *testing.T, n int) {
	t.Helper()
	for range n {
		if err := m.Uptime(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func (m *Monitor) all(t *testing.T) []findings.Finding {
	t.Helper()
	fs, err := m.Findings.List(context.Background(), findings.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// The slowest way to notice an outage: it starts right after a round, and
// both requests wait for their timeout. The alert still goes out in a minute.
func TestREQ_MON009_OutageIsNoticedWithinAMinute(t *testing.T) {
	slowest := UptimeEvery + (Options{}).timeout() + tryAgainAfter + (Options{}).timeout() + onlineTimeout
	if room := 60*time.Second - slowest; room < 5*time.Second {
		t.Fatalf("noticing an outage can take %s, which leaves %s to send the alert", slowest, room)
	}
}

func TestREQ_MON009_OneLostRequestIsNoOutage(t *testing.T) {
	var n atomic.Int64
	s := newSite(t, "", func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1)%2 == 1 {
			w.WriteHeader(http.StatusBadGateway)
		}
	})
	m, out := newMonitor(t, s.db, s.reg, Options{})
	m.rounds(t, 3)
	if n.Load() != 6 || len(out.events) != 0 || len(m.all(t)) != 0 {
		t.Fatalf("%d requests, told %q, findings %+v", n.Load(), out.types(), m.all(t))
	}
}

func TestREQ_MON009_NoAlertStorm(t *testing.T) {
	s := newSite(t, "", nil)
	m, out := newMonitor(t, s.db, s.reg, Options{})
	m.rounds(t, 1)
	s.code.Store(500)
	m.rounds(t, 3)
	// The service starts again in the middle of the outage.
	again, _ := newMonitor(t, s.db, s.reg, Options{})
	again.Tell, again.Home = out.tell, m.Home
	again.rounds(t, 2)
	// The site comes and goes: that is still the same outage.
	for range 3 {
		s.code.Store(200)
		again.rounds(t, 1)
		s.code.Store(500)
		again.rounds(t, 1)
	}
	if out.types() != notify.EventServiceDown {
		t.Fatalf("told %q", out.types())
	}
	s.code.Store(200)
	again.rounds(t, 4)
	if out.types() != notify.EventServiceDown+" "+notify.EventServiceBack {
		t.Fatalf("told %q", out.types())
	}
	down, back := out.events[0], out.events[1]
	if !down.Urgent || !back.Closes || down.Thread != back.Thread || down.FindingSeq == 0 || !strings.Contains(back.Summary, "It was down for") {
		t.Fatalf("events %+v", out.events)
	}
	// The next outage is told again, on the same finding.
	s.code.Store(500)
	again.rounds(t, 2)
	fs := again.all(t)
	if len(out.events) != 3 || out.events[2].ID == down.ID || len(fs) != 1 || fs[0].Status != core.StatusOpen {
		t.Fatalf("second outage: told %q, findings %+v", out.types(), fs)
	}
}

// A server that is gone altogether, not one that answers with an error.
func TestREQ_MON009_ServerIsGone(t *testing.T) {
	s := newSite(t, "", nil)
	m, out := newMonitor(t, s.db, s.reg, Options{Online: func(context.Context) bool { return false }})
	m.rounds(t, 1)
	s.Close()
	m.rounds(t, 2)
	if out.types() != notify.EventServiceDown || !strings.Contains(out.events[0].Summary, "connection was refused") {
		t.Fatalf("told %+v", out.events)
	}
}

func TestREQ_MON009_AlertThatFailedIsSentLater(t *testing.T) {
	s := newSite(t, "", nil)
	m, out := newMonitor(t, s.db, s.reg, Options{})
	s.code.Store(503)
	out.fail = errors.New("the queue is locked")
	if err := m.Uptime(context.Background()); err == nil {
		t.Fatal("the failure was hidden")
	}
	out.fail = nil
	m.rounds(t, 2)
	if out.types() != notify.EventServiceDown || len(m.all(t)) != 1 {
		t.Fatalf("told %q, findings %+v", out.types(), m.all(t))
	}
}

type names struct {
	txt  map[string][]string
	fail error
}

func (n *names) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	if n.fail != nil {
		return nil, n.fail
	}
	return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
}

func (n *names) LookupTXT(_ context.Context, name string) ([]string, error) {
	if l, ok := n.txt[name]; ok {
		return l, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// newDomain registers and verifies a production domain by its DNS record.
// Nothing is sent to it: every request in these tests is answered here.
func newDomain(t *testing.T) (*store.DB, *assets.Registry, *names, assets.Asset) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	reg, n := assets.New(db), &names{txt: map[string][]string{}}
	reg.Resolver, reg.CloudWorker = n, false
	a, err := reg.Add(ctx, assets.AddRequest{Target: "shop.example.com", Kind: assets.KindDomain})
	if err != nil {
		t.Fatal(err)
	}
	n.txt["shop.example.com"] = []string{a.ProofRecord()}
	if _, err := reg.Verify(ctx, a.ID, assets.MethodDNS); err != nil {
		t.Fatal(err)
	}
	return db, reg, n, a
}

// When this computer loses its connection, no site went down.
func TestREQ_MON009_LostConnectionIsNoOutage(t *testing.T) {
	db, reg, n, _ := newDomain(t)
	online := true
	m, out := newMonitor(t, db, reg, Options{
		Online:  func(context.Context) bool { return online },
		HTTPGet: func(context.Context, string) (int, error) { return 200, nil },
	})
	m.rounds(t, 1)
	n.fail, online = errors.New("no such host"), false
	m.rounds(t, 3)
	if len(out.events) != 0 {
		t.Fatalf("told %q without a connection", out.types())
	}
	// With a connection the same failure means that the name is gone.
	online = true
	m.rounds(t, 1)
	if out.types() != notify.EventServiceDown {
		t.Fatalf("told %q", out.types())
	}
}

// The name of a site can still be in a cache when the line is down. Then the
// requests time out, which is no outage of the site either.
func TestREQ_MON009_LostConnectionWithACachedNameIsNoOutage(t *testing.T) {
	db, reg, _, _ := newDomain(t)
	online := true
	var fail error
	m, out := newMonitor(t, db, reg, Options{
		Online: func(context.Context) bool { return online },
		HTTPGet: func(context.Context, string) (int, error) {
			if fail != nil {
				return 0, fail
			}
			return 200, nil
		},
	})
	m.rounds(t, 1)
	fail, online = &url.Error{Op: "Get", URL: "https://shop.example.com", Err: os.ErrDeadlineExceeded}, false
	m.rounds(t, 3)
	if len(out.events) != 0 || len(m.all(t)) != 0 {
		t.Fatalf("told %q without a connection, findings %+v", out.types(), m.all(t))
	}
	online = true // the same silence with a connection is an outage
	m.rounds(t, 1)
	if out.types() != notify.EventServiceDown {
		t.Fatalf("told %q", out.types())
	}
}

// A domain that only has mail never answered. That is not an outage.
func TestREQ_MON009_NeverAnsweredIsNoOutage(t *testing.T) {
	db, reg, _, _ := newDomain(t)
	m, out := newMonitor(t, db, reg, Options{HTTPGet: func(context.Context, string) (int, error) { return 0, errors.New("no route") }})
	m.rounds(t, 3)
	if len(out.events) != 0 || len(m.all(t)) != 0 {
		t.Fatalf("told %q, findings %+v", out.types(), m.all(t))
	}
}

func TestREQ_MON009_OnlyVerifiedSitesAreAsked(t *testing.T) {
	db, reg, _, a := newDomain(t)
	if _, err := reg.Add(context.Background(), assets.AddRequest{Target: "https://not-proven.example.com"}); err != nil {
		t.Fatal(err)
	}
	var asked []string
	m, _ := newMonitor(t, db, reg, Options{HTTPGet: func(_ context.Context, u string) (int, error) {
		asked = append(asked, u)
		return 200, nil
	}})
	m.rounds(t, 2)
	if strings.Join(asked, " ") != "https://shop.example.com https://shop.example.com" {
		t.Fatalf("asked %v", asked)
	}
	// The proof of ownership ran out.
	m.Options.Now = func() time.Time { return time.Now().Add(assets.ReverifyAfter + time.Hour) }
	m.rounds(t, 1)
	if len(asked) != 2 {
		t.Fatalf("asked %v after the proof of %s ran out", asked, a.Value)
	}
}

// Two checks a minute must not bury the asset history.
func TestUptimeKeepsTheAssetHistoryReadable(t *testing.T) {
	db, reg, n, _ := newDomain(t)
	m, _ := newMonitor(t, db, reg, Options{HTTPGet: func(context.Context, string) (int, error) { return 200, nil }})
	count := func() int {
		evs, err := reg.Events(context.Background(), 1000)
		if err != nil {
			t.Fatal(err)
		}
		return len(evs)
	}
	before := count()
	m.rounds(t, 5)
	if got := count(); got != before {
		t.Fatalf("%d new lines for checks that were allowed", got-before)
	}
	n.fail = errors.New("no such host")
	m.rounds(t, 5)
	if got := count(); got != before+1 {
		t.Fatalf("%d new lines for one repeated refusal, want 1", got-before)
	}
}

// A certificate that browsers refuse is not an outage: the site answers.
func TestREQ_MON009_RefusedCertificateIsNoOutage(t *testing.T) {
	var token string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(assets.TXTPrefix + token)) }))
	defer srv.Close()
	srv.Config.ErrorLog = nil
	d := &assets.Decision{Asset: assets.Asset{Kind: assets.KindURL, Scheme: "https", Host: "127.0.0.1"}, IPs: []net.IP{net.ParseIP("127.0.0.1")}, PinnedIP: net.ParseIP("127.0.0.1")}
	d.Target.Host = "127.0.0.1"
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	n, err := net.LookupPort("tcp", port)
	if err != nil {
		t.Fatal(err)
	}
	d.Asset.Port = n
	r := ask(context.Background(), d, address(d.Asset), Options{})
	if r.err == nil || !r.reached || !certRefused(r.err) {
		t.Fatalf("answer %+v", r)
	}
	c := checkCert(context.Background(), d, d.Asset, Options{}, time.Now())
	if c.OK || c.state != stateUntrusted {
		t.Fatalf("certificate %+v", c)
	}
}

// Results are kept and compared: a problem is a finding and an alert when it
// starts, not again while it stays, and it is closed when it is over.
func TestOutsideResultsAreStoredAndCompared(t *testing.T) {
	db, reg, n, a := newDomain(t)
	now := time.Now()
	ends := now.Add(90 * 24 * time.Hour)
	var dialErr error
	m, out := newMonitor(t, db, reg, Options{
		Now:     func() time.Time { return now },
		HTTPGet: func(context.Context, string) (int, error) { return 200, nil },
		DialTLS: func(context.Context, string) (*tls.ConnectionState, error) {
			if dialErr != nil {
				return nil, dialErr
			}
			return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{NotAfter: ends}}}, nil
		},
	})
	m.Options.LookupTXT = n.LookupTXT
	proof := n.txt["shop.example.com"]
	n.txt["shop.example.com"] = append([]string{"v=spf1 -all"}, proof...)
	n.txt["_dmarc.shop.example.com"] = []string{"v=DMARC1; p=reject"}
	look := func(step, want string, open int) {
		t.Helper()
		now = now.Add(6 * time.Hour)
		out.events = nil
		if err := m.Inspect(context.Background()); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		n := 0
		for _, f := range m.all(t) {
			if f.Status == core.StatusOpen {
				n++
			}
		}
		if out.types() != want || n != open {
			t.Fatalf("%s: told %q, %d open findings; want %q and %d", step, out.types(), n, want, open)
		}
	}
	look("all well", "", 0)
	r, err := m.last(context.Background(), a.ID)
	if err != nil || r.Result.Grade != "A" || r.States["certificate"] != stateOK || r.States["dmarc"] != stateOK {
		t.Fatalf("stored %+v %v", r, err)
	}
	ends = now.Add(5 * 24 * time.Hour)
	look("expires soon", notify.EventServiceProblem, 1)
	if out.events[0].Urgent || !strings.Contains(out.events[0].Title, "expires soon") {
		t.Fatalf("told %+v", out.events[0])
	}
	look("still expires soon", "", 1)
	dialErr = errors.New("connection reset")
	look("could not be read this time", "", 1)
	dialErr = &tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Cert: &x509.Certificate{NotAfter: now.Add(-time.Hour)}, Reason: x509.Expired}}
	look("expired", notify.EventServiceProblem, 1)
	if !out.events[0].Urgent || !strings.Contains(out.events[0].Title, "has expired") {
		t.Fatalf("told %+v", out.events[0])
	}
	dialErr, ends = nil, now.Add(90*24*time.Hour)
	look("renewed", notify.EventServiceBack, 0)
	n.txt["shop.example.com"] = proof
	look("SPF disappeared", notify.EventServiceProblem, 1)
	look("SPF still missing", "", 1)
	// A person's decision stands when the problem is over.
	fs := m.all(t)
	for _, f := range fs {
		if f.Status == core.StatusOpen {
			if f.Label != core.LabelLead {
				t.Fatalf("label %s", f.Label)
			}
			if _, err := m.Findings.UpdateStatus(context.Background(), f.ProjectID, f.UID, findings.StatusChange{To: core.StatusNotReproduced, Reason: "no mail here", Actor: "dana"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	n.txt["shop.example.com"] = append([]string{"v=spf1 -all"}, proof...)
	look("SPF is back", "", 0)
	var kept int
	if err := db.QueryRow(`SELECT COUNT(*) FROM outside_results WHERE asset_id=?`, a.ID).Scan(&kept); err != nil || kept != 9 {
		t.Fatalf("%d results kept %v", kept, err)
	}
}

// What was missing from the start is a finding, not an alert.
func TestFirstLookAtMailRecordsIsNoAlert(t *testing.T) {
	db, reg, n, _ := newDomain(t)
	m, out := newMonitor(t, db, reg, Options{
		LookupTXT: n.LookupTXT,
		HTTPGet:   func(context.Context, string) (int, error) { return 200, nil },
		DialTLS: func(context.Context, string) (*tls.ConnectionState, error) {
			return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{NotAfter: time.Now().Add(90 * 24 * time.Hour)}}}, nil
		},
	})
	if err := m.Inspect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(out.events) != 0 || len(m.all(t)) != 2 {
		t.Fatalf("told %q, findings %+v", out.types(), m.all(t))
	}
}

func TestAddressOfAnAsset(t *testing.T) {
	for _, c := range []struct {
		a    assets.Asset
		want string
	}{
		{assets.Asset{Host: "a.example"}, "https://a.example"},
		{assets.Asset{Host: "a.example", Port: 443}, "https://a.example"},
		{assets.Asset{Host: "a.example", Port: 80}, "http://a.example"},
		{assets.Asset{Host: "a.example", Port: 8443, Path: "/app"}, "https://a.example:8443/app"},
		{assets.Asset{Host: "a.example", Scheme: "http"}, "http://a.example"},
		{assets.Asset{Host: "a.example", Scheme: "https", Path: "/a%20b"}, "https://a.example/a%20b"},
		{assets.Asset{Host: "::1", Scheme: "http", Port: 3000}, "http://[::1]:3000"},
		{assets.Asset{Host: "::1"}, "https://[::1]"},
		{assets.Asset{Host: "db.example", Scheme: "postgres"}, ""},
	} {
		got := ""
		if u := address(c.a); u != nil {
			got = u.String()
		}
		if got != c.want {
			t.Errorf("%+v: %q, want %q", c.a, got, c.want)
		}
	}
}
