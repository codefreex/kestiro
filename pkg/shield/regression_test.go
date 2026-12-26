// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Route settings and temporary rules must hold whatever spelling of the
// path the client uses: dot segments and doubled slashes are resolved by
// most apps, so they must not dodge a block or borrow another route's "off".
func TestPolicyPathCannotDodgeRoutes(t *testing.T) {
	p := policy(ModeMonitor)
	for _, s := range []struct {
		scope string
		m     Mode
	}{{"/admin/", ModeBlock}, {"/health", ModeOff}} {
		if err := SetMode(&p, s.scope, "", s.m); err != nil {
			t.Fatal(err)
		}
	}
	rule := TempRule{ID: "tbr_test", Title: "t", Attack: CatSQLi, Path: "/api/items", PathMatch: "prefix",
		Param: "id", Mode: ModeBlock}
	cases := []struct {
		target string
		code   int
	}{
		{"/admin?id=1%20union%20select%201", 403}, // the route "/admin/" covers /admin itself
		{"/admin/users?id=1%20union%20select%201", 403},
		{"//admin/users?id=1%20union%20select%201", 403},
		{"/health/../admin/users?id=1%20union%20select%201", 403},
		{"/./admin/users?id=1%20union%20select%201", 403},
		{"/api/items?id=1-sleep(3)", 403},
		{"//api//items?id=1-sleep(3)", 403},
		{"/api/./items?id=1-sleep(3)", 403},
		{"/health/../api/items?id=1-sleep(3)", 403},
		{"/health/%2e%2e/api/items?id=1-sleep(3)", 403},
		// Benign requests keep working.
		{"/api/items?id=42", 200},
		{"/health", 200},
		{"/health/../health", 200},
		{"/administrator", 200},
	}
	for _, c := range cases {
		px, _ := newTestProxy(t, NewEngine(p, []TempRule{rule}), &memSink{})
		r := httptest.NewRequest("GET", "http://shop.test/", nil)
		u, err := url.ParseRequestURI(c.target) // as the server reads it: "//x" is a path
		if err != nil {
			t.Fatal(err)
		}
		r.URL = u
		r.RequestURI = c.target
		r.Header.Set("User-Agent", "Mozilla/5.0 test")
		w := httptest.NewRecorder()
		px.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s: got %d, want %d", c.target, w.Code, c.code)
		}
	}
	for in, want := range map[string]string{"": "/", "/a//b/": "/a/b", `/a\..\b`: "/b", "a/b": "/a/b", "/../..": "/"} {
		if got := policyPath(in); got != want {
			t.Errorf("policyPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// Short category names in a stored or hand-made policy must work the same
// as the full names.
func TestPolicyShortCategoryNames(t *testing.T) {
	p := policy(ModeMonitor)
	p.Rules = map[string]Mode{"sqli": ModeBlock}
	eng := NewEngine(p, nil)
	if _, ok := p.Rules["sqli"]; !ok {
		t.Fatal("NewEngine changed the caller's policy")
	}
	px, _ := newTestProxy(t, eng, &memSink{})
	if w := do(t, px, "GET", "/shop?id=1%20union%20select%201", "", ""); w.Code != 403 {
		t.Fatalf("short name sqli ignored: %d", w.Code)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Rules[string(CatSQLi)] != ModeBlock || len(p.Rules) != 1 {
		t.Fatalf("validate did not store the full name: %v", p.Rules)
	}
	ctx := context.Background()
	db := openDB(t)
	if _, err := db.Exec(`INSERT INTO shield_policy(id, version, body, updated_at) VALUES(1, 1, '{"mode":"monitor","rules":{"xss":"block"}}', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	loaded, err := (&PolicyStore{DB: db.DB}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ModeFor("GET", "/", "xss.script", CatXSS) != ModeBlock {
		t.Fatalf("hand-edited short name not applied: %v", loaded.Rules)
	}
}

// An attack sent with a misleading content type (many apps parse JSON or
// forms whatever the header says) is still inspected; binary bodies are not.
func TestBodyWithUnexpectedContentType(t *testing.T) {
	attacks := []struct {
		body, ctype string
		cat         Category
	}{
		{`{"url":"http://169.254.169.254/latest/meta-data/"}`, "text/plain", CatSSRF},
		{`{"url":"http://169.254.169.254/latest/meta-data/"}`, "application/octet-stream", CatSSRF},
		{`{"q":"1' OR '1'='1"}`, "", CatSQLi},
		{`file=..%2F..%2Fetc%2Fpasswd&x=1`, "application/octet-stream", CatTraversal},
		{`<script>alert(1)</script>`, "application/x-unknown", CatXSS},
	}
	for _, a := range attacks {
		sink := &memSink{}
		px, up := newTestProxy(t, NewEngine(policy(ModeBlock), nil), sink)
		w := do(t, px, "POST", "/api", a.body, a.ctype)
		evs := sink.all()
		if w.Code != 403 || up.hits.Load() != 0 || len(evs) == 0 || evs[0].Category != a.cat {
			t.Errorf("%s as %q: code %d, events %+v", a.body, a.ctype, w.Code, evs)
		}
	}
	benign := []struct{ body, ctype string }{
		{"hello there, how are you?", "text/plain"},
		{`{"name":"O'Brien","note":"see you at 5"}`, "application/octet-stream"},
		{"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe' OR '1'='1 union select 1 <script>", "application/octet-stream"},
	}
	for _, b := range benign {
		sink := &memSink{}
		px, up := newTestProxy(t, NewEngine(policy(ModeBlock), nil), sink)
		if w := do(t, px, "POST", "/upload", b.body, b.ctype); w.Code != 200 || up.hits.Load() != 1 || len(sink.all()) != 0 {
			t.Errorf("benign %q as %q: code %d, events %+v", b.body, b.ctype, w.Code, sink.all())
		}
	}
}

// selfSigned writes a throwaway certificate for 127.0.0.1.
func selfSigned(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// Behind the HTTPS listener the app must be told the client used HTTPS,
// even though the framing wrapper hides the TLS connection from net/http.
func TestForwardedProtoOverTLS(t *testing.T) {
	p, up := newTestProxy(t, NewEngine(policy(ModeMonitor), nil), &memSink{})
	cert, key := selfSigned(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Handler: p, TLSCertFile: cert, TLSKeyFile: key}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test certificate
	req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/hello", nil)
	req.Header.Set("User-Agent", "test")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	h, _ := up.last.Load().(http.Header)
	if got := h.Get("X-Forwarded-Proto"); got != "https" {
		t.Fatalf("X-Forwarded-Proto = %q, want https", got)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Plain HTTP still says http.
	p2, up2 := newTestProxy(t, NewEngine(policy(ModeMonitor), nil), &memSink{})
	hs := httptest.NewServer(p2)
	defer hs.Close()
	resp, err = http.Get(hs.URL + "/hello")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := up2.last.Load().(http.Header).Get("X-Forwarded-Proto"); got != "http" {
		t.Fatalf("plain X-Forwarded-Proto = %q", got)
	}
}

// The status page and event stream refuse other machines and other host
// names (DNS rebinding from a web page).
func TestLocalOnly(t *testing.T) {
	h := LocalOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	cases := []struct {
		remote, host string
		code         int
	}{
		{"127.0.0.1:5000", "127.0.0.1:8793", 204},
		{"127.0.0.1:5000", "localhost:8793", 204},
		{"[::1]:5000", "[::1]:8793", 204},
		{"127.0.0.1:5000", "LOCALHOST", 204},
		{"127.0.0.1:5000", "attacker.example:8793", 403},
		{"127.0.0.1:5000", "", 403},
		{"192.0.2.10:5000", "127.0.0.1:8793", 403},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/status", nil)
		r.RemoteAddr, r.Host = c.remote, c.host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("remote %s host %q: %d, want %d", c.remote, c.host, w.Code, c.code)
		}
	}
}

// A scan over many made-up paths must not add one finding per request.
func TestPromoterCapsFindingsPerWindow(t *testing.T) {
	fx := newFindingFixture(t)
	clock := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	p := &Promoter{Findings: fx.st, ProjectID: fx.project.ID, Window: 10 * time.Minute, MaxPerWindow: 3,
		Now: func() time.Time { return clock }}
	ctx := context.Background()
	ev := func(i int) Event {
		return Event{Source: SourceProxy, Category: CatSQLi, RuleID: "sqli.union", Title: "SQL injection: UNION SELECT",
			Severity: "high", Action: ActionLogged, Method: "GET", Host: "shop.test", Path: "/x" + strings.Repeat("y", i)}
	}
	var ids []string
	for i := 0; i < 20; i++ {
		id, err := p.Promote(ctx, ev(i))
		if err != nil {
			t.Fatal(err)
		}
		if id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) != 3 || p.Suppressed() != 17 {
		t.Fatalf("promoted %d (%v), suppressed %d; want 3 and 17", len(ids), ids, p.Suppressed())
	}
	p.mu.Lock()
	n := len(p.seen)
	p.mu.Unlock()
	if n > 3 {
		t.Fatalf("remembered %d keys, want at most 3", n)
	}
	clock = clock.Add(11 * time.Minute)
	if id, err := p.Promote(ctx, ev(100)); err != nil || id == "" {
		t.Fatalf("new window: %q %v", id, err)
	}
	_ = p.Close(ctx)
}

// ID prefixes are matched literally: % and _ are not wildcards.
func TestRuleStoreGetEscapesWildcards(t *testing.T) {
	ctx := context.Background()
	rs := &RuleStore{DB: openDB(t).DB}
	r, err := rs.Add(ctx, TempRule{Attack: CatSQLi, Path: "/api", Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"%%%%%%", "______", "tbr%%%%", "tbr___"} {
		if _, err := rs.Get(ctx, bad); err == nil {
			t.Errorf("Get(%q) matched a rule", bad)
		}
		if _, err := rs.Remove(ctx, bad, "x"); err == nil {
			t.Errorf("Remove(%q) removed a rule", bad)
		}
	}
	if got, err := rs.Get(ctx, r.ID[:10]); err != nil || got.ID != r.ID {
		t.Fatalf("real prefix: %v %v", got.ID, err)
	}
}

func TestSensorUnitQuotesPath(t *testing.T) {
	u := SensorUnit("/opt/my tools/kestiro", "/root/.kestiro")
	if !strings.Contains(u, `ExecStart="/opt/my tools/kestiro" runtime sensor run`) {
		t.Fatalf("path with a space not quoted:\n%s", u)
	}
	if !strings.Contains(SensorUnit("/usr/local/bin/kestiro", "/root/.kestiro"), "ExecStart=/usr/local/bin/kestiro runtime sensor run") {
		t.Fatal("plain path changed")
	}
	// A service has no home folder, and may write nowhere else.
	for _, home := range []string{"/root/.kestiro", "/home/an na/100% \"new\"/.kestiro"} {
		dir := t.TempDir()
		if runtime.GOOS == "windows" {
			t.Skip("Linux paths")
		}
		if _, err := InstallSensorUnit(dir, "/usr/local/bin/kestiro", home); err != nil {
			t.Fatal(err)
		}
		if got := SensorServiceHome(dir); got != home {
			t.Fatalf("folder %q came back as %q", home, got)
		}
	}
	u = SensorUnit("/usr/local/bin/kestiro", "/root/.kestiro")
	if !strings.Contains(u, "\nEnvironment=KESTIRO_HOME=/root/.kestiro\n") || !strings.Contains(u, "\nReadWritePaths=/root/.kestiro\n") {
		t.Fatalf("the service cannot find or write its folder:\n%s", u)
	}
}
