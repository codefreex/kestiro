// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

// answer is one stored answer of a real test server.
type answer struct {
	Status int    `json:"status"`
	Type   string `json:"type,omitempty"`
	Body   string `json:"body"`
}

// tape plays the stored answers of a real server (moto, Azurite and so on),
// so that the checks run against real answers without the server. With the
// address of a server in the environment it asks that server instead, and
// writes the answers down when KESTIRO_TEST_RECORD names a folder.
type tape struct {
	t    *testing.T
	file string
	live bool

	mu   sync.Mutex
	have map[string]answer
	// every request, for "no write call is made"
	asked []string
	// hook answers what the test server does not know.
	hook func(*http.Request, []byte) (answer, bool)
}

var signedFor = regexp.MustCompile(`Credential=[^/]+/\d+/([^/]+)/([^/]+)/`)

// timeIn matches the start and end of a log query, which differ on every run.
var timeIn = regexp.MustCompile(`"(StartTime|EndTime)":\d+`)

func tapeKey(r *http.Request, body []byte) string {
	k := r.Method + " " + r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		k += "?" + r.URL.RawQuery
	}
	if m := signedFor.FindStringSubmatch(r.Header.Get("Authorization")); m != nil {
		k += " " + m[2] + "/" + m[1]
	}
	if v := r.Header.Get("X-Amz-Target"); v != "" {
		k += " " + v
	}
	if strings.Contains(string(body), "assertion=") {
		body = []byte("assertion")
	}
	return k + " " + timeIn.ReplaceAllString(string(body), `"$1":0`)
}

func newTape(t *testing.T, name, env string) (*tape, string) {
	t.Helper()
	p := &tape{t: t, file: filepath.Join("testdata", name, "answers.json.gz"), have: map[string]answer{}}
	if base := os.Getenv(env); base != "" {
		p.live = true
		t.Cleanup(func() { p.save(name) })
		return p, base
	}
	f, err := os.Open(p.file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewDecoder(z).Decode(&p.have); err != nil {
		t.Fatal(err)
	}
	return p, "http://127.0.0.1:7751"
}

func (p *tape) save(name string) {
	dir := os.Getenv("KESTIRO_TEST_RECORD")
	if dir == "" || p.t.Failed() {
		return
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := json.NewEncoder(z).Encode(p.have); err != nil {
		p.t.Error(err)
	}
	z.Close()
	if err := os.WriteFile(filepath.Join(dir, name+"-"+strings.ReplaceAll(p.t.Name(), "/", "_")+".json.gz"), b.Bytes(), 0o600); err != nil {
		p.t.Error(err)
	}
}

func (p *tape) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body.Close()
	}
	if p.hook != nil {
		if a, ok := p.hook(r, body); ok {
			p.mu.Lock()
			p.asked = append(p.asked, tapeKey(r, body))
			p.mu.Unlock()
			return a.response(r), nil
		}
	}
	k := tapeKey(r, body)
	p.mu.Lock()
	p.asked = append(p.asked, k)
	a, ok := p.have[k]
	p.mu.Unlock()
	if p.live {
		r2 := r.Clone(r.Context())
		r2.Body = io.NopCloser(bytes.NewReader(body))
		res, err := http.DefaultTransport.RoundTrip(r2)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			return nil, err
		}
		p.mu.Lock()
		p.have[k] = answer{res.StatusCode, res.Header.Get("Content-Type"), string(b)}
		p.mu.Unlock()
		res.Body = io.NopCloser(bytes.NewReader(b))
		return res, nil
	}
	if !ok {
		p.t.Errorf("no stored answer for %s", k)
		a = answer{Status: 500, Body: "no stored answer"}
	}
	return a.response(r), nil
}

func (a answer) response(r *http.Request) *http.Response {
	h := http.Header{}
	if a.Type != "" {
		h.Set("Content-Type", a.Type)
	}
	return &http.Response{StatusCode: a.Status, Status: http.StatusText(a.Status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: h, Body: io.NopCloser(strings.NewReader(a.Body)), ContentLength: int64(len(a.Body)), Request: r}
}

func (p *tape) client() *http.Client {
	return &http.Client{Transport: p, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func noEnv(string) string { return "" }

type bench struct {
	*Engine
	dir    string
	signer *evidence.Signer
	keys   map[string]string
}

// newBench is an engine on an empty database of its own.
func newBench(t *testing.T, o Options) *bench {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(context.Background(), filepath.Join(dir, "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return benchOn(t, db, dir, o)
}

func benchOn(t *testing.T, db *store.DB, dir string, o Options) *bench {
	t.Helper()
	sg, err := evidence.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{dir: dir, signer: sg, keys: map[string]string{}}
	o.Secret = func(_ context.Context, name string) (string, error) { return b.keys[name], nil }
	if o.Env == nil {
		o.Env = noEnv
	}
	o.fast = true
	b.Engine = &Engine{Store: &Store{DB: db, Now: o.Now}, Findings: findings.New(db, findings.Options{}), Options: o, Dir: dir, Actor: "tester",
		Signer: func(context.Context) (*evidence.Signer, error) { return sg, nil }}
	return b
}

func (b *bench) put(_ context.Context, name, value string) error {
	b.keys[name] = value
	return nil
}

func names(l []Issue) []string {
	var out []string
	for _, i := range l {
		out = append(out, i.Check+" "+i.Name)
	}
	sort.Strings(out)
	return out
}

func has(l []Issue, check, name string) *Issue {
	for i := range l {
		if l[i].Check == check && (name == "" || strings.Contains(l[i].Name, name) || strings.Contains(strings.Join(l[i].Facts, "\n"), name)) {
			return &l[i]
		}
	}
	return nil
}

func wantIssues(t *testing.T, l []Issue, want [][2]string) {
	t.Helper()
	for _, w := range want {
		if has(l, w[0], w[1]) == nil {
			t.Errorf("not reported: %s on %q", w[0], w[1])
		}
	}
	if t.Failed() {
		t.Logf("reported:\n%s", strings.Join(names(l), "\n"))
	}
}

func wantNone(t *testing.T, l []Issue, check, name string) {
	t.Helper()
	if i := has(l, check, name); i != nil {
		t.Errorf("reported without reason: %s on %q: %v", check, i.Name, i.Facts)
	}
}
