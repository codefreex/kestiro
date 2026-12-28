// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// ---------------------------------------------------------------------------
// A small AWS lab: IAM and STS for one account, checking SigV4 signatures.

type awsKey struct {
	secret, user string
	active       bool
}

type awsLab struct {
	srv  *httptest.Server
	mu   sync.Mutex
	keys map[string]*awsKey
	n    int
	hits []string
	t    *testing.T
}

func newAWSLab(t *testing.T) *awsLab {
	l := &awsLab{keys: map[string]*awsKey{}, t: t}
	l.srv = httptest.NewServer(http.HandlerFunc(l.handle))
	t.Cleanup(l.srv.Close)
	return l
}

func (l *awsLab) add(id, secret, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys[id] = &awsKey{secret: secret, user: user, active: true}
}

func (l *awsLab) xmlErr(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, `<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>m</Message></Error></ErrorResponse>`, code)
}

func (l *awsLab) handle(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	action := form.Get("Action")
	l.hits = append(l.hits, action)
	auth := r.Header.Get("Authorization")
	i := strings.Index(auth, "Credential=")
	if i < 0 {
		l.xmlErr(w, 403, "MissingAuthenticationToken")
		return
	}
	id := strings.SplitN(auth[i+len("Credential="):], "/", 2)[0]
	k, ok := l.keys[id]
	if !ok || !k.active {
		l.xmlErr(w, 403, "InvalidClientTokenId")
		return
	}
	// Re-sign the request with the stored secret and compare.
	scope := strings.SplitN(auth[i+len("Credential="):], ",", 2)[0]
	parts := strings.Split(scope, "/")
	if len(parts) != 5 {
		l.xmlErr(w, 403, "IncompleteSignature")
		return
	}
	when, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		l.xmlErr(w, 403, "IncompleteSignature")
		return
	}
	cp, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), strings.NewReader(string(body)))
	cp.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	SignV4(cp, body, id, k.secret, "", parts[2], parts[3], when)
	if cp.Header.Get("Authorization") != auth {
		l.xmlErr(w, 403, "SignatureDoesNotMatch")
		return
	}
	switch action {
	case "GetCallerIdentity":
		fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/%s</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, k.user)
	case "CreateAccessKey":
		user := form.Get("UserName")
		count := 0
		for _, x := range l.keys {
			if x.user == user {
				count++
			}
		}
		if count >= 2 {
			l.xmlErr(w, 409, "LimitExceeded")
			return
		}
		l.n++
		nid := fmt.Sprintf("AKIANEWKEY%010d", l.n)
		ns := fmt.Sprintf("newsecret%031d", l.n)
		l.keys[nid] = &awsKey{secret: ns, user: user, active: true}
		fmt.Fprintf(w, `<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><UserName>%s</UserName><AccessKeyId>%s</AccessKeyId><Status>Active</Status><SecretAccessKey>%s</SecretAccessKey></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>`, user, nid, ns)
	case "UpdateAccessKey":
		x, ok := l.keys[form.Get("AccessKeyId")]
		if !ok {
			l.xmlErr(w, 404, "NoSuchEntity")
			return
		}
		x.active = form.Get("Status") == "Active"
		fmt.Fprint(w, `<UpdateAccessKeyResponse/>`)
	case "DeleteAccessKey":
		if _, ok := l.keys[form.Get("AccessKeyId")]; !ok {
			l.xmlErr(w, 404, "NoSuchEntity")
			return
		}
		delete(l.keys, form.Get("AccessKeyId"))
		fmt.Fprint(w, `<DeleteAccessKeyResponse/>`)
	default:
		l.xmlErr(w, 400, "InvalidAction")
	}
}

func approveAs(name string) func(context.Context, Plan) (string, error) {
	return func(context.Context, Plan) (string, error) { return name, nil }
}

func noSleep(context.Context, time.Duration) error { return nil }

const (
	oldID     = "AKIAOLDKEY0000000001"
	oldSecret = "oldsecretoldsecretoldsecretoldsecret0001"
)

func writeEnv(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestREQ_FIX017_SeededAWSKeyRotatedOldKeyDead: a leaked AWS key in the lab
// is rotated with approval; the app's .env gets the new key, the old key
// fails authentication and the app's key still works.
func TestREQ_FIX017_SeededAWSKeyRotatedOldKeyDead(t *testing.T) {
	lab := newAWSLab(t)
	lab.add(oldID, oldSecret, "app")
	env := writeEnv(t, "AWS_ACCESS_KEY_ID="+oldID+"\nAWS_SECRET_ACCESS_KEY="+oldSecret+"\nOTHER=1\n")
	opts := Options{Endpoints: Endpoints{AWSIAM: lab.srv.URL, AWSSTS: lab.srv.URL}}
	prov, _ := NewProvider("aws", opts)
	old := Credential{Provider: "aws", Kind: "AWS access key", ID: oldID, Value: oldSecret}
	var notes []string
	rep, err := Rotate(context.Background(), Request{Old: old, Provider: prov, Stores: []Store{&FileStore{Path: env}},
		Approve: approveAs("Ana"), Sleep: noSleep, PollEvery: time.Second, Notify: func(s string) { notes = append(notes, s) }})
	if err != nil {
		t.Fatalf("rotate: %v (%+v)", err, rep)
	}
	if rep.Outcome != OutcomeRotated || !rep.OldDead || !rep.NewWorks || rep.ApprovedBy != "Ana" {
		t.Fatalf("report %+v", rep)
	}
	b, _ := os.ReadFile(env)
	if strings.Contains(string(b), oldSecret) || strings.Contains(string(b), oldID) || !strings.Contains(string(b), "OTHER=1") {
		t.Fatalf(".env not updated cleanly: %s", b)
	}
	// Old key fails auth.
	st, err := prov.Check(context.Background(), old)
	if err != nil || st.Live {
		t.Fatalf("old key still works: %+v %v", st, err)
	}
	// The app keeps working with what is now in its .env.
	var id, secret string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "AWS_ACCESS_KEY_ID="); ok {
			id = v
		}
		if v, ok := strings.CutPrefix(line, "AWS_SECRET_ACCESS_KEY="); ok {
			secret = v
		}
	}
	st, err = prov.Check(context.Background(), Credential{ID: id, Value: secret})
	if err != nil || !st.Live {
		t.Fatalf("app key does not work: %+v %v", st, err)
	}
	// No secret in any message.
	js, _ := json.Marshal(rep)
	for _, s := range append(notes, string(js), rep.Message) {
		if strings.Contains(s, oldSecret) || strings.Contains(s, secret) {
			t.Fatalf("secret leaked: %s", s)
		}
	}
}

// TestREQ_FIX017_NeedsApprovalAndDryRunChangesNothing: without approval the
// rotation is refused; a dry run sends nothing.
func TestREQ_FIX017_NeedsApprovalAndDryRunChangesNothing(t *testing.T) {
	lab := newAWSLab(t)
	lab.add(oldID, oldSecret, "app")
	env := writeEnv(t, "AWS_SECRET_ACCESS_KEY="+oldSecret+"\n")
	prov, _ := NewProvider("aws", Options{Endpoints: Endpoints{AWSIAM: lab.srv.URL, AWSSTS: lab.srv.URL}})
	old := Credential{Provider: "aws", ID: oldID, Value: oldSecret}
	cases := []struct {
		name string
		req  Request
		code int
	}{
		{"dry run", Request{DryRun: true}, core.ExitOK},
		{"no approval", Request{}, core.ExitRefused},
		{"approval denied", Request{Approve: func(context.Context, Plan) (string, error) { return "", core.Refused("denied") }}, core.ExitRefused},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.req.Old, c.req.Provider, c.req.Stores, c.req.Sleep = old, prov, []Store{&FileStore{Path: env}}, noSleep
			rep, err := Rotate(context.Background(), c.req)
			if core.CodeOf(err) != c.code {
				t.Fatalf("exit %d, want %d (%v)", core.CodeOf(err), c.code, err)
			}
			if c.name == "dry run" && (rep.Outcome != OutcomePlanned || len(rep.Plan.Steps) < 5) {
				t.Fatalf("plan %+v", rep)
			}
		})
	}
	if len(lab.hits) != 0 {
		t.Fatalf("provider was called: %v", lab.hits)
	}
	if b, _ := os.ReadFile(env); !strings.Contains(string(b), oldSecret) {
		t.Fatal(".env changed")
	}
}

// fakeTokenLab is a GitHub, Stripe or Slack stand-in: a set of live tokens.
type fakeTokenLab struct {
	srv  *httptest.Server
	mu   sync.Mutex
	live map[string]bool
	// rollAfter makes a token die after this many checks (a person rolling
	// it in the dashboard).
	rollAfter map[string]int
	revoked   []string
}

func newTokenLab(t *testing.T, kind string, live ...string) *fakeTokenLab {
	l := &fakeTokenLab{live: map[string]bool{}, rollAfter: map[string]int{}}
	for _, v := range live {
		l.live[v] = true
	}
	l.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if n, ok := l.rollAfter[tok]; ok {
			if n <= 0 {
				l.live[tok] = false
			}
			l.rollAfter[tok] = n - 1
		}
		switch {
		case kind == "github" && r.URL.Path == "/user":
			if l.live[tok] {
				io.WriteString(w, `{"login":"octo"}`)
				return
			}
			w.WriteHeader(401)
			io.WriteString(w, `{"message":"Bad credentials"}`)
		case kind == "github" && r.URL.Path == "/credentials/revoke":
			var in struct{ Credentials []string }
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &in)
			for _, c := range in.Credentials {
				l.live[c] = false
				l.revoked = append(l.revoked, c)
			}
			w.WriteHeader(202)
		case kind == "stripe" && r.URL.Path == "/v1/balance":
			if l.live[tok] {
				io.WriteString(w, `{"object":"balance"}`)
				return
			}
			w.WriteHeader(401)
			io.WriteString(w, `{"error":{"type":"invalid_request_error"}}`)
		case kind == "slack" && r.URL.Path == "/auth.test":
			if l.live[tok] {
				io.WriteString(w, `{"ok":true,"team":"Acme","user":"bot"}`)
				return
			}
			io.WriteString(w, `{"ok":false,"error":"token_revoked"}`)
		case kind == "slack" && r.URL.Path == "/auth.revoke":
			if l.live[tok] {
				l.live[tok] = false
				l.revoked = append(l.revoked, tok)
				io.WriteString(w, `{"ok":true,"revoked":true}`)
				return
			}
			io.WriteString(w, `{"ok":false,"error":"invalid_auth"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(l.srv.Close)
	return l
}

func TestREQ_FIX017_TokenProviders(t *testing.T) {
	oldGH := "ghp_" + strings.Repeat("a", 36)
	newGH := "ghp_" + strings.Repeat("b", 36)
	oldSt := "rk_live_" + strings.Repeat("c", 24)
	newSt := "rk_live_" + strings.Repeat("d", 24)
	oldSl := "xoxb-1111111111-" + strings.Repeat("e", 24)
	newSl := "xoxb-1111111111-" + strings.Repeat("f", 24)
	cases := []struct {
		name, kind, old, new string
		manualRevoke         bool
	}{
		{"github", "github", oldGH, newGH, false},
		{"stripe", "stripe", oldSt, newSt, true},
		{"slack", "slack", oldSl, newSl, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lab := newTokenLab(t, c.kind, c.old, c.new)
			if c.manualRevoke {
				lab.rollAfter[c.old] = 3 // a person rolls it while Kestiro waits
			}
			prov, err := NewProvider(c.kind, Options{Endpoints: Endpoints{GitHub: lab.srv.URL, Stripe: lab.srv.URL, Slack: lab.srv.URL}})
			if err != nil {
				t.Fatal(err)
			}
			p, kind, ok := Detect(c.old)
			if !ok || p != c.kind {
				t.Fatalf("detect %s: %s %v", c.old, p, ok)
			}
			env := writeEnv(t, "TOKEN="+c.old+"\n")
			old := Credential{Provider: p, Kind: kind, Value: c.old}
			// Without a replacement the rotation explains how to make one.
			if _, err := Rotate(context.Background(), Request{Old: old, Provider: prov, Approve: approveAs("Ana"), Sleep: noSleep}); core.CodeOf(err) != core.ExitUsage {
				t.Fatalf("missing replacement: %v", err)
			}
			nc := Credential{Provider: p, Kind: kind, Value: c.new}
			rep, err := Rotate(context.Background(), Request{Old: old, New: &nc, Provider: prov, Stores: []Store{&FileStore{Path: env}},
				Approve: approveAs("Ana"), Sleep: noSleep, PollEvery: time.Second})
			if err != nil || rep.Outcome != OutcomeRotated {
				t.Fatalf("rotate: %v %+v", err, rep)
			}
			if b, _ := os.ReadFile(env); string(b) != "TOKEN="+c.new+"\n" {
				t.Fatalf(".env = %q", b)
			}
			if st, _ := prov.Check(context.Background(), old); st.Live {
				t.Fatal("old token still works")
			}
		})
	}
}

// TestFailureBeforeRevokeRestores: when a store cannot be updated, the
// earlier stores get the old value back, the created key is removed and the
// old key is not revoked.
func TestFailureBeforeRevokeRestores(t *testing.T) {
	lab := newAWSLab(t)
	lab.add(oldID, oldSecret, "app")
	good := writeEnv(t, "K="+oldSecret+"\n")
	prov, _ := NewProvider("aws", Options{Endpoints: Endpoints{AWSIAM: lab.srv.URL, AWSSTS: lab.srv.URL}})
	old := Credential{Provider: "aws", ID: oldID, Value: oldSecret}
	failing := &failStore{}
	rep, err := Rotate(context.Background(), Request{Old: old, Provider: prov, Stores: []Store{&FileStore{Path: good}, failing},
		Approve: approveAs("Ana"), Sleep: noSleep, PollEvery: time.Second})
	if core.CodeOf(err) != core.ExitPartial || rep.Outcome != OutcomeAborted {
		t.Fatalf("got %v %+v", err, rep)
	}
	if b, _ := os.ReadFile(good); string(b) != "K="+oldSecret+"\n" {
		t.Fatalf("not restored: %q", b)
	}
	if st, _ := prov.Check(context.Background(), old); !st.Live {
		t.Fatal("old key was revoked although the rotation stopped")
	}
	if len(lab.keys) != 1 {
		t.Fatalf("created key was not removed: %d keys", len(lab.keys))
	}
}

type failStore struct{}

func (failStore) Name() string                { return "broken store" }
func (failStore) Ready(context.Context) error { return nil }
func (failStore) Contains(context.Context, Credential) (bool, bool, error) {
	return false, false, nil
}
func (failStore) Replace(context.Context, Credential, Credential) error {
	return errors.New("disk full")
}
func (failStore) Restore(context.Context, Credential, Credential) error { return nil }

func TestOldStillLiveIsPartial(t *testing.T) {
	old := "rk_live_" + strings.Repeat("c", 24)
	nw := "rk_live_" + strings.Repeat("d", 24)
	lab := newTokenLab(t, "stripe", old, nw) // nobody rolls the old key
	prov, _ := NewProvider("stripe", Options{Endpoints: Endpoints{Stripe: lab.srv.URL}})
	nc := Credential{Value: nw}
	rep, err := Rotate(context.Background(), Request{Old: Credential{Provider: "stripe", Value: old}, New: &nc, Provider: prov,
		Approve: approveAs("Ana"), Sleep: noSleep, PollEvery: time.Second, ConfirmTimeout: 3 * time.Second})
	if core.CodeOf(err) != core.ExitPartial || rep.Outcome != OutcomePartial || rep.OldDead {
		t.Fatalf("got %v %+v", err, rep)
	}
}

// TestSignV4KnownVector checks the signer against AWS's published example
// (IAM ListUsers, 30 Aug 2015).
func TestSignV4KnownVector(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	when := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	SignV4(req, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "", "us-east-1", "iam", when)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestMaskAndDetect(t *testing.T) {
	cases := []struct{ in, mask, provider string }{
		{"ghp_" + strings.Repeat("a", 32) + "WXYZ", "ghp_...", "github"},
		{"github_pat_11AAAA" + strings.Repeat("b", 60) + "1234", "github_pat_...", "github"},
		{"sk_live_" + strings.Repeat("c", 20) + "9876", "sk_live_...", "stripe"},
		{"xoxb-123-" + strings.Repeat("d", 20) + "abcd", "xoxb-123-...", "slack"},
		{"AKIA" + strings.Repeat("E", 16), "AKIA...", "aws"},
		{"csk-" + strings.Repeat("a", 48), "csk-...", "cerebras"},
		{"re_abcd1234_" + strings.Repeat("b", 24), "re_...", "resend"},
		{"short", "*****", ""},
	}
	for _, c := range cases {
		if got := Mask(c.in); got != c.mask {
			t.Errorf("Mask(%q) = %q, want %q", c.in, got, c.mask)
		}
		p, _, _ := Detect(c.in)
		if p != c.provider {
			t.Errorf("Detect(%q) = %q, want %q", c.in, p, c.provider)
		}
	}
}

func TestParseStore(t *testing.T) {
	cases := []struct {
		in   string
		name string
		ok   bool
	}{
		{"file:.env", "file .env", true},
		{`file:C:\app\.env`, `file C:\app\.env`, true},
		{"github-actions:acme/shop:AWS_SECRET_ACCESS_KEY:AWS_ACCESS_KEY_ID", "GitHub Actions secret AWS_SECRET_ACCESS_KEY in acme/shop", true},
		{"github-actions:acme:X", "", false},
		{"vault:secret/x", "", false},
		{"file:", "", false},
	}
	for _, c := range cases {
		s, err := ParseStore(c.in)
		if (err == nil) != c.ok {
			t.Errorf("%q: err %v", c.in, err)
			continue
		}
		if c.ok && s.Name() != c.name {
			t.Errorf("%q: name %q", c.in, s.Name())
		}
	}
}

// TestREQ_FIX017_NewValueStaysWhole: a new value can hold the ID of the old
// key by chance. Only the ID beside the value changes, never the value itself.
func TestREQ_FIX017_NewValueStaysWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.env")
	before := "KEY_ID=old\nKEY=SECRETone\n"
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	old, nc := Credential{ID: "old", Value: "SECRETone"}, Credential{ID: "new", Value: "xoldynewz"}
	store := &FileStore{Path: path}
	for _, step := range []struct {
		do   func(context.Context, Credential, Credential) error
		want string
	}{{store.Replace, "KEY_ID=new\nKEY=xoldynewz\n"}, {store.Restore, before}} {
		if err := step.do(context.Background(), old, nc); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); string(b) != step.want {
			t.Errorf("file = %q, want %q", b, step.want)
		}
	}
}

func TestGitHubActionsStoreUsesStdin(t *testing.T) {
	var calls []string
	s := &GitHubActionsStore{Repo: "acme/shop", Secret: "S", IDSecret: "I", Exec: func(_ context.Context, stdin string, args ...string) error {
		calls = append(calls, strings.Join(args, " ")+" <"+stdin)
		return nil
	}}
	if err := s.Replace(context.Background(), Credential{}, Credential{ID: "AKIANEW", Value: "sec"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"secret set S --repo acme/shop <sec", "secret set I --repo acme/shop <AKIANEW"}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %v", calls)
	}
}

// TestAWSWrongSecretIsNotDead: a key ID paired with the wrong secret (a file
// with several keys) is never reported as rejected, so a live key is never
// marked dead and its finding never closed.
func TestAWSWrongSecretIsNotDead(t *testing.T) {
	lab := newAWSLab(t)
	lab.add(oldID, oldSecret, "app")
	prov, _ := NewProvider("aws", Options{Endpoints: Endpoints{AWSIAM: lab.srv.URL, AWSSTS: lab.srv.URL}})
	wrong := Credential{Provider: "aws", Kind: "AWS access key", ID: oldID, Value: strings.Repeat("w", 40)}
	if st, err := prov.Check(context.Background(), wrong); err == nil {
		t.Fatalf("a mismatched secret was read as an answer: %+v", st)
	}
	rep, err := Rotate(context.Background(), Request{Old: wrong, Provider: prov, Approve: approveAs("Ana"), Sleep: noSleep, PollEvery: time.Second})
	if err == nil || rep.Outcome == OutcomeAlreadyDead || rep.OldDead {
		t.Fatalf("rotation with a mismatched secret: %v %+v", err, rep)
	}
	if !lab.keys[oldID].active {
		t.Fatal("the key was changed")
	}
}
