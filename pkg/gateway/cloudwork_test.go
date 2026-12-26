// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/cloudclient/cloudsig"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// machineCloud is the machine side of Kestiro Cloud's API for these tests:
// the same paths, answers and signatures as the real server (which is
// tested with this worker in cloud/server/internal/product).
type machineCloud struct {
	fakeCloud
	org  string
	key  ed25519.PrivateKey
	down bool // no connection

	amu       sync.Mutex
	approvals map[string]*cloudHeld
	policies  []cloudclient.CentralPolicy
	statement string
	reports   []cloudclient.MachineReport
	sessions  map[string][]cloudclient.SessionStep
	agents    []cloudclient.AgentReport
	noPlan    bool
}

type cloudHeld struct {
	cloudclient.HeldAction
	id, status, statement, closedBy string
	outcomes                        []string // what the computer said about the answer
}

func pubOf(k ed25519.PrivateKey) (string, string) {
	pub := k.Public().(ed25519.PublicKey)
	h := sha256.Sum256(pub)
	return base64.StdEncoding.EncodeToString(pub), hex.EncodeToString(h[:])
}

func newMachineCloud(t *testing.T) *machineCloud {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &machineCloud{org: "org-1", key: key, approvals: map[string]*cloudHeld{}, sessions: map[string][]cloudclient.SessionStep{}}
	c.t = t
	return c
}

func (c *machineCloud) setDown(v bool) { c.amu.Lock(); c.down = v; c.amu.Unlock() }

func (c *machineCloud) signingKey() cloudclient.SigningKey {
	pub, id := pubOf(c.key)
	return cloudclient.SigningKey{KeyID: id, PublicKey: pub}
}

func (c *machineCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.amu.Lock()
	down := c.down
	c.amu.Unlock()
	if down {
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, _ := hj.Hijack()
			conn.Close()
		}
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/agent-control")
	send := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	read := func(v any) {
		if err := json.NewDecoder(r.Body).Decode(v); err != nil {
			c.t.Errorf("%s: %v", path, err)
		}
	}
	view := func(h *cloudHeld) cloudclient.CloudApproval {
		return cloudclient.CloudApproval{ID: h.id, Status: h.status, ActionDigest: h.ActionDigest, Statement: h.statement}
	}
	if r.Header.Get(cloudclient.HeaderComponentToken) != testMachineToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case path == "/approvals":
		var in cloudclient.HeldAction
		read(&in)
		c.amu.Lock()
		defer c.amu.Unlock()
		for _, h := range c.approvals {
			if h.RequestKey == in.RequestKey {
				send(view(h))
				return
			}
		}
		h := &cloudHeld{HeldAction: in, id: "cloud-" + strconv.Itoa(len(c.approvals)+1), status: "pending"}
		c.approvals[h.id] = h
		send(view(h))
	case strings.HasPrefix(path, "/approvals/") && strings.HasSuffix(path, "/close"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/approvals/"), "/close")
		var in struct{ Status, By, Reason string }
		read(&in)
		c.amu.Lock()
		defer c.amu.Unlock()
		h := c.approvals[id]
		if h.status == "pending" {
			h.status, h.closedBy = in.Status, in.By
		}
		send(view(h))
	case strings.HasPrefix(path, "/approvals/") && strings.HasSuffix(path, "/outcome"):
		var in struct{ Outcome, Note string }
		read(&in)
		c.amu.Lock()
		defer c.amu.Unlock()
		h := c.approvals[strings.TrimSuffix(strings.TrimPrefix(path, "/approvals/"), "/outcome")]
		h.outcomes = append(h.outcomes, in.Outcome)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(path, "/approvals/"):
		id := strings.TrimPrefix(path, "/approvals/")
		wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
		end := time.Now().Add(time.Duration(wait) * time.Second)
		for {
			c.amu.Lock()
			h := *c.approvals[id]
			c.amu.Unlock()
			if h.status != "pending" || time.Now().After(end) || r.Context().Err() != nil {
				send(view(&h))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	case path == "/policies":
		c.amu.Lock()
		defer c.amu.Unlock()
		send(cloudclient.CentralPolicies{Policies: c.policies, Statement: c.statement, Team: "ops", SigningKey: c.signingKey()})
	case path == "/report":
		var in cloudclient.MachineReport
		read(&in)
		c.amu.Lock()
		c.reports = append(c.reports, in)
		c.amu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case path == "/agents":
		var in struct{ Agents []cloudclient.AgentReport }
		read(&in)
		c.amu.Lock()
		c.agents = in.Agents
		c.amu.Unlock()
		send(map[string]any{"agents": in.Agents})
	case path == "/sessions":
		if c.noPlan {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusPaymentRequired)
			fmt.Fprint(w, `{"code":"plan_limit_reached","detail":"no history"}`)
			return
		}
		var in struct{ Sessions []cloudclient.SessionUpload }
		read(&in)
		c.amu.Lock()
		for _, s := range in.Sessions {
			c.sessions[s.ID] = append(c.sessions[s.ID], s.Steps...)
		}
		c.amu.Unlock()
		send(map[string]any{"sessions": []any{}})
	default:
		c.fakeCloud.ServeHTTP(w, r)
	}
}

// outcome is what the computer said last about an answer.
func (c *machineCloud) outcome(id string) string {
	c.amu.Lock()
	defer c.amu.Unlock()
	if l := c.approvals[id].outcomes; len(l) > 0 {
		return l[len(l)-1]
	}
	return ""
}

func (c *machineCloud) held() []*cloudHeld {
	c.amu.Lock()
	defer c.amu.Unlock()
	out := []*cloudHeld{}
	for _, h := range c.approvals {
		cp := *h
		out = append(out, &cp)
	}
	return out
}

// answer decides a held action the way the server does; change may alter
// the signed decision (attacks).
func (c *machineCloud) answer(id, answer string, phone *testPhone, change func(*cloudsig.Decision)) {
	c.amu.Lock()
	defer c.amu.Unlock()
	h := c.approvals[id]
	d := cloudsig.Decision{OrgID: c.org, MachineID: "cmp_1", ApprovalID: id, RequestID: h.SubjectID, Digest: h.ActionDigest, Answer: answer,
		DecidedAt: time.Now().UTC(), PersonID: "u1", Person: "Priya Shah", Role: "approver", Via: "console"}
	if phone != nil {
		d.Via = "phone"
		d.Phone = phone.sign(c.t, c.org, id, answer, h.ActionDigest)
	}
	if change != nil {
		change(&d)
	}
	st, err := cloudsig.SignDecision(d, c.key)
	if err != nil {
		c.t.Error(err)
	}
	h.statement = st
	h.status = map[string]string{"approve": "approved", "deny": "denied"}[answer]
}

type testPhone struct {
	id  string
	key *ecdsa.PrivateKey
}

func newTestPhone(t *testing.T, id string) *testPhone {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testPhone{id: id, key: k}
}

func (p *testPhone) public(t *testing.T) string {
	b, err := x509.MarshalPKIXPublicKey(&p.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func (p *testPhone) sign(t *testing.T, org, approval, answer, digest string) *cloudsig.Phone {
	at := time.Now().UTC().Format(time.RFC3339)
	sum := sha256.Sum256(cloudsig.PhoneMessage(org, approval, answer, digest, "nonce-1", at))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return &cloudsig.Phone{ID: p.id, Name: "Priya's phone", PublicKey: p.public(t), Nonce: "nonce-1", SignedAt: at,
		Signature: base64.RawURLEncoding.EncodeToString(sig)}
}

// setPolicies signs and offers policies like Cloud does.
func (c *machineCloud) setPolicies(serial int64, refs map[cloudsig.PolicyRef]string) {
	c.amu.Lock()
	defer c.amu.Unlock()
	set := cloudsig.PolicySet{OrgID: c.org, Serial: serial, IssuedAt: time.Now().UTC()}
	c.policies = nil
	for ref, body := range refs {
		sum := sha256.Sum256([]byte(body))
		ref.SHA256 = hex.EncodeToString(sum[:])
		sig, err := policy.Sign([]byte(body), c.key, time.Now())
		if err != nil {
			c.t.Fatal(err)
		}
		set.Policies = append(set.Policies, ref)
		c.policies = append(c.policies, cloudclient.CentralPolicy{Scope: ref.Scope, Target: ref.Target, Version: ref.Version, SHA256: ref.SHA256, Body: body, Signature: string(sig)})
	}
	st, err := cloudsig.SignPolicySet(set, c.key)
	if err != nil {
		c.t.Fatal(err)
	}
	c.statement = st
}

// linkedEnv is a runtime on a computer linked to c, with the gateway not
// following by itself.
func linkedEnv(t *testing.T, c *machineCloud, pol string) (*testEnv, *CloudWorker) {
	t.Helper()
	env := newEnv(t, pol, true, Options{NoCloud: true, ApprovalWait: 20 * time.Second})
	srv := httptest.NewServer(c)
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	cl, err := cloudclient.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cl.MachineToken = testMachineToken
	key := c.signingKey()
	prof := &cloudclient.Profile{Server: srv.URL, MachineID: "cmp_1", MachineName: "laptop", MachineOrgID: c.org, MachineOrg: "Acme", SigningKey: &key}
	if err := prof.Save(env.dir); err != nil {
		t.Fatal(err)
	}
	env.paths.CentralDir = filepath.Join(env.paths.Dir, "central")
	return env, &CloudWorker{DB: env.db, Kill: env.rt.Kill, Recorder: env.rt.Recorder, Paths: env.paths, Home: env.dir,
		Link: CloudLink{Client: cl, MachineID: "cmp_1", Version: "test", Home: env.dir}, Poll: 50 * time.Millisecond, History: 50 * time.Millisecond,
		Logf: func(f string, a ...any) { t.Logf(f, a...) }}
}

func runWorker(t *testing.T, w *CloudWorker) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(ctx) }()
	stop = sync.OnceFunc(func() { cancel(); <-done })
	t.Cleanup(stop)
	return stop
}

const holdWrites = `version: 1
mode: enforce
defaults:
  read: allow
  write: require_approval
`

type callOut struct {
	res Result
	err error
	ran bool
}

func startHeldCall(env *testEnv, tool string, args map[string]any) <-chan callOut {
	out := make(chan callOut, 1)
	go func() {
		var o callOut
		o.res, o.err = env.gw.Call(context.Background(), CallRequest{Identity: bot, Server: "docs", Tool: tool, Args: args},
			func(context.Context, *engine.Call) ([]byte, error) { o.ran = true; return []byte(`{"ok":true}`), nil })
		out <- o
	}()
	return out
}

func waitOut(t *testing.T, ch <-chan callOut) callOut {
	t.Helper()
	select {
	case o := <-ch:
		return o
	case <-time.After(25 * time.Second):
		t.Fatal("the held action did not finish")
		return callOut{}
	}
}

// TestREQ_GAP002_HeldActionAnsweredInCloud: an action held on a computer
// appears in Cloud within a second, and the answer lets it go ahead or
// denies it here.
func TestREQ_GAP002_HeldActionAnsweredInCloud(t *testing.T) {
	c := newMachineCloud(t)
	env, w := linkedEnv(t, c, holdWrites)
	runWorker(t, w)
	for _, tc := range []struct {
		answer string
		runs   bool
	}{{"approve", true}, {"deny", false}} {
		n := len(c.held())
		start := time.Now()
		ch := startHeldCall(env, "send_mail", map[string]any{"to": "ana@example.com", "body": "Hello"})
		waitFor(t, 5*time.Second, func() bool { return len(c.held()) == n+1 }, "held action in Cloud")
		took := time.Since(start)
		if took > 3*time.Second {
			t.Fatalf("the held action took %s to appear in Cloud", took)
		}
		var h *cloudHeld
		for _, x := range c.held() {
			if x.status == "pending" {
				h = x
			}
		}
		if h.Kind != "guard_call" || h.Tool != "send_mail" || h.ActionDigest == "" || h.NeedsPhone {
			t.Fatalf("held action: %+v", h.HeldAction)
		}
		sent := time.Now()
		c.answer(h.id, tc.answer, nil, nil)
		o := waitOut(t, ch)
		if o.err != nil || o.ran != tc.runs {
			t.Fatalf("%s: ran=%v %+v %v", tc.answer, o.ran, o.res, o.err)
		}
		t.Logf("held to Cloud %s, %s back to the agent %s", took.Round(time.Millisecond), tc.answer, time.Since(sent).Round(time.Millisecond))
		rec, err := env.rt.Approvals.Get(context.Background(), h.SubjectID)
		if err != nil || rec.DecidedBy != "Priya Shah" {
			t.Fatalf("local record: %+v %v", rec, err)
		}
		waitFor(t, 5*time.Second, func() bool { return c.outcome(h.id) == "used" }, "Cloud told that the answer was used")
	}
}

// TestREQ_GAP002_WrongAnswersAreRefused: an answer signed for another
// action, request, computer or organization, or by another key, never lets
// an action go ahead, and the computer can still answer.
func TestREQ_GAP002_WrongAnswersAreRefused(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, change := range map[string]func(*cloudsig.Decision){
		"action":       func(d *cloudsig.Decision) { d.Digest = strings.Repeat("a", 64) },
		"request":      func(d *cloudsig.Decision) { d.RequestID = "apr_other" },
		"approval":     func(d *cloudsig.Decision) { d.ApprovalID = "cloud-99" },
		"computer":     func(d *cloudsig.Decision) { d.MachineID = "cmp_2" },
		"organization": func(d *cloudsig.Decision) { d.OrgID = "org-2" },
		"key":          nil,
	} {
		t.Run(name, func(t *testing.T) {
			c := newMachineCloud(t)
			env, w := linkedEnv(t, c, holdWrites)
			if name == "key" {
				good := c.key
				defer func() { c.key = good }()
				c.key = other // Cloud's answers are signed with a key this computer does not know
			}
			runWorker(t, w)
			ch := startHeldCall(env, "send_mail", map[string]any{"to": "x"})
			waitFor(t, 5*time.Second, func() bool { return len(c.held()) == 1 }, "held action in Cloud")
			h := c.held()[0]
			c.answer(h.id, "approve", nil, change)
			waitFor(t, 5*time.Second, func() bool {
				var problem string
				_ = env.db.QueryRow(`SELECT problem FROM cloud_approvals WHERE local_id=?`, h.SubjectID).Scan(&problem)
				return problem != ""
			}, "the answer refused")
			rec, _ := env.rt.Approvals.Get(context.Background(), h.SubjectID)
			if rec.Status != approvals.StatusPending {
				t.Fatalf("a wrong answer changed the request: %+v", rec)
			}
			waitFor(t, 5*time.Second, func() bool { return c.outcome(h.id) == "not_used" }, "Cloud told that the answer was not used")
			if _, err := env.rt.Approvals.Decide(context.Background(), h.SubjectID, approvals.Decision{By: "ana", Reason: "no"}); err != nil {
				t.Fatal(err)
			}
			if o := waitOut(t, ch); o.ran {
				t.Fatal("the action ran on a wrong answer")
			}
		})
	}
}

// TestREQ_GAP002_AnswerCannotBeUsedAgain: a signed answer to one request
// does nothing for the same action asked again.
func TestREQ_GAP002_AnswerCannotBeUsedAgain(t *testing.T) {
	c := newMachineCloud(t)
	env, w := linkedEnv(t, c, holdWrites)
	runWorker(t, w)
	args := map[string]any{"to": "x"}
	ch := startHeldCall(env, "send_mail", args)
	waitFor(t, 5*time.Second, func() bool { return len(c.held()) == 1 }, "held action")
	first := c.held()[0]
	c.answer(first.id, "approve", nil, nil)
	if o := waitOut(t, ch); !o.ran {
		t.Fatalf("not run: %+v", o.res)
	}
	old := c.held()[0].statement
	ch = startHeldCall(env, "send_mail", args) // the very same action
	waitFor(t, 5*time.Second, func() bool { return len(c.held()) == 2 }, "second held action")
	c.amu.Lock()
	for id, h := range c.approvals {
		if id != first.id {
			if h.ActionDigest != first.ActionDigest {
				t.Error("the same action has another digest")
			}
			h.status, h.statement = "approved", old // the old answer sent again
		}
	}
	c.amu.Unlock()
	time.Sleep(500 * time.Millisecond)
	select {
	case o := <-ch:
		t.Fatalf("an old answer ended the new request: ran=%v", o.ran)
	default:
	}
	recs, _ := env.rt.Approvals.List(context.Background(), approvals.Filter{Status: approvals.StatusPending})
	if len(recs) != 1 {
		t.Fatalf("%d pending", len(recs))
	}
	if _, err := env.rt.Approvals.Decide(context.Background(), recs[0].ID, approvals.Decision{By: "ana"}); err != nil {
		t.Fatal(err)
	}
	if o := waitOut(t, ch); o.ran {
		t.Fatal("the action ran twice on one answer")
	}
}

// TestREQ_GAP002_WithoutConnectionTheComputerDecides: no connection means
// that answering here works, that nobody answering means no, and that Cloud
// learns about it when the connection is back.
func TestREQ_GAP002_WithoutConnectionTheComputerDecides(t *testing.T) {
	c := newMachineCloud(t)
	env, w := linkedEnv(t, c, holdWrites)
	runWorker(t, w)
	ctx := context.Background()
	ch := startHeldCall(env, "send_mail", map[string]any{"to": "one"})
	waitFor(t, 5*time.Second, func() bool { return len(c.held()) == 1 }, "held action")
	c.setDown(true)
	id := c.held()[0].SubjectID
	if _, err := env.rt.Approvals.Decide(ctx, id, approvals.Decision{Approve: true, By: "ana"}); err != nil {
		t.Fatal(err)
	}
	if o := waitOut(t, ch); !o.ran {
		t.Fatalf("a local answer did not work offline: %+v", o.res)
	}
	// Nobody answers: denied when the time runs out.
	rec, err := env.rt.Approvals.Request(ctx, approvals.Request{Source: approvals.SourceGuard, What: "Send mail", Target: "docs", Who: "bot", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := env.rt.Approvals.Wait(ctx, rec.ID, 0)
	if err != nil || got.Status != approvals.StatusExpired {
		t.Fatalf("offline timeout: %+v %v", got, err)
	}
	c.setDown(false)
	waitFor(t, 15*time.Second, func() bool { h := c.held(); return h[0].status == "approved" && h[0].closedBy == "ana" }, "Cloud told about the local answer")
}

// TestREQ_GAP077_GateNeedsATrustedPhone: moving money needs a phone this
// computer trusts. Cloud alone cannot approve it, an unknown phone cannot,
// and once a person here trusts the phone its answer counts.
func TestREQ_GAP077_GateNeedsATrustedPhone(t *testing.T) {
	c := newMachineCloud(t)
	env, w := linkedEnv(t, c, holdWrites)
	runWorker(t, w)
	ctx := context.Background()
	ask := func() (approvals.Record, *cloudHeld) {
		n := len(c.held())
		rec, err := env.rt.Approvals.Request(ctx, approvals.Request{Source: approvals.SourceGuard, Kind: "tool_call", What: "Refund USD 120.00",
			Target: "stripe", Who: "bot", Gate: true, Digest: approvals.ActionDigest("refund", n), Timeout: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, func() bool { return len(c.held()) == n+1 }, "gate in Cloud")
		for _, h := range c.held() {
			if h.SubjectID == rec.ID {
				if !h.NeedsPhone || h.Risk != "critical" {
					t.Fatalf("gate: %+v", h.HeldAction)
				}
				return rec, h
			}
		}
		return rec, nil
	}
	status := func(id string) approvals.Status { r, _ := env.rt.Approvals.Get(ctx, id); return r.Status }
	problem := func(id string) string {
		var p string
		_ = env.db.QueryRow(`SELECT problem FROM cloud_approvals WHERE local_id=?`, id).Scan(&p)
		return p
	}
	// Without a phone.
	rec, h := ask()
	c.answer(h.id, "approve", nil, nil)
	waitFor(t, 5*time.Second, func() bool { return problem(rec.ID) != "" }, "gate without a phone refused")
	if status(rec.ID) != approvals.StatusPending {
		t.Fatal("a gate was approved without a phone")
	}
	// With a phone this computer does not know: held until a person trusts it.
	phone := newTestPhone(t, "dev-1")
	rec, h = ask()
	c.answer(h.id, "approve", phone, nil)
	waitFor(t, 5*time.Second, func() bool { return strings.Contains(problem(rec.ID), "does not trust that phone yet") }, "unknown phone")
	if status(rec.ID) != approvals.StatusPending {
		t.Fatal("a gate was approved on an unknown phone")
	}
	code := PhoneCode(phone.public(t))
	if !strings.Contains(problem(rec.ID), code) {
		t.Fatalf("the message does not show the code %s: %s", code, problem(rec.ID))
	}
	if _, err := TrustPhone(ctx, env.db, strings.ToLower(code), "ana", true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return status(rec.ID) == approvals.StatusApproved }, "approved after trusting the phone")
	got, _ := env.rt.Approvals.Get(ctx, rec.ID)
	if got.PresenceKey != "dev-1" || got.DecidedBy != "Priya Shah" {
		t.Fatalf("record: %+v", got)
	}
	// The same phone id with another key is refused.
	rec, h = ask()
	c.answer(h.id, "approve", newTestPhone(t, "dev-1"), nil)
	waitFor(t, 5*time.Second, func() bool { return strings.Contains(problem(rec.ID), "different key") }, "changed phone key")
	if status(rec.ID) != approvals.StatusPending {
		t.Fatal("a phone with another key approved a gate")
	}
	// A phone's no always counts.
	rec, h = ask()
	c.answer(h.id, "deny", newTestPhone(t, "dev-9"), nil)
	waitFor(t, 5*time.Second, func() bool { return status(rec.ID) == approvals.StatusDenied }, "denied on a phone")
}

const denyWrites = `version: 1
mode: enforce
defaults:
  read: allow
  write: deny
`

// TestREQ_GRD014_CentralPolicyAppliesAndStaysOffline: a signed policy from
// Cloud is in force within seconds and reported; an unsigned, changed or
// older one is refused; the last good one keeps working offline; a policy
// for one agent leaves the others alone.
func TestREQ_GRD014_CentralPolicyAppliesAndStaysOffline(t *testing.T) {
	c := newMachineCloud(t)
	env, w := linkedEnv(t, c, basePolicy)
	ctx := context.Background()
	rt, err := guard.Open(ctx, env.db, guard.Options{Paths: &env.paths, ApprovalWait: -1})
	if err != nil {
		t.Fatal(err)
	}
	body := denyWrites
	decide := func(agent string) policy.Action {
		if err := rt.ReloadPolicy(); err != nil {
			t.Fatal(err)
		}
		return rt.Engine.Decide(&engine.Call{AgentID: agent, Server: "docs", Tool: "send_mail", Args: map[string]any{}, Time: time.Now()}).Action
	}
	if a := decide("bot"); a != policy.Allow {
		t.Fatalf("before: %s", a)
	}
	c.setPolicies(1, map[cloudsig.PolicyRef]string{{Scope: "agent", Target: "bot", Version: 1}: body, {Scope: "team", Target: "sales", Version: 4}: holdWrites})
	stop := runWorker(t, w)
	waitFor(t, 10*time.Second, func() bool { return decide("bot") == policy.Deny }, "central policy in force")
	if a := decide("other"); a != policy.Allow {
		t.Fatalf("a policy for one agent changed another: %s", a)
	}
	waitFor(t, 5*time.Second, func() bool {
		c.amu.Lock()
		defer c.amu.Unlock()
		n := len(c.reports)
		return n > 0 && len(c.reports[n-1].Policies) == 1 && c.reports[n-1].Policies[0].Version == 1 && c.reports[n-1].PolicyProblem == ""
	}, "report of the version in force")

	try := func(what, want string) {
		t.Helper()
		_, err := w.SyncPolicies(ctx)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", what, err)
		}
		if decide("bot") != policy.Deny {
			t.Fatalf("%s changed the policy in force", what)
		}
	}
	good, goodPolicies := c.statement, c.policies
	stop()
	// Changed after signing.
	c.setPolicies(2, map[cloudsig.PolicyRef]string{{Scope: "global", Version: 2}: basePolicy})
	c.policies[0].Body = strings.Replace(basePolicy, "write: allow", "write: allow # changed", 1)
	try("a changed policy", "not the one that was signed")
	c.policies = nil
	try("a missing policy", "is missing")
	c.statement = ""
	try("an unsigned list", "not signed")
	newer := c.key
	_, c.key, _ = ed25519.GenerateKey(rand.Reader)
	c.setPolicies(9, map[cloudsig.PolicyRef]string{{Scope: "global", Version: 3}: basePolicy})
	try("another key", "new key")
	c.key = newer
	// A newer list, then the older one sent again.
	c.setPolicies(3, map[cloudsig.PolicyRef]string{{Scope: "global", Version: 2}: body})
	if changed, err := w.SyncPolicies(ctx); err != nil || !changed {
		t.Fatalf("newer list: %v %v", changed, err)
	}
	if decide("other") != policy.Deny {
		t.Fatal("the newer list is not in force")
	}
	c.statement, c.policies = good, goodPolicies
	if _, err := w.SyncPolicies(ctx); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("an older list: %v", err)
	}
	if decide("other") != policy.Deny {
		t.Fatal("an older list came back in force")
	}
	// No connection: a fresh start still enforces it.
	c.setDown(true)
	if _, err := w.SyncPolicies(ctx); !errors.Is(err, errUnreachable) {
		t.Fatalf("offline: %v", err)
	}
	rt2, err := guard.Open(ctx, env.db, guard.Options{Paths: &env.paths, ApprovalWait: -1})
	if err != nil {
		t.Fatal(err)
	}
	if a := rt2.Engine.Decide(&engine.Call{AgentID: "x", Tool: "send_mail", Time: time.Now()}).Action; a != policy.Deny {
		t.Fatalf("offline start: %s", a)
	}
	// A file changed on disk stops loading instead of enforcing less.
	files, _ := filepath.Glob(filepath.Join(env.paths.CentralDir, "*.yaml"))
	for _, f := range files {
		if err := os.WriteFile(f, []byte(basePolicy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := rt2.ReloadPolicy(); err == nil || !strings.Contains(err.Error(), "changed after it was signed") {
		t.Fatalf("changed file: %v", err)
	}
	// Withdrawn everywhere: an empty newer list removes them.
	c.setDown(false)
	c.setPolicies(5, nil)
	if _, err := w.SyncPolicies(ctx); err != nil {
		t.Fatal(err)
	}
	if decide("other") != policy.Allow {
		t.Fatal("a withdrawn policy is still in force")
	}
}

// TestREQ_GRD008_HistoryUploadFollowsTheSharingSettings: steps go up once,
// linked by their hashes; what tools were given and returned goes only
// when a person turned that on, and secrets never.
func TestREQ_GRD008_HistoryUploadFollowsTheSharingSettings(t *testing.T) {
	c := newMachineCloud(t)
	env, w := linkedEnv(t, c, basePolicy)
	if err := w.fill(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := env.rt.Recorder.StartSession(ctx, recorder.SessionStart{Agent: "claude-code", Source: "hooks"})
	if err != nil {
		t.Fatal(err)
	}
	add := func(r recorder.Record) recorder.Record {
		r.SessionID = s.ID
		out, err := env.rt.Recorder.Append(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	call := add(recorder.Record{Kind: recorder.KindCall, Tool: "Edit", Decision: "allow", LatencyUS: 1700,
		Args: json.RawMessage(`{"path":"a.txt","key":"` + "sk_" + "live_" + "abcdefghijklmnopqrstuvwx" + `"}`)})
	link, _ := json.Marshal(recorder.Link{CallSeq: call.Seq, Changes: []recorder.Change{{Kind: "file", Name: "a.txt", Action: recorder.Changed, Before: "1", After: "2"}}})
	add(recorder.Record{Kind: recorder.KindResult, Tool: "Edit", Result: json.RawMessage(`{"ok":true}`), Data: link})
	if n, err := w.UploadHistory(ctx, DefaultSharing()); err != nil || n != 2 {
		t.Fatalf("sent %d %v", n, err)
	}
	steps := c.sessions[s.ID]
	if len(steps) != 2 || steps[0].Args != "" || steps[1].Result != "" || steps[1].Changes != nil || steps[0].LatencyMS != 2 {
		t.Fatalf("steps without content: %+v", steps)
	}
	if steps[1].Kind != "result" || steps[1].CallSeq == nil || *steps[1].CallSeq != 1 || steps[1].PrevHash != steps[0].Hash {
		t.Fatalf("link: %+v", steps[1])
	}
	if n, err := w.UploadHistory(ctx, DefaultSharing()); err != nil || n != 0 {
		t.Fatalf("sent again: %d %v", n, err)
	}
	// Turned on: content goes, masked.
	add(recorder.Record{Kind: recorder.KindCall, Tool: "Bash", Decision: "deny", Reason: "no", Args: json.RawMessage(`{"command":"echo ` + "sk_" + "live_" + "abcdefghijklmnopqrstuvwx" + `"}`)})
	if _, err := w.UploadHistory(ctx, CloudSharing{History: true, Content: true}); err != nil {
		t.Fatal(err)
	}
	steps = c.sessions[s.ID]
	if len(steps) != 3 || !strings.Contains(steps[2].Args, "echo") || steps[2].Reason != "no" {
		t.Fatalf("steps with content: %+v", steps[2])
	}
	if all, _ := json.Marshal(c.sessions); strings.Contains(string(all), "sk_live_abc") {
		t.Fatal("a secret was sent")
	}
	agents, err := w.agents(ctx)
	if err != nil || len(agents) != 1 || agents[0].Kind != "coding_tool" {
		t.Fatalf("agents: %+v %v", agents, err)
	}
	c.noPlan = true
	add(recorder.Record{Kind: recorder.KindCall, Tool: "Read", Decision: "allow"})
	if _, err := w.UploadHistory(ctx, DefaultSharing()); !cloudclient.IsCode(err, "plan_limit_reached") {
		t.Fatalf("plan: %v", err)
	}
}

// TestCloudWorkerLease: one worker at a time does the shared work, and
// another takes over within seconds.
func TestCloudWorkerLease(t *testing.T) {
	c := newMachineCloud(t)
	env, w1 := linkedEnv(t, c, holdWrites)
	w2 := &CloudWorker{DB: w1.DB, Kill: w1.Kill, Recorder: w1.Recorder, Paths: w1.Paths, Home: w1.Home, Link: w1.Link, Poll: w1.Poll, History: w1.History,
		Name: "background", Always: true, Logf: w1.Logf}
	stop1 := runWorker(t, w1)
	waitFor(t, 5*time.Second, func() bool {
		var h string
		_ = env.db.QueryRow(`SELECT holder FROM cloud_lease`).Scan(&h)
		return h == w1.holder && h != ""
	}, "first worker leads")
	runWorker(t, w2)
	waitFor(t, 10*time.Second, func() bool {
		fs, _ := CloudFollowers(context.Background(), env.db)
		return len(fs) == 2 && fs[0].Always
	}, "two workers")
	stop1()
	start := time.Now()
	ch := startHeldCall(env, "send_mail", nil)
	waitFor(t, 8*time.Second, func() bool { return len(c.held()) == 1 }, "the second worker takes over")
	t.Logf("took over in %s", time.Since(start).Round(time.Millisecond))
	c.answer(c.held()[0].id, "approve", nil, nil)
	if o := waitOut(t, ch); !o.ran {
		t.Fatal("not run")
	}
}
