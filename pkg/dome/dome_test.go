// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/store"
)

// EID-002: no decision ever exceeds the action's maximum, the environment's
// maximum or the requested level; irreversible and gated actions and
// critical systems without pre-approval stop at Ask first.
func TestREQ_EID002_NoActionExceedsItsMaximum(t *testing.T) {
	n := 0
	for _, spec := range Catalogue {
		for _, env := range []string{"lab", "staging", "production", ""} {
			for req := WatchOnly; req <= FullyAutomatic; req++ {
				for _, crit := range []bool{false, true} {
					for _, pre := range []bool{false, true} {
						for _, verified := range []bool{false, true} {
							for _, raise := range []bool{false, true} {
								for _, replay := range []bool{false, true} {
									for _, conf := range []float64{0, 0.5, 0.95} {
										in := DecisionInput{Kind: spec.Kind, Requested: req, Env: env, CriticalSys: crit, PreApproved: pre,
											TargetVerified: verified, ProductionRaise: raise, SafetyReplay: replay, Confidence: conf}
										d := Decide(in)
										n++
										fail := func(why string) {
											t.Fatalf("%s: %+v -> %s (%v)", why, in, d.Effective.Text(), d.Reasons)
										}
										if d.Effective > req {
											fail("raised above the requested level")
										}
										if d.Effective > spec.Ceiling {
											fail("above the action maximum")
										}
										envMax := envCeiling(env)
										if (env == "production" || env == "") && raise && spec.Reversible && spec.NeedsTTL {
											envMax = ActAndTell
										}
										if d.Effective > envMax {
											fail("above the environment maximum")
										}
										if (env == "production" || env == "") && d.Effective > ActAndTell {
											fail("production above Act and tell me")
										}
										if !spec.Reversible && d.Effective > AskFirst {
											fail("irreversible action automatic")
										}
										if spec.Gate != "" && d.Effective > AskFirst {
											fail("gated action automatic")
										}
										if conf <= 0 && d.Automatic {
											fail("unknown confidence acted automatically")
										}
										if crit && !pre && d.Effective > AskFirst {
											fail("critical system without pre-approval automatic")
										}
										if !verified && d.Effective > AskFirst {
											fail("unverified target automatic")
										}
										if conf > 0 && conf < ConfidenceFloor && d.Effective > Suggest {
											fail("low confidence above Suggest")
										}
										if spec.NeedsTTL && (d.TTL <= 0 || d.TTL > MaxTTL) {
											fail("block without a time limit")
										}
										if !raise && !replay && d.Effective > AskFirst {
											fail("above Ask first without a signed safety replay")
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	t.Logf("checked %d decisions", n)
	// Impact limit: the sixth host isolation in one incident needs a person.
	d := Decide(DecisionInput{Kind: "isolate_host", Requested: ActAndTell, Env: "staging", TargetVerified: true, SafetyReplay: true, Confidence: 0.95, SoFar: map[string]int{"hosts": 5}})
	if d.Automatic || !strings.Contains(strings.Join(d.Reasons, " "), "Impact limit") {
		t.Fatalf("impact limit not applied: %+v", d)
	}
	if d := Decide(DecisionInput{Kind: "format_disk", Requested: FullyAutomatic}); d.Refused == "" || d.Effective != WatchOnly {
		t.Fatalf("unknown action not refused: %+v", d)
	}
}

// fakeVendors is a stand-in for the Cloudflare, Okta and CrowdStrike APIs
// with real state, so act, check and undo are observable.
type fakeVendors struct {
	mu      sync.Mutex
	rules   map[string]string // id -> ip
	users   map[string]string // id -> status
	devices map[string]string // id -> status
	hits    atomic.Int32
	nextID  int
}

func newFakeVendors() *fakeVendors {
	return &fakeVendors{rules: map[string]string{}, users: map[string]string{"00u1abc": "ACTIVE"}, devices: map[string]string{"0123456789abcdef0123456789abcdef": "normal"}}
}

func (f *fakeVendors) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	auth := r.Header.Get("Authorization")
	switch {
	case strings.HasPrefix(p, "/cf/zones/zone1/firewall/access_rules/rules"):
		if auth != "Bearer cf-token" {
			w.WriteHeader(403)
			return
		}
		id := strings.TrimPrefix(strings.TrimPrefix(p, "/cf/zones/zone1/firewall/access_rules/rules"), "/")
		switch {
		case r.Method == "POST" && id == "":
			var body struct {
				Mode          string `json:"mode"`
				Configuration struct{ Target, Value string }
			}
			json.NewDecoder(r.Body).Decode(&body)
			f.nextID++
			rid := fmt.Sprintf("rule%d", f.nextID)
			f.rules[rid] = body.Configuration.Value
			fmt.Fprintf(w, `{"success":true,"errors":[],"result":{"id":%q}}`, rid)
		case r.Method == "GET":
			ip, ok := f.rules[id]
			if !ok {
				w.WriteHeader(404)
				io.WriteString(w, `{"success":false,"errors":[{"message":"not found"}]}`)
				return
			}
			fmt.Fprintf(w, `{"success":true,"result":{"id":%q,"mode":"block","configuration":{"target":"ip","value":%q}}}`, id, ip)
		case r.Method == "DELETE":
			delete(f.rules, id)
			fmt.Fprintf(w, `{"success":true,"result":{"id":%q}}`, id)
		}
	case strings.HasPrefix(p, "/okta/api/v1/users/"):
		if auth != "SSWS okta-token" {
			w.WriteHeader(401)
			return
		}
		rest := strings.TrimPrefix(p, "/okta/api/v1/users/")
		parts := strings.SplitN(rest, "/", 2)
		id := parts[0]
		if _, ok := f.users[id]; !ok {
			w.WriteHeader(404)
			return
		}
		switch {
		case len(parts) == 1 && r.Method == "GET":
			fmt.Fprintf(w, `{"id":%q,"status":%q}`, id, f.users[id])
		case parts[1] == "sessions" && r.Method == "DELETE":
			w.WriteHeader(204)
		case parts[1] == "lifecycle/suspend":
			f.users[id] = "SUSPENDED"
			io.WriteString(w, `{}`)
		case parts[1] == "lifecycle/unsuspend":
			f.users[id] = "ACTIVE"
			io.WriteString(w, `{}`)
		}
	case p == "/cs/oauth2/token":
		r.ParseForm()
		if r.Form.Get("client_secret") != "cs-secret" {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, `{"access_token":"cs-bearer","expires_in":1799}`)
	case strings.HasPrefix(p, "/cs/devices/"):
		if auth != "Bearer cs-bearer" {
			w.WriteHeader(401)
			return
		}
		if p == "/cs/devices/entities/devices-actions/v2" {
			var body struct{ IDs []string }
			json.NewDecoder(r.Body).Decode(&body)
			for _, id := range body.IDs {
				if r.URL.Query().Get("action_name") == "contain" {
					f.devices[id] = "contained"
				} else {
					f.devices[id] = "normal"
				}
			}
			io.WriteString(w, `{"resources":[{"id":"x"}],"errors":[]}`)
			return
		}
		id := r.URL.Query().Get("ids")
		fmt.Fprintf(w, `{"resources":[{"device_id":%q,"status":%q}]}`, id, f.devices[id])
	default:
		http.NotFound(w, r)
	}
}

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func testAdapters(url string) (*Cloudflare, *Okta, *CrowdStrike) {
	c := &http.Client{Timeout: 5 * time.Second}
	return &Cloudflare{BaseURL: url + "/cf", ZoneID: "zone1", Token: "cf-token", HTTP: c},
		&Okta{BaseURL: url + "/okta", Token: "okta-token", HTTP: c},
		&CrowdStrike{BaseURL: url + "/cs", ClientID: "id", ClientSecret: "cs-secret", HTTP: c}
}

// EID-003: each adapter passes act -> verify -> undo -> verify against the
// vendor stand-in; dry runs send nothing; live runs need credentials and a
// named approver; blocks expire on their time limit.
func TestREQ_EID003_AdaptersActVerifyUndoVerify(t *testing.T) {
	ctx := context.Background()
	fv := newFakeVendors()
	srv := httptest.NewServer(fv)
	defer srv.Close()
	cf, okta, cs := testAdapters(srv.URL)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	x := NewExecutor(openDB(t), cf, okta, cs)
	x.Now = func() time.Time { return now }
	approve := &Approval{By: "Dana Lee", Reason: "Incident 4 containment"}

	cases := []struct {
		adapter, kind, target string
		present               func() bool
	}{
		{"cloudflare", "block_ip", "203.0.113.7", func() bool { return len(fv.rules) == 1 }},
		{"okta", "disable_account", "00u1abc", func() bool { return fv.users["00u1abc"] == "SUSPENDED" }},
		{"crowdstrike", "isolate_host", "0123456789abcdef0123456789abcdef", func() bool { return fv.devices["0123456789abcdef0123456789abcdef"] == "contained" }},
	}
	for _, c := range cases {
		dec := Decide(DecisionInput{Kind: c.kind, Requested: AskFirst, Env: "staging", TargetVerified: true})
		// Dry run: described, nothing sent.
		before := fv.hits.Load()
		rec, err := x.Run(ctx, Request{Adapter: c.adapter, Action: Action{Kind: c.kind, Target: c.target, Reason: "test"}, Decision: dec})
		if err != nil || rec.State != StateDryRun || rec.Plan == "" {
			t.Fatalf("%s dry run: %+v %v", c.adapter, rec, err)
		}
		if fv.hits.Load() != before {
			t.Fatalf("%s dry run contacted the vendor", c.adapter)
		}
		// Live without approval is refused.
		if _, err := x.Run(ctx, Request{Adapter: c.adapter, Action: Action{Kind: c.kind, Target: c.target}, Decision: dec, Live: true}); core.CodeOf(err) != core.ExitRefused {
			t.Fatalf("%s live without approval: %v", c.adapter, err)
		}
		// Act and verify.
		rec, err = x.Run(ctx, Request{Adapter: c.adapter, Action: Action{Kind: c.kind, Target: c.target, Reason: "test"}, Decision: dec, Live: true, Approval: approve})
		if err != nil {
			t.Fatalf("%s act: %v", c.adapter, err)
		}
		if rec.State != StateActive || !c.present() {
			t.Fatalf("%s not active: %+v", c.adapter, rec)
		}
		// Undo and verify it is gone.
		rec, err = x.Undo(ctx, rec.ID)
		if err != nil {
			t.Fatalf("%s undo: %v", c.adapter, err)
		}
		if rec.State != StateUndone || c.present() {
			t.Fatalf("%s still in place after undo: %+v", c.adapter, rec)
		}
		if _, err := x.Undo(ctx, rec.ID); core.CodeOf(err) != core.ExitUsage {
			t.Fatalf("%s double undo: %v", c.adapter, err)
		}
	}

	// A sign-out cannot be read back from Okta: reported as not confirmed.
	dec := Decide(DecisionInput{Kind: "revoke_sessions", Requested: AskFirst, Env: "production", TargetVerified: true})
	rec, err := x.Run(ctx, Request{Adapter: "okta", Action: Action{Kind: "revoke_sessions", Target: "00u1abc"}, Decision: dec, Live: true, Approval: approve})
	if err != nil || rec.State != StateUnverified || !strings.Contains(rec.Detail, "admin console") {
		t.Fatalf("unverifiable action not flagged: %+v %v", rec, err)
	}

	// Time limit: a block expires and is removed.
	dec = Decide(DecisionInput{Kind: "block_ip", Requested: ActAndTell, Env: "staging", TargetVerified: true, TTL: time.Hour})
	rec, err = x.Run(ctx, Request{Adapter: "cloudflare", Action: Action{Kind: "block_ip", Target: "198.51.100.9"}, Decision: dec, Live: true, Approval: approve})
	if err != nil || rec.State != StateActive || !rec.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("block with time limit: %+v %v", rec, err)
	}
	if done, errs := x.ExpireDue(ctx); len(done) != 0 || len(errs) != 0 {
		t.Fatalf("expired too early: %v %v", done, errs)
	}
	now = now.Add(61 * time.Minute)
	done, errs := x.ExpireDue(ctx)
	if len(errs) != 0 || len(done) != 1 || done[0].State != StateExpired || len(fv.rules) != 0 {
		t.Fatalf("expiry: %v %v rules=%v", done, errs, fv.rules)
	}

	// Without credentials nothing can be sent.
	bare := NewExecutor(openDB(t))
	if _, err := bare.Run(ctx, Request{Adapter: "cloudflare", Action: Action{Kind: "block_ip", Target: "203.0.113.7"}, Decision: dec, Live: true, Approval: approve}); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("live run without credentials: %v", err)
	}
	if rec, err := bare.Run(ctx, Request{Adapter: "cloudflare", Action: Action{Kind: "block_ip", Target: "203.0.113.7"}, Decision: dec}); err != nil || !strings.Contains(rec.Plan, "mode=block") {
		t.Fatalf("dry run without credentials: %+v %v", rec, err)
	}
	// An action limited to Suggest is never carried out.
	low := Decide(DecisionInput{Kind: "block_ip", Requested: Suggest, Env: "lab", TargetVerified: true})
	if _, err := x.Run(ctx, Request{Adapter: "cloudflare", Action: Action{Kind: "block_ip", Target: "203.0.113.8"}, Decision: low, Live: true, Approval: approve}); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("suggest-only action carried out: %v", err)
	}
	// Wrong credentials surface as a plain message without the token.
	cf.Token = "wrong"
	_, err = x.Run(ctx, Request{Adapter: "cloudflare", Action: Action{Kind: "block_ip", Target: "203.0.113.9"}, Decision: dec, Live: true, Approval: approve})
	if err == nil || strings.Contains(err.Error(), "wrong") || !strings.Contains(err.Error(), "refused the credentials") {
		t.Fatalf("credential error: %v", err)
	}
	list, _ := x.List(ctx, 100)
	if len(list) < 8 {
		t.Fatalf("history has %d records", len(list))
	}
}

func TestAdapterConstructorsNeedExplicitCredentials(t *testing.T) {
	if _, err := NewCloudflare("", "zone"); err == nil {
		t.Error("Cloudflare without token")
	}
	if _, err := NewOkta("http://example.okta.com", "t"); err == nil {
		t.Error("Okta over plain HTTP")
	}
	if _, err := NewCrowdStrike("https://evil.example.com", "id", "s"); err == nil {
		t.Error("CrowdStrike credentials sent to a non-CrowdStrike host")
	}
	if c, err := NewCrowdStrike("", "id", "s"); err != nil || c.BaseURL != defaultCrowdStrikeURL {
		t.Errorf("default CrowdStrike: %v", err)
	}
	if _, err := (&Cloudflare{}).Plan(Action{Kind: "block_ip", Target: "not-an-ip"}); err == nil {
		t.Error("bad IP planned")
	}
	if _, err := (&CrowdStrike{}).Plan(Action{Kind: "isolate_host", Target: "host-1"}); err == nil {
		t.Error("bad device id planned")
	}
}

const testPlaybook = `name: contain-bad-login
description: Block the source and suspend the account after a confirmed bad sign-in.
environment: production
level: act and tell me
trigger:
  events: [identity.suspicious_login]
  min_severity: high
steps:
  - action: block_ip
    adapter: cloudflare
    target: "{{event.source_ip}}"
    ttl: 12h
  - action: disable_account
    adapter: okta
    target: "{{event.user}}"
`

func writeEvents(lines ...string) []Event {
	evs, err := ReadEvents([]byte(strings.Join(lines, "\n")))
	if err != nil {
		panic(err)
	}
	return evs
}

// EID-016: the safety replay simulates against 30 days of events, counts
// false actions, never contacts a vendor, and is signed; a production raise
// is accepted only with a clean signed replay.
func TestREQ_EID016_SafetyReplayIsSignedAndNeverContactsVendors(t *testing.T) {
	fv := newFakeVendors()
	srv := httptest.NewServer(fv)
	defer srv.Close()
	pb, err := ParsePlaybook([]byte(testPlaybook))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	evs := writeEvents(
		`{"time":"2026-12-01T10:00:00Z","type":"identity.suspicious_login","severity":"high","confidence":0.95,"data":{"source_ip":"203.0.113.7","user":"00u1abc"},"label":"malicious"}`,
		`{"time":"2026-12-05T10:00:00Z","type":"identity.suspicious_login","severity":"critical","confidence":0.9,"data":{"source_ip":"198.51.100.4","user":"00u2def"},"label":"benign"}`,
		`{"time":"2026-12-06T10:00:00Z","type":"identity.suspicious_login","severity":"low","data":{"source_ip":"192.0.2.1","user":"x"}}`,
		`{"time":"2026-12-07T10:00:00Z","type":"identity.suspicious_login","severity":"high","confidence":0.5,"data":{"source_ip":"192.0.2.2","user":"y"}}`,
		`{"time":"2026-12-08T10:00:00Z","type":"identity.suspicious_login","severity":"high","confidence":0.99,"data":{"user":"z"}}`,
		`{"time":"2026-10-01T10:00:00Z","type":"identity.suspicious_login","severity":"high","data":{"source_ip":"192.0.2.3","user":"old"}}`,
	)
	rep := Replay(pb, evs, ReplayOptions{Now: now, AssumeRaise: true})
	if fv.hits.Load() != 0 || rep.VendorCalls != 0 {
		t.Fatal("the safety replay contacted a vendor")
	}
	if rep.Events != 5 || rep.Triggered != 4 {
		t.Fatalf("events %d triggered %d", rep.Events, rep.Triggered)
	}
	// Production with a raise: the time-limited block may act; suspending an
	// account stays at Ask first.
	if rep.Automatic != 2 || rep.FalseActions != 1 || rep.AskFirst != 3 || rep.SuggestOnly != 2 || rep.Skipped != 1 {
		t.Fatalf("replay counts: %+v\n%s", rep, rep.Markdown())
	}
	signer, _ := evidence.NewSigner()
	trusted := []ed25519.PublicKey{signer.Pub}
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad")
	if err := SignReplay(bad, rep, signer); err != nil {
		t.Fatal(err)
	}
	pb.Raise = &ProductionRaise{Reason: "Repeated attacks at night", ApprovedBy: "Owner", ReplayReport: bad}
	if err := CheckRaiseAt(pb, trusted, now); core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "false actions") {
		t.Fatalf("raise with false actions accepted: %v", err)
	}
	// Remove the benign event: clean replay is accepted.
	clean := Replay(pb, append(evs[:2:2], evs[3:]...), ReplayOptions{Now: now, AssumeRaise: true})
	good := filepath.Join(dir, "good")
	if err := SignReplay(good, clean, signer); err != nil {
		t.Fatal(err)
	}
	pb.Raise.ReplayReport = good
	if err := CheckRaiseAt(pb, trusted, now); err != nil {
		t.Fatalf("clean replay refused: %v", err)
	}
	if err := CheckRaiseAt(pb, nil, now); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("replay without trusted key accepted: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(good, "replay.json"))
	os.WriteFile(filepath.Join(good, "replay.json"), []byte(strings.Replace(string(b), `"false_actions": 0`, `"false_actions": 0 `, 1)), 0o600)
	if err := CheckRaiseAt(pb, trusted, now); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("tampered replay accepted: %v", err)
	}
	short := Replay(pb, evs[:1], ReplayOptions{Now: now, Since: now.Add(-7 * 24 * time.Hour)})
	sdir := filepath.Join(dir, "short")
	SignReplay(sdir, short, signer)
	pb.Raise.ReplayReport = sdir
	if err := CheckRaiseAt(pb, trusted, now); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("7-day replay accepted: %v", err)
	}
}

func TestPlaybookValidation(t *testing.T) {
	bad := map[string]string{
		"unknown action":      strings.Replace(testPlaybook, "action: block_ip", "action: wipe_disk", 1),
		"adapter cannot":      strings.Replace(testPlaybook, "adapter: okta", "adapter: cloudflare", 1),
		"bad ttl":             strings.Replace(testPlaybook, "ttl: 12h", "ttl: forever", 1),
		"bad level":           strings.Replace(testPlaybook, "level: act and tell me", "level: L9", 1),
		"unknown field":       testPlaybook + "surprise: true\n",
		"bad name":            strings.Replace(testPlaybook, "name: contain-bad-login", "name: Contain Bad", 1),
		"raise without proof": testPlaybook + "production_raise:\n  reason: x\n  approved_by: y\n",
	}
	for name, src := range bad {
		if _, err := ParsePlaybook([]byte(src)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	pb, err := ParsePlaybook([]byte(testPlaybook))
	if err != nil {
		t.Fatal(err)
	}
	e := Event{Type: "identity.suspicious_login", Severity: "high", Data: map[string]string{"source_ip": "203.0.113.7"}}
	if !pb.Matches(e) {
		t.Error("event did not match")
	}
	if got, err := ResolveTarget("{{ event.source_ip }}", e); err != nil || got != "203.0.113.7" {
		t.Errorf("resolve %q %v", got, err)
	}
	if _, err := ResolveTarget("{{event.user}}", e); err == nil {
		t.Error("missing field resolved")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(testPlaybook), 0o600)
	os.WriteFile(filepath.Join(dir, "b.yml"), []byte(testPlaybook), 0o600)
	if _, err := LoadPlaybooks(dir); err == nil {
		t.Error("duplicate playbook names accepted")
	}
}

func TestCoverageMap(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	f, err := ParseControls([]byte(`critical_systems:
  - name: payments-db
    domains: [data, apps, agents]
controls:
  - name: Kestiro Guard
    domain: agents
    mode: owned
  - name: Cloudflare WAF
    domain: apps
    mode: commanded
    healthy: true
    verified_at: 2026-12-20T06:00:00Z
  - name: CrowdStrike Falcon
    domain: endpoints
    mode: commanded
    healthy: true
    verified_at: 2026-12-18T06:00:00Z
  - name: Entra sign-in logs
    domain: identity
    mode: watched
  - name: Old backup tool
    domain: backups
    mode: commanded
    healthy: false
    verified_at: 2026-12-20T06:00:00Z
`))
	if err != nil {
		t.Fatal(err)
	}
	rep := Coverage(f, now)
	want := map[string]string{"agents": CovProtected, "apps": CovCanAct, "endpoints": CovMonitored, "identity": CovMonitored,
		"backups": CovMonitored, "data": CovNotCovered, "code": CovNotCovered}
	for _, d := range rep.Domains {
		if w, ok := want[d.Domain.Key]; ok && d.State != w {
			t.Errorf("%s: %s (%s), want %s", d.Domain.Key, d.State, d.Reason, w)
		}
		if d.State == CovNotCovered && d.Reason == "" {
			t.Errorf("%s not covered without a reason", d.Domain.Key)
		}
	}
	if len(rep.Domains) != 12 || rep.Counts[CovNotCovered] != 7 {
		t.Errorf("domains %d, not covered %d", len(rep.Domains), rep.Counts[CovNotCovered])
	}
	if len(rep.Critical) != 1 || rep.Critical[0].Covered || len(rep.Critical[0].Gaps) != 1 {
		t.Errorf("critical system: %+v", rep.Critical)
	}
	if _, err := ParseControls([]byte("controls:\n  - name: x\n    domain: moon\n    mode: owned\n")); err == nil {
		t.Error("unknown domain accepted")
	}
	if _, err := ParseControls([]byte(ExampleControls)); err != nil {
		t.Errorf("example controls invalid: %v", err)
	}
}

// DET-033 and EID-001: every seeded path to a critical system is found, and
// a path is evidence-backed only when every step has valid signed proof.
func TestREQ_DET033_PathLabelingFromStoredProof(t *testing.T) {
	signer, _ := evidence.NewSigner()
	other, _ := evidence.NewSigner()
	dir := t.TempDir()
	mk := func(name string, s *evidence.Signer) string {
		p := filepath.Join(dir, name)
		os.MkdirAll(p, 0o700)
		os.WriteFile(filepath.Join(p, "proof.txt"), []byte(name), 0o600)
		if _, err := evidence.Bundle(p, evidence.Predicate{Kind: "finding-proof"}, s); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p1, p2, p3 := mk("p1", signer), mk("p2", signer), mk("untrusted", other)
	tampered := mk("tampered", signer)
	os.WriteFile(filepath.Join(tampered, "proof.txt"), []byte("changed"), 0o600)
	g := &Graph{
		Nodes: []Node{{ID: "internet", Kind: NodeEntry}, {ID: "web", Kind: NodeAsset}, {ID: "vuln", Kind: NodeFinding},
			{ID: "svc", Kind: NodeIdentity}, {ID: "db", Kind: NodeData, Critical: true}, {ID: "island", Kind: NodeAsset}},
		Edges: []Edge{
			{From: "internet", To: "web", Technique: "reach", Proof: p1},
			{From: "web", To: "db", Technique: "sql injection", Proof: p2},        // path A: proven
			{From: "web", To: "vuln", Technique: "exposed .git", Proof: tampered}, // path B: tampered proof
			{From: "vuln", To: "db", Technique: "reuse key", Proof: p2},
			{From: "internet", To: "svc", Technique: "phish", Proof: p3}, // path C: untrusted signer
			{From: "svc", To: "db", Technique: "login"},
			{From: "island", To: "db", Technique: "no entry"}, // not reachable from an entry
			{From: "db", To: "web", Technique: "loop back"},
		},
	}
	b, _ := json.Marshal(g)
	if _, err := ParseGraph(b); err != nil {
		t.Fatal(err)
	}
	paths := g.PathsToCritical(SignedProof([]ed25519.PublicKey{signer.Pub}))
	if len(paths) != 3 {
		for _, p := range paths {
			t.Logf("%v %s", p.Nodes, p.Label)
		}
		t.Fatalf("found %d paths, want 3", len(paths))
	}
	labels := map[string]string{}
	for _, p := range paths {
		labels[strings.Join(p.Nodes, ">")] = p.Label
	}
	want := map[string]string{
		"internet>web>db":      PathEvidenceBacked,
		"internet>web>vuln>db": PathPossible,
		"internet>svc>db":      PathPossible,
	}
	for k, v := range want {
		if labels[k] != v {
			t.Errorf("%s: %q, want %q", k, labels[k], v)
		}
	}
	if paths[0].Label != PathEvidenceBacked {
		t.Error("proven paths are not listed first")
	}
	// No checker, no proof: never evidence-backed.
	if l, _ := LabelPath(g.Edges[:2], nil); l != PathPossible {
		t.Error("path labelled proven without a checker")
	}
	if l, _ := LabelPath(nil, SignedProof(nil)); l != PathPossible {
		t.Error("empty path labelled proven")
	}
	if _, err := ParseGraph([]byte(`{"nodes":[{"id":"a"}],"edges":[{"from":"a","to":"b"}]}`)); err == nil {
		t.Error("edge to unknown node accepted")
	}
}

func TestLevels(t *testing.T) {
	for _, s := range []string{"Watch only", "suggest", "ASK_FIRST", "act-and-tell-me", "fully automatic", "3"} {
		if _, err := ParseLevel(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	if _, err := ParseLevel("L7"); err == nil {
		t.Error("L7 accepted")
	}
	b, _ := json.Marshal(struct{ L Level }{ActAndTell})
	if !strings.Contains(string(b), "Act and tell me") {
		t.Errorf("level JSON %s", b)
	}
}

func TestConnectorPing(t *testing.T) {
	fv := newFakeVendors()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cf/zones/zone1":
			io.WriteString(w, `{"success":true,"result":{"id":"zone1"}}`)
		case "/okta/api/v1/users/me":
			io.WriteString(w, `{"id":"00uadmin"}`)
		case "/cs/devices/queries/devices/v1":
			io.WriteString(w, `{"resources":[]}`)
		default:
			fv.ServeHTTP(w, r)
		}
	}))
	defer srv.Close()
	cf, okta, cs := testAdapters(srv.URL)
	for _, p := range []Pinger{cf, okta, cs} {
		if err := p.Ping(context.Background()); err != nil {
			t.Errorf("%T: %v", p, err)
		}
	}
	cf.ZoneID = "other"
	if err := cf.Ping(context.Background()); err == nil {
		t.Error("ping of an unknown zone succeeded")
	}
}
