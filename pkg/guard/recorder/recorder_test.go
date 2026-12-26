// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package recorder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

func newRecorder(t *testing.T) (*Recorder, *store.DB) {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return New(db), db
}

func seed(t *testing.T, r *Recorder, n int) Session {
	t.Helper()
	ctx := context.Background()
	s, err := r.StartSession(ctx, SessionStart{Agent: "billing-bot", Source: "gateway", Mode: "enforce"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		args := fmt.Sprintf(`{"amount": %d, "customer": "cus_%d"}`, 100*(i+1), i)
		if _, err := r.Append(ctx, Record{SessionID: s.ID, Server: "stripe", Tool: "stripe.create_refund",
			Args: json.RawMessage(args), Result: json.RawMessage(`{"id":"re_1","status":"succeeded"}`),
			Decision: "allow", RuleID: "refunds-small", LatencyUS: int64(300 + i), CostUSD: 0.0012}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestREQ_GRD008_ReplayReproducesCallSequence(t *testing.T) {
	r, _ := newRecorder(t)
	s := seed(t, r, 5)
	var tools []string
	var amounts []string
	rep, err := r.Replay(context.Background(), s.ID, func(st Step) error {
		tools = append(tools, st.Record.Tool)
		var a map[string]any
		if err := json.Unmarshal(st.Record.Args, &a); err != nil {
			return err
		}
		amounts = append(amounts, fmt.Sprint(a["amount"]))
		return nil
	})
	if err != nil || !rep.OK {
		t.Fatalf("replay: %v %+v", err, rep)
	}
	if strings.Join(amounts, ",") != "100,200,300,400,500" || len(tools) != 5 {
		t.Fatalf("replayed sequence %v %v", tools, amounts)
	}
}

func TestREQ_GRD008_TamperIsDetectedAtFirstBrokenLink(t *testing.T) {
	tests := []struct {
		name    string
		tamper  string
		seq     int64
		problem string
	}{
		{"edited argument", `UPDATE guard_records SET args='{"amount":1,"customer":"cus_2"}' WHERE seq=3`, 3, "content was changed"},
		{"edited decision", `UPDATE guard_records SET decision='deny' WHERE seq=2`, 2, "content was changed"},
		{"recomputed hash", `UPDATE guard_records SET reason='x', hash='` + strings.Repeat("a", 64) + `' WHERE seq=4`, 4, "content was changed"},
		{"deleted middle record", `DELETE FROM guard_records WHERE seq=2`, 2, "missing or out of order"},
		{"truncated tail", `DELETE FROM guard_records WHERE seq=5`, 5, "removed from the end"},
		{"head rewritten", `UPDATE guard_sessions SET head_hash='` + strings.Repeat("b", 64) + `'`, 5, "head does not match"},
		{"broken link", `UPDATE guard_records SET prev_hash='` + strings.Repeat("c", 64) + `' WHERE seq=1`, 1, "previous record"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, db := newRecorder(t)
			s := seed(t, r, 5)
			if rep, _ := r.Verify(context.Background(), s.ID); !rep.OK {
				t.Fatalf("fresh chain broken: %+v", rep)
			}
			if _, err := db.Exec(tc.tamper); err != nil {
				t.Fatal(err)
			}
			rep, err := r.Verify(context.Background(), s.ID)
			if err != nil {
				t.Fatal(err)
			}
			if rep.OK || rep.Broken.Seq != tc.seq || !strings.Contains(rep.Broken.Problem, tc.problem) {
				t.Fatalf("got %+v want seq %d %q", rep.Broken, tc.seq, tc.problem)
			}
			if !strings.Contains(rep.Text(), fmt.Sprintf("record %d", tc.seq)) {
				t.Fatalf("text: %s", rep.Text())
			}
			if _, err := r.Replay(context.Background(), s.ID, func(Step) error { return nil }); err == nil {
				t.Fatal("replay of a broken session must be refused")
			}
		})
	}
}

// AUT-010: autonomous decisions join the same chain; a tampered decision is
// reported.
func TestREQ_AUT010_AutonomousDecisionsAreChained(t *testing.T) {
	r, db := newRecorder(t)
	ctx := context.Background()
	s, err := r.StartSession(ctx, SessionStart{Agent: "kestiro-fixer", Source: "autonomy"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{`{"action":"open_fix_pr","level":3,"env":"lab","outcome":"execute"}`,
		`{"action":"merge_fix","level":2,"env":"production","outcome":"needs_approval","gates":[]}`} {
		if _, err := r.Append(ctx, Record{SessionID: s.ID, Kind: KindDecision, Tool: "kestiro.autonomy", Data: json.RawMessage(d), Decision: "routed"}); err != nil {
			t.Fatal(err)
		}
	}
	if rep, _ := r.Verify(ctx, s.ID); !rep.OK {
		t.Fatalf("chain broken: %+v", rep)
	}
	if _, err := db.Exec(`UPDATE guard_records SET data='{"action":"merge_fix","level":4,"env":"production","outcome":"execute"}' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	rep, _ := r.Verify(ctx, s.ID)
	if rep.OK || rep.Broken.Seq != 2 {
		t.Fatalf("tampered decision not detected: %+v", rep)
	}
}

func TestAppendRedactsAndCanonicalizes(t *testing.T) {
	r, _ := newRecorder(t)
	ctx := context.Background()
	s, _ := r.StartSession(ctx, SessionStart{})
	rec, err := r.Append(ctx, Record{SessionID: s.ID, Tool: "email.send",
		Args:   json.RawMessage(`{ "to": "jane@customer.example",  "key": "AKIAABCDEFGHIJKLMNOP", "b": 1, "a": 2 }`),
		Result: json.RawMessage(`not json at all ` + "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"),
		Reason: "token " + "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"jane@customer.example", "AKIAABCDEFGHIJKLMNOP", "sk_live_", "ghp_"} {
		if strings.Contains(string(rec.Args)+string(rec.Result)+rec.Reason, leak) {
			t.Fatalf("stored a secret: %s %s %s", rec.Args, rec.Result, rec.Reason)
		}
	}
	if !strings.HasPrefix(string(rec.Args), `{"a":2,"b":1,`) {
		t.Fatalf("args not canonical: %s", rec.Args)
	}
	var str string
	if err := json.Unmarshal(rec.Result, &str); err != nil {
		t.Fatalf("non-JSON result not stored as a JSON string: %s", rec.Result)
	}
}

func TestConcurrentAppendsKeepOneChain(t *testing.T) {
	r, _ := newRecorder(t)
	ctx := context.Background()
	s, _ := r.StartSession(ctx, SessionStart{})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := r.Append(ctx, Record{SessionID: s.ID, Tool: "t", Args: json.RawMessage(fmt.Sprintf(`{"i":%d}`, i))}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	rep, err := r.Verify(ctx, s.ID)
	if err != nil || !rep.OK || rep.Records != 20 {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestSessionsAndErrors(t *testing.T) {
	r, _ := newRecorder(t)
	ctx := context.Background()
	clock := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	r.now = func() time.Time { clock = clock.Add(time.Minute); return clock }
	for _, a := range []string{"a", "b", "a"} {
		if _, err := r.StartSession(ctx, SessionStart{Agent: a}); err != nil {
			t.Fatal(err)
		}
	}
	ss, err := r.Sessions(ctx, Filter{Agent: "a"})
	if err != nil || len(ss) != 2 || !ss[0].StartedAt.After(ss[1].StartedAt) {
		t.Fatalf("sessions %+v %v", ss, err)
	}
	if _, err := r.Verify(ctx, "ses_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing session: %v", err)
	}
	if _, err := r.Append(ctx, Record{SessionID: "ses_missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("append to missing session: %v", err)
	}
	if _, err := r.StartSession(ctx, SessionStart{ID: "bad id!"}); err == nil {
		t.Fatal("bad id accepted")
	}
	if err := r.EndSession(ctx, ss[0].ID); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Session(ctx, ss[0].ID)
	if got.EndedAt == nil {
		t.Fatal("not ended")
	}
}

func TestCanonical(t *testing.T) {
	tests := map[string]string{
		`{"b":1,"a":[3,{"d":null,"c":"<x>"}]}`: `{"a":[3,{"c":"<x>","d":null}],"b":1}`,
		` 1.50 `:                               `1.50`,
		``:                                     `null`,
	}
	for in, want := range tests {
		got, err := Canonical([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("Canonical(%q) = %s, %v; want %s", in, got, err, want)
		}
	}
	if _, err := Canonical([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("trailing data accepted")
	}
}
