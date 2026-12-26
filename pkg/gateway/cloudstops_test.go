// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
)

const testMachineToken = "kcc_test_machine_credential"

// fakeCloud is a Kestiro Cloud control channel: an SSE stream (unless
// noStream) and the heartbeat, both returning the current stops.
type fakeCloud struct {
	t        *testing.T
	noStream bool
	revoked  bool
	badCred  bool // Cloud no longer knows the machine credential

	mu      sync.Mutex
	kills   []cloudclient.KillEntry
	team    *string // the machine's team; nil for a server that does not say it
	cursor  int64
	streams []chan string // one per open stream: event type to send
	beats   int
	// slow delays the answer to a heartbeat after its state was read.
	slow func(version string)
}

func (c *fakeCloud) state() cloudclient.ControlState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cloudclient.ControlState{ServerTime: time.Now(), Cursor: c.cursor, ComponentID: "cmp_1", Team: c.team, Kill: append([]cloudclient.KillEntry{}, c.kills...)}
}

// set changes the stops and tells open streams with an event of typ.
func (c *fakeCloud) set(typ string, kills ...cloudclient.KillEntry) {
	c.mu.Lock()
	c.kills = kills
	c.cursor++
	streams := append([]chan string(nil), c.streams...)
	c.mu.Unlock()
	for _, s := range streams {
		select {
		case s <- typ:
		default:
		}
	}
}

func (c *fakeCloud) openStreams() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.streams)
}

func (c *fakeCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(cloudclient.HeaderComponentToken) != testMachineToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if c.badCred {
		c.mu.Lock()
		c.beats++
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"code":"invalid_component_credential","detail":"This machine's Kestiro credential is not valid."}`)
		return
	}
	if c.revoked {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"code":"component_revoked","detail":"This machine was disconnected."}`)
		return
	}
	switch r.URL.Path {
	case "/api/v1/agent-control/heartbeat":
		c.mu.Lock()
		c.beats++
		c.mu.Unlock()
		var in struct{ Version string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		st := c.state()
		if c.slow != nil {
			c.slow(in.Version)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	case "/api/v1/agent-control/stream":
		if c.noStream {
			http.NotFound(w, r)
			return
		}
		ch := make(chan string, 8)
		c.mu.Lock()
		c.streams = append(c.streams, ch)
		c.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		fmt.Fprint(w, ": connected\n\n")
		st, _ := json.Marshal(c.state())
		fmt.Fprintf(w, "id: %d\nevent: state\ndata: %s\n\n", c.state().Cursor, st)
		fl.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case typ := <-ch:
				fmt.Fprintf(w, "id: %d\nevent: %s\ndata: {\"type\":%q}\n\n", c.state().Cursor, typ, typ)
				fl.Flush()
			}
		}
	default:
		http.NotFound(w, r)
	}
}

func startCloud(t *testing.T, c *fakeCloud) *CloudLink {
	t.Helper()
	c.t = t
	srv := httptest.NewServer(c)
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	cl, err := cloudclient.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cl.MachineToken = testMachineToken
	return &CloudLink{Client: cl, MachineID: "cmp_1", Version: "test"}
}

// waitStopped waits until want(stopped) holds and returns how long it took.
func waitStopped(t *testing.T, ks *killswitch.Switch, want bool, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < limit {
		if _, stopped := ks.Stopped(bot.Agent, bot.Team); stopped == want {
			return time.Since(start)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("stopped=%v not reached within %s", want, limit)
	return 0
}

// TestREQ_GRD007_CloudStopReachesRunningGatewayDirectly: a stop made in
// Kestiro Cloud reaches a running gateway in under a second through the
// event stream, without a separate sync command, and a resume in Cloud
// lifts it.
func TestREQ_GRD007_CloudStopReachesRunningGatewayDirectly(t *testing.T) {
	cloud := &fakeCloud{}
	link := startCloud(t, cloud)
	env := newEnv(t, basePolicy, true, Options{Cloud: link})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go env.gw.Run(ctx)
	waitFor(t, 5*time.Second, func() bool { return cloud.openStreams() == 1 }, "stream opened")

	cloud.set("guard.kill_switch", cloudclient.KillEntry{Scope: "global", Active: true, Reason: "incident 7"})
	took := waitStopped(t, env.rt.Kill, true, 2*time.Second)
	if took >= time.Second {
		t.Fatalf("the stop took %s to arrive (want under 1 s)", took)
	}
	t.Logf("Cloud stop reached the gateway in %s", took)
	e, _ := env.rt.Kill.Stopped(bot.Agent, bot.Team)
	if e.Actor != CloudActor || e.Reason != "incident 7" {
		t.Fatalf("stop entry: %+v", e)
	}
	// Agents of the gateway are refused at once.
	res, err := env.gw.Call(ctx, CallRequest{Identity: bot, Server: "docs", Tool: "search_docs", Args: map[string]any{"q": "x"}},
		func(context.Context, *engine.Call) ([]byte, error) { return []byte(`{}`), nil })
	if err != nil || res.Status == engine.StatusOK {
		t.Fatalf("call ran while stopped: %+v %v", res, err)
	}

	cloud.set("guard.resumed")
	if took := waitStopped(t, env.rt.Kill, false, 2*time.Second); took >= time.Second {
		t.Fatalf("the resume took %s", took)
	}
}

// TestREQ_GRD007_CloudStopsByHeartbeatWithoutStream: when Cloud's event
// stream is not available the gateway checks every 500 ms, so a stop still
// arrives in under a second.
func TestREQ_GRD007_CloudStopsByHeartbeatWithoutStream(t *testing.T) {
	cloud := &fakeCloud{noStream: true}
	link := startCloud(t, cloud)
	var logs []string
	var lmu sync.Mutex
	env := newEnv(t, basePolicy, true, Options{Cloud: link, Logf: func(f string, a ...any) {
		lmu.Lock()
		logs = append(logs, fmt.Sprintf(f, a...))
		lmu.Unlock()
	}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go env.gw.Run(ctx)
	waitFor(t, 5*time.Second, func() bool { cloud.mu.Lock(); defer cloud.mu.Unlock(); return cloud.beats > 0 }, "first heartbeat")
	cloud.set("", cloudclient.KillEntry{Scope: "agent", Target: bot.Agent, Active: true, Hard: true})
	took := waitStopped(t, env.rt.Kill, true, 3*time.Second)
	if took >= time.Second {
		t.Fatalf("the stop took %s to arrive (want under 1 s)", took)
	}
	lmu.Lock()
	joined := strings.Join(logs, "\n")
	lmu.Unlock()
	if !strings.Contains(joined, "event stream is not available") || strings.Contains(joined, testMachineToken) {
		t.Fatalf("logs: %s", joined)
	}
}

// TestCloudResumeNeverLiftsLocalStop: a stop a person made on this machine
// stays when Cloud has no stop; Cloud lifts only what Cloud started.
// TestREQ_GRD007_AnOldAnswerNeverLiftsANewerStop: a gateway and the
// background program follow Cloud on one computer. An answer that one of
// them asked for before a stop and gets after it must not lift the stop the
// other one already applied.
func TestREQ_GRD007_AnOldAnswerNeverLiftsANewerStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := newEnv(t, "", false, Options{NoCloud: true})
	release := make(chan struct{})
	asked := make(chan struct{}, 16)
	var held atomic.Bool
	cloud := &fakeCloud{slow: func(version string) {
		if version != "background" {
			return
		}
		if held.CompareAndSwap(false, true) {
			asked <- struct{}{}
			<-release
			return
		}
		time.Sleep(300 * time.Millisecond)
	}}
	team := cloudclient.KillEntry{Scope: "team", Target: "payments", Active: true, Reason: "refunds look wrong"}
	link := startCloud(t, cloud)
	for _, name := range []string{"gateway", "background"} {
		ks, err := killswitch.Open(ctx, env.rt.DB, killswitch.Options{SignalPath: env.rt.Paths.KillSignal})
		if err != nil {
			t.Fatal(err)
		}
		l := *link
		l.Version = name
		go FollowCloud(ctx, ks, l, CloudFollowOptions{DB: env.rt.DB})
	}
	waitFor(t, 5*time.Second, func() bool { return cloud.openStreams() == 2 }, "both follow")
	cloud.set("guard.resumed")
	<-asked // the background program was told that nothing is stopped
	cloud.set("guard.kill_switch", team)
	stopped := func() bool {
		if err := env.rt.Kill.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		return len(env.rt.Kill.Active()) == 1
	}
	waitFor(t, time.Second, stopped, "the gateway applies the stop")
	close(release)
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if !stopped() {
			t.Fatal("an older answer lifted the stop")
		}
	}
	// A newer answer still lifts it, also after Cloud was restored from a
	// backup and counts from an earlier number again.
	cloud.set("guard.resumed")
	waitFor(t, 3*time.Second, func() bool { return !stopped() }, "resumed")
	cloud.mu.Lock()
	cloud.cursor = -1
	cloud.mu.Unlock()
	cloud.set("guard.kill_switch", team)
	waitFor(t, 3*time.Second, stopped, "stopped after the restore")
}

func TestCloudResumeNeverLiftsLocalStop(t *testing.T) {
	cloud := &fakeCloud{}
	link := startCloud(t, cloud)
	env := newEnv(t, basePolicy, true, Options{NoCloud: true})
	ctx := context.Background()
	if _, err := env.rt.Kill.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeAgent, Target: bot.Agent, Reason: "my call", Actor: "ana"}); err != nil {
		var se *killswitch.SignalError
		if !errors.As(err, &se) {
			t.Fatal(err)
		}
	}
	st := cloud.state()
	res, err := ApplyCloudStops(ctx, env.rt.Kill, &st, link.MachineID)
	if err != nil || len(res.Resumed) != 0 {
		t.Fatalf("result %+v %v", res, err)
	}
	if _, stopped := env.rt.Kill.Stopped(bot.Agent, bot.Team); !stopped {
		t.Fatal("Cloud lifted a stop a person made here")
	}
	// A stop of another machine is ignored; this machine's stops all agents.
	other := cloudclient.ControlState{Kill: []cloudclient.KillEntry{{Scope: "component", Target: "cmp_other", Active: true}}}
	if res, _ := ApplyCloudStops(ctx, env.rt.Kill, &other, link.MachineID); len(res.Stopped) != 0 {
		t.Fatalf("another machine's stop applied: %+v", res)
	}
	mine := cloudclient.ControlState{Kill: []cloudclient.KillEntry{{Scope: "component", Target: "cmp_1", Active: true}}}
	if res, _ := ApplyCloudStops(ctx, env.rt.Kill, &mine, link.MachineID); len(res.Stopped) != 1 || res.Stopped[0].Scope != killswitch.ScopeGlobal {
		t.Fatalf("this machine's stop: %+v", res)
	}
}

// TestCloudFollowEndsWhenMachineRevoked: a disconnected machine stops
// asking Cloud and says how to link again.
func TestCloudFollowEndsWhenMachineRevoked(t *testing.T) {
	cloud := &fakeCloud{revoked: true}
	link := startCloud(t, cloud)
	env := newEnv(t, basePolicy, true, Options{NoCloud: true})
	done := make(chan struct{})
	var msg string
	go func() {
		FollowCloud(context.Background(), env.rt.Kill, *link, CloudFollowOptions{Logf: func(f string, a ...any) { msg = fmt.Sprintf(f, a...) }})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("following did not end for a revoked machine")
	}
	if !strings.Contains(msg, "kestiro cloud link --force") {
		t.Fatalf("message %q", msg)
	}
}

// TestCloudFollowEndsWhenCredentialUnknown: when Cloud no longer knows the
// machine credential (the machine or organization record is gone), the
// gateway stops asking instead of calling Cloud twice a second forever.
func TestCloudFollowEndsWhenCredentialUnknown(t *testing.T) {
	cloud := &fakeCloud{badCred: true}
	link := startCloud(t, cloud)
	env := newEnv(t, basePolicy, true, Options{NoCloud: true})
	done := make(chan struct{})
	var mu sync.Mutex
	var msg string
	go func() {
		FollowCloud(context.Background(), env.rt.Kill, *link, CloudFollowOptions{Logf: func(f string, a ...any) {
			mu.Lock()
			msg = fmt.Sprintf(f, a...)
			mu.Unlock()
		}})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("following did not end for a credential Cloud does not know")
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(msg, "kestiro cloud link --force") {
		t.Fatalf("message %q", msg)
	}
	cloud.mu.Lock()
	defer cloud.mu.Unlock()
	if cloud.beats > 3 {
		t.Fatalf("Cloud was asked %d times", cloud.beats)
	}
}

// TestGatewayCloudLinkSource: without Options.Cloud the installed source
// is asked; NoCloud skips it.
func TestGatewayCloudLinkSource(t *testing.T) {
	cloud := &fakeCloud{}
	link := startCloud(t, cloud)
	asked := 0
	SetCloudLinkSource(func(context.Context) (*CloudLink, error) { asked++; return link, nil })
	t.Cleanup(func() { SetCloudLinkSource(nil) })
	env := newEnv(t, basePolicy, true, Options{})
	if got := env.gw.cloudLink(context.Background()); got != link || asked != 1 {
		t.Fatalf("source not used: %v %d", got, asked)
	}
	off := newEnv(t, basePolicy, true, Options{NoCloud: true})
	if got := off.gw.cloudLink(context.Background()); got != nil || asked != 1 {
		t.Fatalf("NoCloud ignored: %v %d", got, asked)
	}
}

func waitFor(t *testing.T, limit time.Duration, ok func() bool, what string) {
	t.Helper()
	end := time.Now().Add(limit)
	for time.Now().Before(end) {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
