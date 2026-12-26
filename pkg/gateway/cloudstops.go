// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/store"
)

// "Stop agents" from Kestiro Cloud (GRD-007). A gateway on a linked machine
// follows the machine's control channel itself, so a stop made in Cloud
// reaches running agents in under a second without `kestiro cloud sync
// --watch`:
//
//   - first the server-sent event stream /api/v1/agent-control/stream: its
//     "state" event carries the active stops, and every stop or resume
//     arrives as it happens (the current state is then read again);
//   - when the stream is not available (an old server, a proxy that breaks
//     streaming), a heartbeat every 500 ms reads the state instead, and the
//     stream is tried again later.
//
// Stops from Cloud are written to the local kill switch with the actor
// CloudActor; a resume in Cloud lifts only those, never a stop a person
// made on this machine.

// CloudActor marks local stops that came from Kestiro Cloud.
const CloudActor = "Kestiro Cloud"

// CloudLink is a linked machine's connection to Kestiro Cloud.
type CloudLink struct {
	// Client must carry the machine credential (MachineToken).
	Client *cloudclient.Client
	// MachineID is this machine's component id in Cloud.
	MachineID string
	// Version is reported to Cloud with heartbeats.
	Version string
	// Home is the Kestiro folder with the Cloud profile. When it is set, a
	// gateway also relays held actions, applies central policies and sends
	// session history (see CloudWorker).
	Home string
}

// CloudSyncResult is what one reconciliation changed.
type CloudSyncResult struct {
	Stopped []killswitch.Entry `json:"stopped"`
	Resumed []killswitch.Entry `json:"resumed"`
	Active  int                `json:"active_in_cloud"`
}

// CloudKillToLocal maps a Cloud stop to the local switch. A stop of this
// machine stops every agent on it; a stop of another machine is ignored.
func CloudKillToLocal(k cloudclient.KillEntry, machineID string) (killswitch.Scope, string, bool) {
	switch k.Scope {
	case "global", "all":
		return killswitch.ScopeGlobal, killswitch.GlobalTarget, true
	case "team":
		return killswitch.ScopeTeam, k.Target, k.Target != ""
	case "agent":
		return killswitch.ScopeAgent, k.Target, k.Target != ""
	case "component", "machine":
		if machineID != "" && k.Target == machineID {
			return killswitch.ScopeGlobal, killswitch.GlobalTarget, true
		}
	}
	return "", "", false
}

func cloudReason(k cloudclient.KillEntry) string {
	if k.Reason != "" {
		return k.Reason
	}
	return "stopped in Kestiro Cloud"
}

// ApplyCloudStops applies Cloud's active stops to the local kill switch,
// and lifts local stops Cloud started that are no longer active there.
func ApplyCloudStops(ctx context.Context, ks *killswitch.Switch, st *cloudclient.ControlState, machineID string) (*CloudSyncResult, error) {
	res := &CloudSyncResult{Stopped: []killswitch.Entry{}, Resumed: []killswitch.Entry{}}
	if err := ks.Reload(ctx); err != nil {
		return nil, err
	}
	// Upper and lower case do not matter in names, as in the switch itself.
	key := func(s killswitch.Scope, target string) string { return string(s) + "\x00" + killswitch.Key(target) }
	want := map[string]cloudclient.KillEntry{}
	for _, k := range st.Kill {
		if !k.Active {
			continue
		}
		res.Active++
		scope, target, ok := CloudKillToLocal(k, machineID)
		if !ok {
			continue
		}
		want[key(scope, target)] = k
	}
	current := map[string]killswitch.Entry{}
	for _, e := range ks.Active() {
		current[key(e.Scope, e.Target)] = e
	}
	var errs []error
	for key, k := range want {
		scope, target, _ := CloudKillToLocal(k, machineID)
		if e, ok := current[key]; ok && e.Active && (e.Actor != CloudActor || e.Reason == cloudReason(k)) && (e.Hard || !k.Hard) {
			continue // already stopped here (by a person, or by Cloud with the same reason)
		}
		e, err := ks.Stop(ctx, killswitch.Request{Scope: scope, Target: target, Reason: cloudReason(k), Actor: CloudActor, Source: "cloud", Hard: k.Hard})
		var sigErr *killswitch.SignalError
		if errors.As(err, &sigErr) {
			err = nil
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		res.Stopped = append(res.Stopped, e)
	}
	// The team of this computer, between stops and resumes: a team that got a
	// new name keeps its agents stopped all the way.
	if st.Team != nil && *st.Team != ks.MachineTeam() {
		err := ks.SetMachineTeam(ctx, *st.Team)
		var sigErr *killswitch.SignalError
		if err != nil && !errors.As(err, &sigErr) {
			errs = append(errs, err)
		}
	}
	for key, e := range current {
		if e.Actor != CloudActor {
			continue
		}
		if _, still := want[key]; still {
			continue
		}
		r, err := ks.Resume(ctx, killswitch.Request{Scope: e.Scope, Target: e.Target, Reason: "resumed in Kestiro Cloud", Actor: CloudActor, Source: "cloud"})
		var sigErr *killswitch.SignalError
		if errors.As(err, &sigErr) {
			err = nil
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		res.Resumed = append(res.Resumed, r)
	}
	return res, errors.Join(errs...)
}

// Several programs on one computer follow Cloud at the same time, and each
// of them asks more than once. An answer that was read before a stop and
// arrives after it must not lift that stop, so every answer counts only when
// it is not older than the newest one applied here. Cloud numbers its states
// (ControlState.Cursor); the newest number is kept in the local database.

// stopOrder is that number for one linked machine.
type stopOrder struct {
	db   *store.DB // nil: in memory, for this program alone
	name string

	mu  sync.Mutex
	mem int64
}

func newStopOrder(db *store.DB, machineID string) *stopOrder {
	return &stopOrder{db: db, name: "stops_seen:" + machineID}
}

// newest is the number of the newest state applied here.
func (o *stopOrder) newest(ctx context.Context) (int64, error) {
	if o.db == nil {
		o.mu.Lock()
		defer o.mu.Unlock()
		return o.mem, nil
	}
	v, err := getFact(ctx, o.db, o.name)
	if err != nil || v == "" {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, nil // damaged: every answer counts, as before the first one
	}
	return n, nil
}

// claim reports whether state n may be applied, and remembers it. asked is
// what newest said before Cloud was asked: an answer below that means Cloud
// itself counts from an earlier number, as after a restored backup.
func (o *stopOrder) claim(ctx context.Context, n, asked int64) (bool, error) {
	restored := n < asked
	if o.db == nil {
		o.mu.Lock()
		defer o.mu.Unlock()
		if n < o.mem && !(restored && o.mem == asked) {
			return false, nil
		}
		o.mem = n
		return true, nil
	}
	res, err := o.db.ExecContext(ctx, `INSERT INTO cloud_facts(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value
		WHERE CAST(value AS INTEGER)<=CAST(excluded.value AS INTEGER) OR (?3 AND CAST(value AS INTEGER)=?4)`, o.name, strconv.FormatInt(n, 10), restored, asked)
	if err != nil {
		return false, fmt.Errorf("remember the state of Kestiro Cloud: %w", err)
	}
	c, err := res.RowsAffected()
	return c == 1, err
}

// apply applies st unless a newer state was applied here. It returns false
// when the caller must ask again. A problem with the local database never
// keeps a stop from being applied.
func (o *stopOrder) apply(ctx context.Context, ks *killswitch.Switch, st *cloudclient.ControlState, machineID string, asked int64) (*CloudSyncResult, bool, error) {
	ok, oerr := o.claim(ctx, st.Cursor, asked)
	if oerr == nil && !ok {
		return nil, false, nil
	}
	res, err := ApplyCloudStops(ctx, ks, st, machineID)
	if oerr != nil {
		return res, true, errors.Join(err, oerr)
	}
	// Another program may have applied a newer state in between.
	if now, nerr := o.newest(ctx); nerr == nil && now > st.Cursor {
		return res, false, err
	}
	return res, true, err
}

// syncTries is how often a state that was overtaken is read again at once.
const syncTries = 5

// SyncCloudStops asks Cloud for the stops in force and applies them, in
// step with the other programs on this computer that follow Cloud.
func SyncCloudStops(ctx context.Context, db *store.DB, ks *killswitch.Switch, link CloudLink) (*CloudSyncResult, error) {
	all := &CloudSyncResult{Stopped: []killswitch.Entry{}, Resumed: []killswitch.Entry{}}
	o := newStopOrder(db, link.MachineID)
	for range syncTries {
		asked, _ := o.newest(ctx)
		st, err := link.Client.Heartbeat(ctx, link.Version)
		if err != nil {
			return nil, err
		}
		res, done, err := o.apply(ctx, ks, st, link.MachineID, asked)
		if res != nil {
			all.Stopped, all.Resumed, all.Active = append(all.Stopped, res.Stopped...), append(all.Resumed, res.Resumed...), res.Active
		}
		if err != nil || done {
			return all, err
		}
	}
	return all, nil // whoever keeps overtaking applies the newest one
}

// Defaults for following Cloud.
const (
	DefaultCloudPoll        = 500 * time.Millisecond
	DefaultCloudResync      = 15 * time.Second
	DefaultCloudRetryStream = 30 * time.Second
)

// CloudFollowOptions tune FollowCloud.
type CloudFollowOptions struct {
	// Poll is the heartbeat interval while the event stream is not
	// available (default 500 ms; never longer than 1 s).
	Poll time.Duration
	// Resync reads the full state this often while streaming, in case an
	// event was lost (default 15 s).
	Resync time.Duration
	// RetryStream is how long to poll before trying the stream again
	// (default 30 s).
	RetryStream time.Duration
	// Logf receives operational messages (never secrets).
	Logf func(format string, args ...any)
	// OnResult receives every reconciliation that changed something.
	OnResult func(*CloudSyncResult)
	// DB is where the programs on this computer agree on the newest state of
	// Cloud. Without it, only this follower's own answers are ordered.
	DB *store.DB
	// OnEvent receives the type of every event from the stream.
	OnEvent func(typ string)
}

// errRevoked ends following: the machine was disconnected in Cloud.
var errRevoked = errors.New("this machine was disconnected from the organization in Kestiro Cloud; run kestiro cloud link --force")

// errBadCredential ends following too: Cloud no longer knows this
// machine's credential (the organization or the machine record is gone),
// so asking again every 500 ms can never succeed.
var errBadCredential = endFollowing("Kestiro Cloud does not accept this machine's credential, so stops from Cloud are not followed; run kestiro cloud link --force, then restart the agents")

type endFollowing string

func (e endFollowing) Error() string        { return string(e) }
func (e endFollowing) Is(target error) bool { return target == errRevoked }

type cloudFollower struct {
	ks   *killswitch.Switch
	link CloudLink
	o    CloudFollowOptions
	mu   sync.Mutex // one reconciliation at a time
	seen *stopOrder
	// lastErr keeps the last logged problem so it is logged once.
	lastErr atomic.Value
}

// FollowCloud keeps the local kill switch in step with Kestiro Cloud until
// ctx ends or the machine is disconnected in Cloud.
func FollowCloud(ctx context.Context, ks *killswitch.Switch, link CloudLink, o CloudFollowOptions) {
	_ = followCloud(ctx, ks, link, o)
}

// followCloud is FollowCloud returning why it ended (nil when ctx did).
func followCloud(ctx context.Context, ks *killswitch.Switch, link CloudLink, o CloudFollowOptions) error {
	if o.Poll <= 0 || o.Poll > time.Second {
		o.Poll = DefaultCloudPoll
	}
	if o.Resync <= 0 {
		o.Resync = DefaultCloudResync
	}
	if o.RetryStream <= 0 {
		o.RetryStream = DefaultCloudRetryStream
	}
	f := &cloudFollower{ks: ks, link: link, o: o, seen: newStopOrder(o.DB, link.MachineID)}
	for ctx.Err() == nil {
		err := f.stream(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRevoked) {
			f.logOnce(err)
			return err
		}
		if err != nil {
			f.logOnce(fmt.Errorf("the Kestiro Cloud event stream is not available (%v); checking every %s instead", err, f.o.Poll))
		}
		if err := f.poll(ctx, f.o.RetryStream); errors.Is(err, errRevoked) {
			f.logOnce(err)
			return err
		}
	}
	return nil
}

func (f *cloudFollower) logf(format string, args ...any) {
	if f.o.Logf != nil {
		f.o.Logf(format, args...)
	}
}

func (f *cloudFollower) logOnce(err error) {
	msg := err.Error()
	if prev, _ := f.lastErr.Load().(string); prev == msg {
		return
	}
	f.lastErr.Store(msg)
	f.logf("%s", msg)
}

// apply reconciles the local switch with st, which was asked for when asked
// was the newest state here. It returns false when a newer one overtook it.
func (f *cloudFollower) apply(ctx context.Context, st *cloudclient.ControlState, asked int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	res, done, err := f.seen.apply(ctx, f.ks, st, f.link.MachineID, asked)
	if err != nil {
		f.logOnce(fmt.Errorf("could not apply a stop from Kestiro Cloud: %w", err))
	}
	if res == nil || len(res.Stopped)+len(res.Resumed) == 0 {
		return done
	}
	for _, e := range res.Stopped {
		f.logf("Stopped %s (from Kestiro Cloud: %s).", killswitch.Label(e.Scope, e.Target), e.Reason)
	}
	for _, e := range res.Resumed {
		f.logf("Resumed %s (lifted in Kestiro Cloud).", killswitch.Label(e.Scope, e.Target))
	}
	if f.o.OnResult != nil {
		f.o.OnResult(res)
	}
	return done
}

// sync reads the current state with a heartbeat and applies it. A state that
// was overtaken while it was on its way is read again.
func (f *cloudFollower) sync(ctx context.Context) error {
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for range syncTries {
		asked, _ := f.seen.newest(ctx)
		st, err := f.link.Client.Heartbeat(hctx, f.link.Version)
		if cloudclient.IsCode(err, "component_revoked") {
			return errRevoked
		}
		if cloudclient.IsCode(err, "invalid_component_credential") {
			return errBadCredential
		}
		if err != nil {
			return err
		}
		if f.apply(ctx, st, asked) {
			return nil
		}
	}
	return nil // whoever keeps overtaking applies the newest one
}

// poll syncs every Poll for d (or until ctx ends).
func (f *cloudFollower) poll(ctx context.Context, d time.Duration) error {
	end := time.Now().Add(d)
	t := time.NewTicker(f.o.Poll)
	defer t.Stop()
	for {
		err := f.sync(ctx)
		if errors.Is(err, errRevoked) {
			return err
		}
		if err != nil && ctx.Err() == nil {
			f.logOnce(fmt.Errorf("could not reach Kestiro Cloud for stops: %w (trying again)", err))
		}
		if !time.Now().Before(end) {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Control channel event types that change the stops in force.
const (
	evState   = "state"
	evKill    = "guard.kill_switch"
	evResumed = "guard.resumed"
	evTeam    = "team.renamed"
	evRevoked = "component.revoked"
	// Events a CloudWorker acts on.
	evPolicyPublished = "guard.policy_published"
	evPolicyWithdrawn = "guard.policy_withdrawn"
	evPolicyKey       = "guard.policy_key_changed"
	streamPath        = "/api/v1/agent-control/stream"
	maxStateLen       = 4 << 20
)

// stream follows the control channel until it ends. It returns nil only
// when ctx ends.
func (f *cloudFollower) stream(ctx context.Context) error {
	c := f.link.Client
	if c == nil {
		return errors.New("no Kestiro Cloud client")
	}
	asked, _ := f.seen.newest(ctx) // for the state the stream begins with
	u := c.BaseURL + streamPath
	if f.link.Version != "" {
		u += "?version=" + url.QueryEscape(f.link.Version)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set(cloudclient.HeaderComponentToken, c.MachineToken)
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	// The stream outlives any client timeout; redirects are never followed
	// (the machine credential must not travel to another host).
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if c.HTTP != nil && c.HTTP.Transport != nil {
		hc.Transport = c.HTTP.Transport
	}
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("could not reach Kestiro Cloud at %s: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		// A revoked credential: confirm with a heartbeat, which names it.
		if err := f.sync(ctx); errors.Is(err, errRevoked) {
			return err
		}
		return fmt.Errorf("Kestiro Cloud refused the machine credential (%s)", resp.Status)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); resp.StatusCode != http.StatusOK || mt != "text/event-stream" {
		return fmt.Errorf("unexpected answer %s", resp.Status)
	}
	f.lastErr.Store("")
	stop := make(chan struct{})
	resyncDone := make(chan struct{})
	defer func() {
		close(stop)
		<-resyncDone
	}()
	go func() {
		defer close(resyncDone)
		// While streaming, read the full state now and then in case an
		// event was lost.
		t := time.NewTicker(f.o.Resync)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				_ = f.sync(ctx)
			}
		}
	}()
	sr := newSSEReader(resp.Body)
	for {
		ev, err := sr.Next()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("the event stream ended: %w", err)
		}
		switch ev.Event {
		case evState:
			var st cloudclient.ControlState
			if len(ev.Data) > maxStateLen || json.Unmarshal(ev.Data, &st) != nil || !f.apply(ctx, &st, asked) {
				if err := f.sync(ctx); errors.Is(err, errRevoked) {
					return err
				}
				continue
			}
		case evKill, evResumed, evTeam:
			if err := f.sync(ctx); err != nil {
				if errors.Is(err, errRevoked) {
					return err
				}
				f.logOnce(fmt.Errorf("could not read the stops after an event from Kestiro Cloud: %w", err))
			}
		case evRevoked:
			if err := f.sync(ctx); errors.Is(err, errRevoked) {
				return err
			}
		}
		if f.o.OnEvent != nil {
			f.o.OnEvent(ev.Event)
		}
	}
}

// ---------------------------------------------------------------------------
// Linking a gateway to Cloud

// cloudLinkSource finds this machine's Cloud link when a gateway starts and
// its Options name none (installed by the command-line tool).
var cloudLinkSource atomic.Pointer[func(context.Context) (*CloudLink, error)]

// SetCloudLinkSource installs how gateways find this machine's Cloud link.
// f returns nil when the machine is not linked. Pass nil to remove it.
func SetCloudLinkSource(f func(context.Context) (*CloudLink, error)) {
	if f == nil {
		cloudLinkSource.Store(nil)
		return
	}
	cloudLinkSource.Store(&f)
}

// cloudLink returns the link to follow: Options.Cloud, else the installed
// source. Options.NoCloud turns following off.
func (g *Gateway) cloudLink(ctx context.Context) *CloudLink {
	if g.opts.NoCloud {
		return nil
	}
	if g.opts.Cloud != nil {
		return g.opts.Cloud
	}
	src := cloudLinkSource.Load()
	if src == nil {
		return nil
	}
	link, err := (*src)(ctx)
	if err != nil {
		g.logf("Kestiro Cloud stops are not followed by this gateway: %v", err)
		return nil
	}
	return link
}

// followCloud starts following Cloud stops when the machine is linked.
func (g *Gateway) followCloud(ctx context.Context) {
	link := g.cloudLink(ctx)
	if link == nil || link.Client == nil || link.Client.MachineToken == "" {
		return
	}
	g.logf("Following \"Stop agents\" from Kestiro Cloud for this machine.")
	fo := CloudFollowOptions{Poll: g.opts.CloudPoll, Logf: g.opts.Logf}
	if link.Home == "" {
		go FollowCloud(ctx, g.rt.Kill, *link, fo)
		return
	}
	w := &CloudWorker{DB: g.rt.DB, Kill: g.rt.Kill, Recorder: g.rt.Recorder, Paths: g.rt.Paths, Home: link.Home, Link: *link,
		Name: "gateway", Follow: fo, Logf: g.opts.Logf}
	go func() { _ = w.Run(ctx) }()
}
