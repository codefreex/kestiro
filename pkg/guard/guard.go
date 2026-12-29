// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package guard wires Guard's parts together for the processes that use
// them: the MCP gateway, coding-agent hooks, the SDK bridge and the CLI.
//
//	rt, err := guard.Open(ctx, db, guard.Options{})
//	go rt.Watch(ctx)                         // kill switch + policy reloads
//	sess, _ := rt.StartSession(ctx, "billing-bot", "finance", "gateway")
//	out, err := rt.Pipeline.Handle(ctx, &engine.Call{SessionID: sess.ID, ...}, forward)
//
// Subpackages: policy (language, lint, signing), engine (decisions),
// detect (content detectors), killswitch, recorder (hash-chained sessions),
// pins (MCP tool pins and shadowing), watch (checks that look at more than one
// call), usage (what models used).
package guard

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/guard/usage"
	"github.com/codefreex/kestiro/pkg/guard/watch"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/store"
)

// Paths are Guard's files under the Kestiro home folder.
type Paths struct {
	Dir        string `json:"dir"`
	Policy     string `json:"policy"`
	PolicySig  string `json:"policy_sig"`
	Central    string `json:"central"`
	CentralSig string `json:"central_sig"`
	// CentralDir holds the signed policies from Kestiro Cloud (central.go).
	CentralDir string `json:"central_dir"`
	KillSignal string `json:"kill_signal"`
	KeysDir    string `json:"keys_dir"`
}

// SigPath is where a policy file's signature lives.
func SigPath(policyPath string) string { return policyPath + ".sig" }

// DefaultPaths returns the standard locations (04 §9):
// ~/.kestiro/guard/policy.yaml (local), central.yaml (synced from Kestiro
// Cloud or a team), kill.state, and the signing keys in ~/.kestiro/keys.
func DefaultPaths() (Paths, error) {
	h, err := store.Home()
	if err != nil {
		return Paths{}, err
	}
	dir := filepath.Join(h, "guard")
	return Paths{
		Dir:        dir,
		Policy:     filepath.Join(dir, "policy.yaml"),
		PolicySig:  SigPath(filepath.Join(dir, "policy.yaml")),
		Central:    filepath.Join(dir, "central.yaml"),
		CentralSig: SigPath(filepath.Join(dir, "central.yaml")),
		CentralDir: filepath.Join(dir, "central"),
		KillSignal: filepath.Join(dir, "kill.state"),
		KeysDir:    filepath.Join(h, "keys"),
	}, nil
}

// Local signing key file names, shared with signed evidence.
const (
	localPublicKey = "evidence_ed25519.pub"
	trustedDir     = "trusted"
)

// TrustedKeys returns the keys whose policy signatures are trusted: the
// local Kestiro key (if one exists) and every *.pub file in
// <keys>/trusted. A missing folder is not an error.
func TrustedKeys(keysDir string) (policy.TrustedKeys, error) {
	var out policy.TrustedKeys
	add := func(path string) error {
		b, err := core.ReadFile(path)
		if err != nil {
			return err
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return fmt.Errorf("%s is not an Ed25519 public key", path)
		}
		out = append(out, ed25519.PublicKey(raw))
		return nil
	}
	if err := add(filepath.Join(keysDir, localPublicKey)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	matches, _ := filepath.Glob(filepath.Join(keysDir, trustedDir, "*.pub"))
	sort.Strings(matches)
	for _, m := range matches {
		if err := add(m); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// LayerInfo describes one loaded policy file.
type LayerInfo struct {
	Source        string                 `json:"source"`
	Path          string                 `json:"path"`
	SHA256        string                 `json:"sha256"`
	Mode          policy.Mode            `json:"mode"`
	ForcedMonitor bool                   `json:"forced_monitor"`
	Signature     policy.SignatureStatus `json:"signature"`
	Warnings      []policy.Issue         `json:"warnings,omitempty"`
}

// LoadPolicies loads the central and local policies that exist. A file
// with lint errors stops loading with an error that lists them. With no
// policy files at all, the set is empty: Guard watches and records only.
func LoadPolicies(p Paths, trusted policy.TrustedKeys) (*policy.Set, []LayerInfo, error) {
	layers, infos, err := loadCentral(p.CentralDir, trusted)
	if err != nil {
		return nil, nil, err
	}
	for _, l := range []struct{ source, path, sig string }{
		{"central", p.Central, p.CentralSig},
		{"local", p.Policy, p.PolicySig},
	} {
		raw, err := core.ReadFile(l.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read %s policy: %w", l.source, err)
		}
		issues := policy.Lint(raw)
		if policy.HasErrors(issues) {
			var msgs []string
			for _, i := range issues {
				if i.Severity == policy.SevError {
					msgs = append(msgs, i.String())
				}
			}
			return nil, nil, fmt.Errorf("the %s policy %s has problems:\n  %s", l.source, l.path, strings.Join(msgs, "\n  "))
		}
		sig, err := core.ReadFile(l.sig)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("read %s policy signature: %w", l.source, err)
		}
		c, err := policy.Load(raw, sig, trusted, l.source)
		if err != nil {
			return nil, nil, fmt.Errorf("load %s policy: %w", l.source, err)
		}
		layers = append(layers, c)
		infos = append(infos, LayerInfo{Source: l.source, Path: l.path, SHA256: c.SHA256, Mode: c.Mode,
			ForcedMonitor: c.ForcedMonitor, Signature: c.Signature, Warnings: issues})
	}
	return policy.NewSet(layers...), infos, nil
}

// Options configure a Runtime.
type Options struct {
	// Paths default to DefaultPaths.
	Paths *Paths
	// ApprovalWait: see engine.Pipeline.ApprovalWait.
	ApprovalWait time.Duration
	// Notifiers deliver approval requests.
	Notifiers []approvals.Notifier
	// ApprovalValidFor is how long an approved held call stays usable
	// (0: approvals.DefaultValidFor, or KESTIRO_APPROVAL_VALID_FOR).
	ApprovalValidFor time.Duration
	// OnEvent receives pipeline events (blocked, approval requested, ...).
	OnEvent func(engine.Event)
	// OnKill receives kill switch changes (for closing connections on a
	// hard stop).
	OnKill func(killswitch.Event)
	// UnpinnedAction applies to MCP tools nobody approved yet.
	UnpinnedAction policy.Action
	// ResultCheck is the optional AI check of tool results (package aicheck).
	ResultCheck engine.ResultChecker
	// Measure reads what a model used from the answers that pass through, so
	// limits count real use (default package usage with the prices in the
	// Kestiro settings).
	Measure func(*engine.Call, []byte) (engine.Usage, bool)
	// PolicyReload is how often Watch checks the policy files (default 2s).
	PolicyReload time.Duration
}

// learnFromDays is how far back recorded sessions say what an agent normally
// does.
const learnFromDays = 14

// Runtime holds a ready Guard for one process.
type Runtime struct {
	DB        *store.DB
	Paths     Paths
	Kill      *killswitch.Switch
	Recorder  *recorder.Recorder
	Approvals *approvals.Service
	Pins      *pins.Store
	Limiter   *engine.Limiter
	Engine    *engine.Engine
	Pipeline  *engine.Pipeline
	// Checks look at more than one call: browser rules, memory, other agents'
	// changes, made-up ids and unusual behaviour.
	Checks *watch.Watch
	// ResultCheck is what Options.ResultCheck was; a gateway's own pipelines
	// use it too.
	ResultCheck engine.ResultChecker

	policy     atomic.Pointer[policy.Set]
	pinSet     atomic.Pointer[pins.Set]
	agentModes atomic.Pointer[map[string]policy.Mode]
	mu         sync.Mutex
	layers     []LayerInfo
	stamp      string
	reload     time.Duration
	lastErr    error
}

// pinView lets the engine read the current pin snapshot without locks.
type pinView struct{ rt *Runtime }

func (v pinView) Check(server, tool, hash string) pins.Status {
	return v.rt.pinSet.Load().Check(server, tool, hash)
}

func (v pinView) Shadowed(tool, server string) ([]string, bool) {
	return v.rt.pinSet.Load().Shadowed(tool, server)
}

// Open builds a Runtime: loads policies, the kill switch, the recorder,
// approvals and pins.
func Open(ctx context.Context, db *store.DB, o Options) (*Runtime, error) {
	var p Paths
	if o.Paths != nil {
		p = *o.Paths
	} else {
		var err error
		if p, err = DefaultPaths(); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create guard folder: %w", err)
	}
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: p.KillSignal, OnChange: o.OnKill})
	if err != nil {
		return nil, err
	}
	rt := &Runtime{DB: db, Paths: p, Kill: ks, Recorder: recorder.New(db), Pins: pins.NewStore(db),
		Limiter: engine.NewSharedLimiter(engine.NewStoreLedger(db)), reload: o.PolicyReload}
	rt.Approvals = approvals.New(db, approvals.Options{Notifiers: o.Notifiers, ValidFor: o.ApprovalValidFor})
	if rt.reload <= 0 {
		rt.reload = 2 * time.Second
	}
	if err := rt.ReloadPolicy(); err != nil {
		return nil, err
	}
	snap, err := rt.Pins.Snapshot(ctx, nil)
	if err != nil {
		return nil, err
	}
	rt.pinSet.Store(snap)
	rt.Checks = watch.New(db)
	if o.Measure == nil {
		o.Measure = usage.NewMeter(settings()).Measure
	}
	rt.Engine = &engine.Engine{Watchers: []engine.Watcher{rt.Checks}, PolicyFunc: rt.policy.Load, Kill: ks, Pins: pinView{rt}, Limits: rt.Limiter, UnpinnedAction: o.UnpinnedAction, AgentMode: rt.AgentMode}
	rt.Pipeline = &engine.Pipeline{Engine: rt.Engine, Approvals: rt.Approvals, Recorder: rt.Recorder, Limiter: rt.Limiter,
		ApprovalWait: o.ApprovalWait, OnEvent: o.OnEvent, ResultCheck: o.ResultCheck, Measure: o.Measure}
	rt.ResultCheck = o.ResultCheck
	return rt, nil
}

// settings reads the Kestiro settings for the prices of models. A file that
// cannot be read leaves the built-in ones.
func settings() *config.Config {
	p, err := config.Path("")
	if err != nil {
		return nil
	}
	cfg, err := config.Load(p)
	if err != nil {
		return nil
	}
	return cfg
}

// Policy returns the policy set in use.
func (rt *Runtime) Policy() *policy.Set { return rt.policy.Load() }

// AgentMode is the per-agent override, or empty when the policy mode applies.
func (rt *Runtime) AgentMode(agent string) policy.Mode {
	m := rt.agentModes.Load()
	if m == nil {
		return ""
	}
	return (*m)[agent]
}

// Layers describes the loaded policy files.
func (rt *Runtime) Layers() []LayerInfo {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]LayerInfo(nil), rt.layers...)
}

func fileStamp(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", p, st.Size(), st.ModTime().UnixNano())
		} else {
			b.WriteString(p + ":-;")
		}
	}
	return b.String()
}

// policyStamp changes whenever a policy file, its signature or a trusted
// key is added, changed or removed.
func policyStamp(p Paths) string {
	files := []string{p.Central, p.CentralSig, p.Policy, p.PolicySig, AgentModesPath(p), filepath.Join(p.KeysDir, localPublicKey)}
	if p.CentralDir != "" {
		files = append(files, filepath.Join(p.CentralDir, CentralSetFile))
	}
	keys, _ := filepath.Glob(filepath.Join(p.KeysDir, trustedDir, "*.pub"))
	sort.Strings(keys)
	return fileStamp(append(files, keys...)...)
}

// ReloadPolicy re-reads the policy files and keys. When the new files have
// errors, the policy in use stays and the error is returned.
func (rt *Runtime) ReloadPolicy() error {
	stamp := policyStamp(rt.Paths)
	trusted, err := TrustedKeys(rt.Paths.KeysDir)
	if err != nil {
		rt.mu.Lock()
		rt.stamp, rt.lastErr = stamp, err // the policy in use (if any) stays
		rt.mu.Unlock()
		return err
	}
	set, infos, err := LoadPolicies(rt.Paths, trusted)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.stamp = stamp
	if err != nil {
		rt.lastErr = err // the policy in use (if any) stays
		return err
	}
	rt.lastErr = nil
	rt.policy.Store(set)
	rt.layers = infos
	if modes, err := LoadAgentModes(rt.Paths); err == nil {
		rt.agentModes.Store(&modes)
	}
	rt.applyApprovalValidFor(set)
	return nil
}

func (rt *Runtime) applyApprovalValidFor(set *policy.Set) {
	if rt.Approvals == nil || set == nil {
		return
	}
	for _, l := range set.Layers {
		if l == nil || l.Policy == nil || l.Policy.ApprovalValidFor == "" {
			continue
		}
		if d, err := time.ParseDuration(l.Policy.ApprovalValidFor); err == nil && d > 0 {
			rt.Approvals.SetValidFor(d)
			return
		}
	}
}

// Watch keeps the kill switch and the policy current until ctx ends, and
// writes what the checks learned about once a second instead of during the
// calls. It returns when all of that is written.
func (rt *Runtime) Watch(ctx context.Context) {
	go rt.Kill.Watch(ctx, 0)
	var bg sync.WaitGroup
	defer bg.Wait()
	bg.Go(func() { rt.Checks.Run(ctx) })
	learned := false
	learn := func() {
		if !learned && watch.LearnsBehaviour(rt.Policy()) {
			learned = true
			bg.Go(func() { _, _ = rt.Checks.LearnFromRecords(ctx, learnFromDays) })
		}
	}
	learn()
	t := time.NewTicker(rt.reload)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rt.mu.Lock()
			old := rt.stamp
			rt.mu.Unlock()
			if policyStamp(rt.Paths) != old {
				_ = rt.ReloadPolicy()
				learn()
			}
		}
	}
}

// LastPolicyError is the error of the last failed reload, if any.
func (rt *Runtime) LastPolicyError() error {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.lastErr
}

// UpdateOfferedTools refreshes the pin snapshot with the tools the
// connected servers currently offer (call after every tools/list). defs
// must list the tools of every connected server, not only the server that
// just answered: name shadowing is found by comparing servers, so a partial
// list hides it. It returns the tools whose definitions look poisoned.
func (rt *Runtime) UpdateOfferedTools(ctx context.Context, defs []pins.ToolDef) ([]pins.ToolDef, error) {
	snap, poisoned, err := rt.CheckOfferedTools(ctx, defs)
	if err != nil {
		return nil, err
	}
	rt.pinSet.Store(snap)
	return poisoned, nil
}

// CheckOfferedTools builds a pin snapshot for the tools offered to one
// agent and returns the tools whose definitions look poisoned, without
// changing the runtime's own snapshot. A gateway serving several agents
// keeps one snapshot per agent, so the tools offered to one agent never
// count as shadowing for another.
func (rt *Runtime) CheckOfferedTools(ctx context.Context, defs []pins.ToolDef) (*pins.Set, []pins.ToolDef, error) {
	snap, err := rt.Pins.Snapshot(ctx, defs)
	if err != nil {
		return nil, nil, err
	}
	var poisoned []pins.ToolDef
	set := rt.Policy()
	// While a layer enforces, a monitor-only layer cannot lower the bar.
	thr := set.InjectionThresholdFor(set.Enforcing())
	for _, d := range defs {
		if pins.Poisoning(d).Over(thr) {
			poisoned = append(poisoned, d)
		}
	}
	return snap, poisoned, nil
}

// StartSession begins a recorded session for an agent.
func (rt *Runtime) StartSession(ctx context.Context, agent, team, source string) (recorder.Session, error) {
	set := rt.Policy()
	sha := ""
	for _, l := range rt.Layers() {
		sha += l.SHA256[:12] + "/"
	}
	return rt.Recorder.StartSession(ctx, recorder.SessionStart{Agent: agent, Team: team, Source: source,
		PolicySHA: strings.TrimSuffix(sha, "/"), Mode: string(set.Mode())})
}

// EncodePublicKey renders a public key the way .pub files store it.
func EncodePublicKey(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }
