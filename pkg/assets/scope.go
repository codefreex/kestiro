// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package assets

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Reason is a machine-readable refusal code.
type Reason string

const (
	ReasonInvalidTarget     Reason = "invalid_target"
	ReasonNotRegistered     Reason = "not_registered"
	ReasonNotVerified       Reason = "not_verified"
	ReasonProofExpired      Reason = "proof_expired"
	ReasonProofMissing      Reason = "proof_missing"
	ReasonOtherMachine      Reason = "lab_other_machine"
	ReasonCloudWorkerLab    Reason = "lab_on_cloud"
	ReasonMetadata          Reason = "metadata_address"
	ReasonForbiddenAddress  Reason = "forbidden_address"
	ReasonLabOnlyAddress    Reason = "lab_only_address"
	ReasonResolveFailed     Reason = "resolve_failed"
	ReasonProductionConfirm Reason = "production_not_confirmed"
	ReasonEnvMismatch       Reason = "env_mismatch"
	ReasonOutOfScope        Reason = "out_of_scope"
)

// Refusal is returned (wrapped in a core.ExitError with exit code 3) when a
// target may not be tested. Msg is written for the user.
type Refusal struct {
	Reason Reason `json:"reason"`
	Target string `json:"target"`
	Msg    string `json:"message"`
}

func (r *Refusal) Error() string { return r.Msg }

// AsRefusal extracts a Refusal from an error chain.
func AsRefusal(err error) (*Refusal, bool) {
	var r *Refusal
	ok := errors.As(err, &r)
	return r, ok
}

// CheckOptions tune one scope check.
type CheckOptions struct {
	// Env, when set, is the environment the caller intends to test. It must
	// match the registered environment.
	Env Env
	// ProductionConfirmed is set when the user confirmed ownership of a
	// production system for this run. Production runs are non-destructive.
	ProductionConfirmed bool
	// Recheck proves ownership again right now (recommended before each live
	// test); a removed DNS record or file then blocks the test.
	Recheck bool
	// Routine marks a check that repeats every few seconds. An allowed one is
	// not written to the asset history, and a refusal once a day for a reason,
	// so the history keeps what a person looks for. The rules are the same.
	Routine bool
}

// Option sets a CheckOptions field.
type Option func(*CheckOptions)

// WithEnv states the environment the caller intends to test.
func WithEnv(e Env) Option { return func(o *CheckOptions) { o.Env = e } }

// WithProductionConfirmed records that the user confirmed a production run.
func WithProductionConfirmed() Option { return func(o *CheckOptions) { o.ProductionConfirmed = true } }

// WithRecheck re-proves ownership before allowing the test.
func WithRecheck() Option { return func(o *CheckOptions) { o.Recheck = true } }

// WithRoutine keeps a check that repeats every few seconds from filling the
// asset history.
func WithRoutine() Option { return func(o *CheckOptions) { o.Routine = true } }

// Decision is a positive scope check. Engines must connect only through
// DialContext or HTTPClient so the pinned address is used.
type Decision struct {
	Target   Target   `json:"target"`
	Asset    Asset    `json:"asset"`
	Env      Env      `json:"env"`
	IPs      []net.IP `json:"addresses,omitempty"`
	PinnedIP net.IP   `json:"pinned_address,omitempty"`
	// NonDestructiveOnly is true for production: no destructive payloads,
	// no data modification.
	NonDestructiveOnly bool `json:"non_destructive_only"`
	// DestructiveAllowed is true only for a verified local lab.
	DestructiveAllowed bool      `json:"destructive_allowed"`
	LocalLab           bool      `json:"local_lab"`
	CheckedAt          time.Time `json:"checked_at"`
	ProofExpiresAt     time.Time `json:"proof_expires_at,omitzero"`
}

// ScopeCheck is the one gate every live-testing engine calls before sending
// anything to a target. It returns a Decision, or an error wrapping *Refusal
// with exit code 3. Refusals are recorded in the asset history.
func (r *Registry) ScopeCheck(ctx context.Context, target string, opts ...Option) (*Decision, error) {
	var o CheckOptions
	for _, f := range opts {
		f(&o)
	}
	d, ref := r.scopeCheck(ctx, target, o)
	if ref != nil {
		if !o.Routine || !r.refusedToday(ctx, redactURL(target), ref.Reason) {
			r.event(ctx, "", "refused", redactURL(target), string(ref.Reason)+": "+ref.Msg)
		}
		return nil, &core.ExitError{Code: core.ExitRefused, Err: ref}
	}
	if !o.Routine {
		r.event(ctx, d.Asset.ID, "allowed", d.Target.String(), "env="+string(d.Env)+" address="+d.PinnedIP.String())
	}
	return d, nil
}

func refuse(reason Reason, target, format string, a ...any) *Refusal {
	return &Refusal{Reason: reason, Target: target, Msg: fmt.Sprintf(format, a...)}
}

func (r *Registry) scopeCheck(ctx context.Context, raw string, o CheckOptions) (*Decision, *Refusal) {
	t, err := ParseTarget(raw)
	if err != nil {
		return nil, refuse(ReasonInvalidTarget, redactURL(raw), "%s", err.Error())
	}
	shown := t.String()
	// Addresses Kestiro never touches are refused before any lookup.
	if t.Host != "" && IsMetadataHost(t.Host) {
		return nil, refuse(ReasonMetadata, shown, "%s is a cloud metadata service. Kestiro never tests it.", t.Host)
	}
	if t.IP != nil {
		if c := ClassifyIP(t.IP); c == ClassMetadata {
			return nil, refuse(ReasonMetadata, shown, "%s is a cloud metadata address. Kestiro never tests it.", t.IP)
		} else if c.Never() {
			return nil, refuse(ReasonForbiddenAddress, shown, "%s is %s. Kestiro never tests it.", t.IP, c.Label())
		}
	}
	all, err := r.List(ctx)
	if err != nil {
		return nil, refuse(ReasonNotRegistered, shown, "Kestiro could not read your asset list, so nothing will be tested: %v", err)
	}
	type cand struct {
		a     Asset
		score int
	}
	var cands []cand
	for _, a := range all {
		if s := a.covers(t); s > 0 {
			cands = append(cands, cand{a, s})
		}
	}
	if len(cands) == 0 {
		return nil, r.notRegistered(t, all)
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].score > cands[j].score })

	// The most specific registration decides the environment (the strictest
	// one if several are equally specific). A broader asset may supply the
	// ownership proof, but never a looser environment: a host registered as
	// production stays production even when its domain is registered as
	// staging.
	topEnv := cands[0].a.Env
	for _, c := range cands[1:] {
		if c.score == cands[0].score && envRank(c.a.Env) > envRank(topEnv) {
			topEnv = c.a.Env
		}
	}

	now := r.now()
	var firstRefusal *Refusal
	for _, c := range cands {
		d, ref := r.checkAsset(ctx, t, c.a, stricterEnv(topEnv, c.a.Env), o, now)
		if ref == nil {
			return d, nil
		}
		if firstRefusal == nil {
			firstRefusal = ref
		}
	}
	return nil, firstRefusal
}

func (r *Registry) notRegistered(t Target, all []Asset) *Refusal {
	shown := t.String()
	// A registered web address that does not include this path is a
	// clearer message than "not registered".
	for _, a := range all {
		if a.Kind == KindURL && a.Host == t.Host && hasDotSegment(t.Path) {
			return refuse(ReasonOutOfScope, shown,
				"%s uses ./ or ../ to leave the registered web address %s. Only paths inside it are tested.", shown, a.Value)
		}
		if a.Kind == KindURL && a.Host == t.Host {
			return refuse(ReasonOutOfScope, shown,
				"%s is outside the registered web address %s. Register it with: kestiro assets add %s", shown, a.Value, shown)
		}
		if a.Kind == KindDomain && a.ProofMethod == ProofFile && strings.HasSuffix(t.Host, "."+a.Host) {
			return refuse(ReasonOutOfScope, shown,
				"%s was proven with a website file, which covers that host only. Prove %s with a DNS record to include its sub-domains, or register %s on its own.",
				a.Value, a.Value, t.Host)
		}
	}
	hint := shown
	if t.IP != nil && ClassifyIP(t.IP).LabOnly() || t.Host == "localhost" || strings.HasSuffix(t.Host, ".localhost") {
		hint += " --env lab"
	}
	return refuse(ReasonNotRegistered, shown,
		"%s is not in your asset list. Kestiro only tests what you own. Add it with: kestiro assets add %s", shown, hint)
}

// envRank orders environments from least to most restrictive.
func envRank(e Env) int {
	switch e {
	case EnvLab:
		return 1
	case EnvStaging:
		return 2
	}
	return 3 // production and anything unknown: most restrictive
}

func stricterEnv(a, b Env) Env {
	if envRank(b) > envRank(a) {
		return b
	}
	return a
}

// recheckMethod re-proves ownership the way it was proven before, so a
// domain proven with a website file is not re-checked by DNS only.
func recheckMethod(p ProofMethod) Method {
	switch p {
	case ProofDNS:
		return MethodDNS
	case ProofFile:
		return MethodFile
	case ProofCloudRole:
		return MethodCloud
	}
	return MethodAuto
}

func (r *Registry) checkAsset(ctx context.Context, t Target, a Asset, env Env, o CheckOptions, now time.Time) (*Decision, *Refusal) {
	shown := t.String()
	if a.Env == EnvLab {
		if r.CloudWorker {
			return nil, refuse(ReasonCloudWorkerLab, shown, "%s is a local lab. Labs can only be tested from your own machine, not from Kestiro Cloud.", a.Value)
		}
		if r.MachineID == "" || a.MachineID != r.MachineID {
			return nil, refuse(ReasonOtherMachine, shown, "%s is a local lab registered on another machine. Register and verify it again on this machine.", a.Value)
		}
	}
	switch a.StatusAt(now, r.MachineID) {
	case StatusUnverified:
		return nil, refuse(ReasonNotVerified, shown,
			"%s is registered but its ownership is not proven yet. Run: kestiro assets verify %s", a.Value, a.Value)
	case StatusExpired:
		return nil, refuse(ReasonProofExpired, shown,
			"The ownership proof for %s is older than 30 days. Run: kestiro assets verify %s", a.Value, a.Value)
	}
	if o.Env != "" && o.Env != env {
		return nil, refuse(ReasonEnvMismatch, shown,
			"%s is registered as %s, not %s. Use the registered environment or register it again.", shown, env.Label(), o.Env.Label())
	}
	if env == EnvProduction && !o.ProductionConfirmed {
		return nil, refuse(ReasonProductionConfirm, shown,
			"%s is a production system. Confirm that you own it with --i-own-this-production-system; only non-destructive checks will run.", shown)
	}
	if o.Recheck {
		res, err := r.verifyAsset(ctx, a, recheckMethod(a.ProofMethod))
		if err != nil {
			return nil, refuse(ReasonProofMissing, shown,
				"The ownership proof for %s is no longer in place, so testing is blocked. Restore the DNS record, file or cloud role, then run: kestiro assets verify %s",
				a.Value, a.Value)
		}
		a = res.Asset
	}
	d := &Decision{
		Target:             t,
		Asset:              a,
		Env:                env,
		NonDestructiveOnly: env == EnvProduction,
		CheckedAt:          now,
		ProofExpiresAt:     a.ExpiresAt(),
	}
	if t.Ident != "" || t.Host == "" {
		return d, nil
	}
	ips, err := r.resolve(ctx, t.Host)
	if err != nil {
		return nil, refuse(ReasonResolveFailed, shown, "%s", err.Error())
	}
	// Every answer must be acceptable: a mixed answer is a rebinding attempt.
	local := true // every address is loopback, private or link-local
	for _, ip := range ips {
		c := ClassifyIP(ip)
		switch {
		case c == ClassMetadata:
			return nil, refuse(ReasonMetadata, shown, "%s points to %s, a cloud metadata address. Kestiro never tests it.", t.Host, ip)
		case c.Never():
			return nil, refuse(ReasonForbiddenAddress, shown, "%s points to %s, %s. Kestiro never tests it.", t.Host, ip, c.Label())
		case c.LabOnly():
			if !r.labAllowed(a) {
				return nil, refuse(ReasonLabOnlyAddress, shown,
					"%s points to %s, %s. Loopback, private and link-local addresses are tested only for a local lab registered and verified on this machine (kestiro assets add %s --env lab).",
					t.Host, ip, c.Label(), t.Host)
			}
		default:
			local = false
		}
	}
	d.IPs = ips
	d.PinnedIP = ips[0]
	// A local lab is one whose every address is loopback, private or
	// link-local (only possible when labAllowed). Destructive checks are for
	// a local lab only: a "lab" label on a public address, which may be
	// shared hosting proven with a file, gets standard checks.
	d.LocalLab = local && r.labAllowed(a)
	d.DestructiveAllowed = env == EnvLab && d.LocalLab
	return d, nil
}

// AllowedPort is the only port the decision may connect to, or 0 when any
// port of the host is in scope (a domain, or a host registered without one).
func (d *Decision) AllowedPort() int {
	a := d.Asset
	switch a.Kind {
	case KindDomain, KindCloudAccount:
		return 0
	case KindHost:
		return a.Port
	}
	if a.Port != 0 {
		return a.Port
	}
	if a.Scheme != "" {
		return effectivePort(a.Scheme, 0) // 0 for schemes without a default
	}
	return 0
}

func (d *Decision) portAllowed(port string) bool {
	want := d.AllowedPort()
	if want == 0 {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && n == want
}

// Addr returns ip:port for the target (scheme default when no port).
func (d *Decision) Addr() string {
	if d.PinnedIP == nil {
		return ""
	}
	return net.JoinHostPort(d.PinnedIP.String(), strconv.Itoa(d.Target.EffectivePort()))
}

// DialContext connects to the pinned address. The address may name the
// target host or its pinned IP; anything else is refused, so a test cannot
// wander to another host and a DNS change cannot move it.
func (d *Decision) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.PinnedIP == nil {
		return nil, &Refusal{Reason: ReasonOutOfScope, Target: addr, Msg: "this target has no network address to connect to"}
	}
	h, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if ip := net.ParseIP(h); ip != nil {
		if !ip.Equal(d.PinnedIP) {
			return nil, &Refusal{Reason: ReasonOutOfScope, Target: addr, Msg: fmt.Sprintf("connection to %s refused: only %s is in scope", h, d.Target.Host)}
		}
	} else if h != d.Target.Host {
		return nil, &Refusal{Reason: ReasonOutOfScope, Target: addr, Msg: fmt.Sprintf("connection to %s refused: only %s is in scope", h, d.Target.Host)}
	}
	if !d.portAllowed(port) {
		return nil, &Refusal{Reason: ReasonOutOfScope, Target: addr,
			Msg: fmt.Sprintf("connection to port %s refused: only port %d of %s is in scope", port, d.AllowedPort(), d.Target.Host)}
	}
	dl := net.Dialer{Timeout: 15 * time.Second}
	return dl.DialContext(ctx, network, net.JoinHostPort(d.PinnedIP.String(), port))
}

// HTTPClient returns a client that only reaches the pinned address of the
// target host, ignores proxy settings and refuses redirects to other hosts.
func (d *Decision) HTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &http.Client{
		Transport: &scopedTransport{d: d, next: tr},
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if ref := d.allowURL(req); ref != nil {
				ref.Msg = "redirect refused: " + ref.Msg
				return ref
			}
			return nil
		},
	}
}

// allowURL checks one request against the decision's host and, for a
// registered web address, its path.
func (d *Decision) allowURL(req *http.Request) *Refusal {
	h := strings.TrimSuffix(strings.ToLower(req.URL.Hostname()), ".")
	if h != d.Target.Host {
		if ip := net.ParseIP(h); ip == nil || !ip.Equal(d.PinnedIP) {
			return &Refusal{Reason: ReasonOutOfScope, Target: req.URL.Host,
				Msg: fmt.Sprintf("%s is not in scope; only %s is", h, d.Target.Host)}
		}
	}
	if p := req.URL.Port(); p != "" || d.AllowedPort() != 0 {
		if p == "" {
			p = strconv.Itoa(effectivePort(strings.ToLower(req.URL.Scheme), 0))
		}
		if !d.portAllowed(p) {
			return &Refusal{Reason: ReasonOutOfScope, Target: req.URL.Host,
				Msg: fmt.Sprintf("port %s of %s is not in scope; only port %d is", p, h, d.AllowedPort())}
		}
	}
	// Any asset registered with a path (a web address, or a database, store
	// or AI agent endpoint) limits requests to that path, as covers() does.
	if d.Asset.Path != "" && !pathCovers(d.Asset.Path, strings.TrimRight(req.URL.EscapedPath(), "/")) {
		return &Refusal{Reason: ReasonOutOfScope, Target: req.URL.String(),
			Msg: fmt.Sprintf("%s is outside the registered web address %s", req.URL.Path, d.Asset.Value)}
	}
	return nil
}

// scopedTransport refuses any request, first or redirected, that leaves the
// decision's scope, then sends it over the pinned connection.
type scopedTransport struct {
	d    *Decision
	next http.RoundTripper
}

func (s *scopedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if ref := s.d.allowURL(req); ref != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, ref
	}
	return s.next.RoundTrip(req)
}
