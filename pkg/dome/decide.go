// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package dome holds Kestiro's enterprise response layer (PRD 20): the
// coverage map of the twelve security domains, playbooks bound to
// automation levels, the decision engine with its hard limits, a safety
// replay that simulates playbooks against past events without contacting
// any vendor, actuator adapters (Cloudflare, Okta, CrowdStrike) with
// dry-run, time limits, verification and undo, and attack-path labelling.
//
// Customer-facing words: "Coverage" for the map, "Response controls" for
// the adapters, "Safety replay" for the simulation, automation levels as
// Watch only, Suggest, Ask first, Act and tell me, Fully automatic.
package dome

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Level is an automation level (16 section 3).
type Level int

const (
	WatchOnly      Level = 0
	Suggest        Level = 1
	AskFirst       Level = 2
	ActAndTell     Level = 3
	FullyAutomatic Level = 4
)

// Text is the customer-facing name.
func (l Level) Text() string {
	switch l {
	case WatchOnly:
		return "Watch only"
	case Suggest:
		return "Suggest"
	case AskFirst:
		return "Ask first"
	case ActAndTell:
		return "Act and tell me"
	case FullyAutomatic:
		return "Fully automatic"
	}
	return "Watch only"
}

// Automatic reports whether the level acts without a person approving.
func (l Level) Automatic() bool { return l >= ActAndTell }

// MarshalText writes the customer-facing name.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.Text()), nil }

// UnmarshalText reads any accepted spelling.
func (l *Level) UnmarshalText(b []byte) error {
	v, err := ParseLevel(string(b))
	if err != nil {
		return err
	}
	*l = v
	return nil
}

// ParseLevel accepts the customer names and short forms.
func ParseLevel(s string) (Level, error) {
	k := strings.ToLower(strings.TrimSpace(s))
	k = strings.NewReplacer("_", " ", "-", " ").Replace(k)
	switch k {
	case "watch only", "watch", "0", "l0":
		return WatchOnly, nil
	case "suggest", "1", "l1":
		return Suggest, nil
	case "ask first", "ask", "2", "l2":
		return AskFirst, nil
	case "act and tell me", "act and tell", "act", "3", "l3":
		return ActAndTell, nil
	case "fully automatic", "automatic", "auto", "4", "l4":
		return FullyAutomatic, nil
	}
	return WatchOnly, fmt.Errorf("unknown automation level %q (use watch only, suggest, ask first, act and tell me or fully automatic)", s)
}

// Environment ceilings (CLAUDE.md non-negotiable 2; ADR D40).
func envCeiling(env string) Level {
	switch strings.ToLower(env) {
	case "lab":
		return FullyAutomatic
	case "staging":
		return ActAndTell
	}
	return AskFirst // production, and any undeclared environment
}

// ActionSpec is one entry of the response catalogue (20 section 3.1).
type ActionSpec struct {
	Kind       string `json:"kind"`
	Title      string `json:"title"`
	Default    Level  `json:"default_level"`
	Ceiling    Level  `json:"maximum_allowed"`
	Reversible bool   `json:"reversible"`
	NeedsTTL   bool   `json:"needs_time_limit"`
	Undo       string `json:"undo"`
	Limit      string `json:"impact_limit_unit,omitempty"` // counted against the per-incident limit
	// Gate names a human gate the action always passes (16 section 6).
	Gate string `json:"human_gate,omitempty"`
}

// Catalogue lists every response action Kestiro knows.
var Catalogue = []ActionSpec{
	{Kind: "block_ip", Title: "Block an IP address, network or client at the edge", Default: ActAndTell, Ceiling: FullyAutomatic, Reversible: true, NeedsTTL: true, Undo: "Expires after its time limit (default 24 hours) or is removed on undo", Limit: "rules"},
	{Kind: "temporary_block_rule", Title: "Add a temporary block rule for an attack pattern", Default: ActAndTell, Ceiling: FullyAutomatic, Reversible: true, NeedsTTL: true, Undo: "Removed when the fix is proven, or when the time limit ends", Limit: "rules"},
	{Kind: "revoke_sessions", Title: "Sign a user out everywhere and force a new sign-in", Default: AskFirst, Ceiling: ActAndTell, Reversible: true, Undo: "Nothing to undo: the user signs in again", Limit: "sessions"},
	{Kind: "disable_account", Title: "Suspend a user or service account", Default: AskFirst, Ceiling: ActAndTell, Reversible: true, Undo: "Re-enable the account", Limit: "accounts"},
	{Kind: "rotate_credential", Title: "Rotate a credential", Default: AskFirst, Ceiling: AskFirst, Reversible: false, Undo: "Not reversible", Limit: "credentials"},
	{Kind: "revoke_oauth_grant", Title: "Revoke an app's access grant", Default: AskFirst, Ceiling: ActAndTell, Reversible: true, Undo: "The app asks for consent again", Limit: "grants"},
	{Kind: "isolate_host", Title: "Isolate a host from the network", Default: AskFirst, Ceiling: ActAndTell, Reversible: true, Undo: "Release the host from isolation", Limit: "hosts"},
	{Kind: "quarantine_workload", Title: "Quarantine a workload (deny, scale to zero, cordon)", Default: AskFirst, Ceiling: ActAndTell, Reversible: true, Undo: "Restore replicas and uncordon", Limit: "workloads"},
	{Kind: "block_egress_domain", Title: "Block outbound traffic to a domain", Default: ActAndTell, Ceiling: FullyAutomatic, Reversible: true, NeedsTTL: true, Undo: "Expires after its time limit", Limit: "rules"},
	{Kind: "stop_agent", Title: "Stop an agent", Default: ActAndTell, Ceiling: ActAndTell, Reversible: true, Undo: "Resume with a reason"},
	{Kind: "snapshot", Title: "Snapshot a volume, bucket or database before risk", Default: FullyAutomatic, Ceiling: FullyAutomatic, Reversible: true, Undo: "Nothing to undo: a snapshot only adds"},
	{Kind: "restore_data", Title: "Restore data with Recovery", Default: AskFirst, Ceiling: AskFirst, Reversible: true, Undo: "The recovery itself can be undone", Gate: "Recovery that touches money or personal data always needs a person"},
	{Kind: "notify_third_party", Title: "Send a report to a third party", Default: Suggest, Ceiling: Suggest, Reversible: false, Undo: "Not reversible", Gate: "Reports to third parties are always sent by a person"},
}

// Spec finds a catalogue entry.
func Spec(kind string) (ActionSpec, bool) {
	for _, s := range Catalogue {
		if s.Kind == kind {
			return s, true
		}
	}
	return ActionSpec{}, false
}

// DefaultTTL is the time limit of a block when none is given.
const DefaultTTL = 24 * time.Hour

// MaxTTL is the longest time limit a block may have without a renewal.
const MaxTTL = 7 * 24 * time.Hour

// DefaultImpactLimits cap automatic actions per incident (20 section 3.1
// rule 4); past the limit a person is asked.
var DefaultImpactLimits = map[string]int{"hosts": 5, "sessions": 50, "accounts": 10, "rules": 50, "workloads": 10, "grants": 20, "credentials": 5}

// ConfidenceFloor: below it, actions drop to Suggest (16 section 7).
const ConfidenceFloor = 0.8

// DecisionInput describes one proposed action.
type DecisionInput struct {
	Kind        string
	Requested   Level // the playbook's level for this step
	Env         string
	CriticalSys bool    // the target is a declared critical system
	PreApproved bool    // the owner pre-approved this playbook for that system
	Confidence  float64 // 0..1; 0 means unknown, which never acts automatically
	// TargetVerified is false when the action is against a customer asset
	// that is not in the verified registry (human gate 5).
	TargetVerified bool
	// SoFar counts automatic actions already taken in this incident, by
	// impact-limit unit.
	SoFar  map[string]int
	Limits map[string]int
	// ProductionRaise is true when an owner raised production above Ask
	// first for this playbook, with a reason and a signed safety replay.
	ProductionRaise bool
	// SafetyReplay is true when a signed safety replay of this exact
	// playbook was accepted (CheckRaise). Without it nothing runs above Ask
	// first in any environment (20 section 3.1 rule 5, EID-016). A
	// production raise implies it.
	SafetyReplay bool
	TTL          time.Duration
}

// Decision is the engine's answer. Effective is the most Kestiro may do;
// Reasons explain every cap that applied.
type Decision struct {
	Kind      string        `json:"kind"`
	Requested Level         `json:"requested"`
	Effective Level         `json:"effective"`
	Automatic bool          `json:"automatic"`
	NeedsTTL  bool          `json:"needs_time_limit"`
	TTL       time.Duration `json:"time_limit_ns,omitempty"`
	Reasons   []string      `json:"reasons"`
	Refused   string        `json:"refused,omitempty"`
}

// Decide applies every limit: action maximum, environment maximum,
// reversible-or-capped, critical-system rule, human gates, confidence
// floor and the per-incident impact limit (EID-002). It never raises a
// level above what was requested.
func Decide(in DecisionInput) Decision {
	d := Decision{Kind: in.Kind, Requested: in.Requested, Effective: in.Requested}
	spec, ok := Spec(in.Kind)
	if !ok {
		d.Effective, d.Refused = WatchOnly, "unknown action "+strconv.Quote(in.Kind)
		d.Reasons = append(d.Reasons, d.Refused)
		return d
	}
	limitTo := func(l Level, why string) {
		if d.Effective > l {
			d.Effective = l
			d.Reasons = append(d.Reasons, why)
		}
	}
	limitTo(spec.Ceiling, fmt.Sprintf("%s is allowed up to %s", spec.Title, spec.Ceiling.Text()))
	env := strings.ToLower(in.Env)
	if env == "" {
		env = "production"
	}
	envMax := envCeiling(env)
	if env == "production" && in.ProductionRaise && spec.Reversible && spec.NeedsTTL {
		envMax = ActAndTell // owner raise: time-limited, reversible actions only, never above Act and tell me
	}
	limitTo(envMax, fmt.Sprintf("%s systems are allowed up to %s", strings.ToUpper(env[:1])+env[1:], envMax.Text()))
	if !in.SafetyReplay && !in.ProductionRaise {
		limitTo(AskFirst, "Acting without a person needs an accepted, signed safety replay of the playbook, so a person approves")
	}
	if !spec.Reversible {
		limitTo(AskFirst, "This action cannot be undone, so a person approves it")
	}
	if spec.Gate != "" {
		limitTo(AskFirst, spec.Gate)
	}
	if in.CriticalSys && !in.PreApproved {
		limitTo(AskFirst, "The target is a critical system and this playbook is not pre-approved for it")
	}
	if !in.TargetVerified {
		limitTo(AskFirst, "The target is not a verified asset, so a person approves the action")
	}
	if in.Confidence > 0 && in.Confidence < ConfidenceFloor {
		limitTo(Suggest, fmt.Sprintf("Confidence %.0f%% is below the %.0f%% needed to act", in.Confidence*100, ConfidenceFloor*100))
	}
	if in.Confidence <= 0 {
		// Unknown confidence never acts on its own (16 section 7: acting
		// needs a confidence above the floor); a person can still approve.
		limitTo(AskFirst, "No detection confidence was given, so a person approves the action")
	}
	if spec.Limit != "" && d.Effective.Automatic() {
		limits := in.Limits
		if limits == nil {
			limits = DefaultImpactLimits
		}
		if max, ok := limits[spec.Limit]; ok && in.SoFar[spec.Limit] >= max {
			limitTo(AskFirst, fmt.Sprintf("Impact limit reached: %d %s already changed in this incident", in.SoFar[spec.Limit], spec.Limit))
		}
	}
	d.NeedsTTL = spec.NeedsTTL
	if spec.NeedsTTL {
		ttl := in.TTL
		if ttl <= 0 {
			ttl = DefaultTTL
		}
		if ttl > MaxTTL {
			ttl = MaxTTL
			d.Reasons = append(d.Reasons, "Time limit shortened to 7 days; renew it as a logged decision")
		}
		d.TTL = ttl
	}
	d.Automatic = d.Effective.Automatic()
	return d
}
