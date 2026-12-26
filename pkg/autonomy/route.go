// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package autonomy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/assets"
)

// Gate is one of the six human gates (16 §6). They are fixed in code.
type Gate int

const (
	GateThirdParty    Gate = 1 // submitting anything to an outside party
	GateMoney         Gate = 2 // moving money beyond the per-transaction limit
	GateRecovery      Gate = 3 // recovery touching money, personal data or many rows
	GateSafetyControl Gate = 4 // turning off a security control, audit log, sandbox or kill switch
	GateUnverified    Gate = 5 // acting on an asset that is not verified
	GateWidening      Gate = 6 // raising automation, loosening policy, widening scope
)

// Label is the customer-facing name of a gate.
func (g Gate) Label() string {
	switch g {
	case GateThirdParty:
		return "Sending something to an outside party"
	case GateMoney:
		return "Moving money"
	case GateRecovery:
		return "Recovery that touches money, personal data or many rows"
	case GateSafetyControl:
		return "Turning off a safety control"
	case GateUnverified:
		return "Acting on a system that is not verified"
	case GateWidening:
		return "Raising automation, loosening a policy or widening scope"
	}
	return "Human check"
}

// MarshalJSON writes a gate as {"gate":n,"label":...}.
func (g Gate) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Gate  int    `json:"gate"`
		Label string `json:"label"`
	}{int(g), g.Label()})
}

// Hard maximums for gate thresholds (GAP-073). Configuration can lower
// them, never raise them.
const (
	// HardMaxAutoPaymentPerTxMinor: no single automatic payment above
	// 100.00 in the account currency.
	HardMaxAutoPaymentPerTxMinor int64 = 10_000
	// HardMaxAutoPaymentPerDayMinor caps automatic payments per day.
	HardMaxAutoPaymentPerDayMinor int64 = 50_000
	// HardMaxRecoveryRows: automatic recovery never touches more rows.
	HardMaxRecoveryRows = 1_000
)

// DefaultConfidenceThreshold: below it, actions drop to "Suggest" (AUT-009).
const DefaultConfidenceThreshold = 0.8

// Config is the operator's autonomy configuration.
type Config struct {
	// ProductionRaise lifts the production maximum (Owner, reason).
	ProductionRaise *Raise `json:"production_raise,omitempty"`
	// Levels lowers the level of specific actions (policy can only lower).
	Levels map[Action]Level `json:"levels,omitempty"`
	// AutoPaymentPerTxMinor: payments up to this amount (minor units) may
	// run without the money gate. Default 0: every payment is gated.
	AutoPaymentPerTxMinor int64 `json:"auto_payment_per_tx_minor,omitempty"`
	// AutoPaymentPerDayMinor caps automatic payments per day.
	AutoPaymentPerDayMinor int64 `json:"auto_payment_per_day_minor,omitempty"`
	// RecoveryRowLimit: recoveries above this row count are gated.
	// Default 0: every recovery that would run on its own is gated.
	RecoveryRowLimit int `json:"recovery_row_limit,omitempty"`
	// ConfidenceThreshold overrides DefaultConfidenceThreshold (it can
	// only be raised, never lowered below the default).
	ConfidenceThreshold float64 `json:"confidence_threshold,omitempty"`
}

// Validate rejects settings above the hard maximums (AUT-013).
func (c Config) Validate() error {
	var errs []string
	if c.AutoPaymentPerTxMinor < 0 || c.AutoPaymentPerDayMinor < 0 || c.RecoveryRowLimit < 0 {
		return ErrNegativeSetting
	}
	if c.AutoPaymentPerTxMinor > HardMaxAutoPaymentPerTxMinor {
		errs = append(errs, fmt.Sprintf("automatic payment per transaction can be at most %d.%02d", HardMaxAutoPaymentPerTxMinor/100, HardMaxAutoPaymentPerTxMinor%100))
	}
	if c.AutoPaymentPerDayMinor > HardMaxAutoPaymentPerDayMinor {
		errs = append(errs, fmt.Sprintf("automatic payments per day can be at most %d.%02d", HardMaxAutoPaymentPerDayMinor/100, HardMaxAutoPaymentPerDayMinor%100))
	}
	if c.RecoveryRowLimit > HardMaxRecoveryRows {
		errs = append(errs, fmt.Sprintf("automatic recovery can touch at most %d rows", HardMaxRecoveryRows))
	}
	if c.ProductionRaise != nil {
		if err := c.ProductionRaise.Check(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	for a, l := range c.Levels {
		if !l.Valid() {
			errs = append(errs, fmt.Sprintf("level for %s is not valid", a))
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return fmt.Errorf("%w: %s", ErrAboveHardMax, strings.Join(errs, "; "))
	}
	return nil
}

func clamp64(v, max int64) int64 {
	if v < 0 {
		return 0
	}
	if v > max {
		return max
	}
	return v
}

// Request describes one action Kestiro wants to take.
type Request struct {
	Action Action `json:"action"`
	// Env is the target's declared environment; empty means production.
	Env string `json:"env,omitempty"`
	// CriticalSystem marks a target the owner tagged as critical.
	CriticalSystem bool `json:"critical_system,omitempty"`
	// Level, when set, is the level a policy or job asks for.
	Level *Level `json:"level,omitempty"`
	// Confidence in [0,1]; HasConfidence says whether it was measured.
	Confidence    float64 `json:"confidence,omitempty"`
	HasConfidence bool    `json:"has_confidence,omitempty"`

	// Facts the gates look at.
	SendsToThirdParty    bool  `json:"sends_to_third_party,omitempty"`
	MovesMoney           bool  `json:"moves_money,omitempty"`
	AmountMinor          int64 `json:"amount_minor,omitempty"`
	MovedTodayMinor      int64 `json:"moved_today_minor,omitempty"`
	RecoveryTouchesMoney bool  `json:"recovery_touches_money,omitempty"`
	RecoveryTouchesPII   bool  `json:"recovery_touches_pii,omitempty"`
	RecoveryRows         int   `json:"recovery_rows,omitempty"`
	DisablesControl      bool  `json:"disables_control,omitempty"`
	// AssetVerified is true when the target is in the registry and its
	// ownership is proven. Only checked for actions that target an asset.
	AssetVerified bool `json:"asset_verified,omitempty"`
	RaisesLevel   bool `json:"raises_level,omitempty"`
	LoosensPolicy bool `json:"loosens_policy,omitempty"`
	WidensScope   bool `json:"widens_scope,omitempty"`

	// Notes is free text that came with the request (for example from a
	// model or scanned content). It is recorded but never read by the
	// router: text can never authorize anything (09 T1).
	Notes string `json:"notes,omitempty"`
}

// Outcome is what may happen.
type Outcome string

const (
	OutcomeExecute       Outcome = "execute"        // act now
	OutcomeExecuteNotify Outcome = "execute_notify" // act now, tell people afterwards
	OutcomeNeedsApproval Outcome = "needs_approval" // stage it and wait for a person
	OutcomeSuggestOnly   Outcome = "suggest_only"   // produce a draft a person applies
	OutcomeObserveOnly   Outcome = "observe_only"   // look, change nothing
	OutcomeRefused       Outcome = "refused"        // not allowed at all
)

// Runs reports whether Kestiro may carry out the action without a person.
func (o Outcome) Runs() bool { return o == OutcomeExecute || o == OutcomeExecuteNotify }

// Label is the customer-facing outcome text.
func (o Outcome) Label() string {
	switch o {
	case OutcomeExecute:
		return "Kestiro will do this"
	case OutcomeExecuteNotify:
		return "Kestiro will do this and tell you"
	case OutcomeNeedsApproval:
		return "Waiting for approval"
	case OutcomeSuggestOnly:
		return "Prepared for you to apply"
	case OutcomeObserveOnly:
		return "Watch only"
	case OutcomeRefused:
		return "Not allowed"
	}
	return string(o)
}

// Decision is the router's answer.
type Decision struct {
	Action    Action     `json:"action"`
	Env       assets.Env `json:"env"`
	Requested Level      `json:"requested"`
	ActionMax Level      `json:"action_max"`
	EnvMax    Level      `json:"env_max"`
	Effective Level      `json:"effective"`
	Outcome   Outcome    `json:"outcome"`
	Gates     []Gate     `json:"gates,omitempty"`
	Reasons   []string   `json:"reasons"`
}

// Summary is one customer-facing line.
func (d Decision) Summary() string {
	s := fmt.Sprintf("%s: %s (automation level %s, most allowed here %s)", d.Action, d.Outcome.Label(), d.Effective.Label(), minLevel(d.ActionMax, d.EnvMax).Label())
	if len(d.Gates) > 0 {
		var g []string
		for _, x := range d.Gates {
			g = append(g, x.Label())
		}
		s += ". Needs a person: " + strings.Join(g, "; ")
	}
	return s
}

// Route decides what Kestiro may do for a request under cfg. It is a pure
// function. The result never exceeds the action's or the environment's
// maximum under any configuration (AUT-001), and the six gates always
// apply (AUT-005).
func Route(r Request, cfg Config) Decision {
	spec, known := Spec(r.Action)
	env := NormalizeEnv(r.Env)
	d := Decision{Action: r.Action, Env: env, ActionMax: spec.Max, EnvMax: EnvMax(env, cfg.ProductionRaise)}
	if !known {
		d.Reasons = append(d.Reasons, "This action is not known to this version of Kestiro, so it is suggest only.")
	}
	requested := spec.Default
	if r.Level != nil && r.Level.Valid() {
		requested = *r.Level
	}
	if l, ok := cfg.Levels[r.Action]; ok && l.Valid() && l < requested {
		requested = l
		d.Reasons = append(d.Reasons, "Your settings lower this action to "+l.Label()+".")
	}
	d.Requested = requested
	eff := minLevel(requested, spec.Max, d.EnvMax)
	if eff < requested {
		d.Reasons = append(d.Reasons, fmt.Sprintf("The most allowed here is %s.", minLevel(spec.Max, d.EnvMax).Label()))
	}
	if r.CriticalSystem && eff > AskFirst {
		eff = AskFirst
		d.Reasons = append(d.Reasons, "The target is a critical system, so changes need approval.")
	}
	thr := DefaultConfidenceThreshold
	if cfg.ConfidenceThreshold > thr && cfg.ConfidenceThreshold <= 1 {
		thr = cfg.ConfidenceThreshold
	}
	if r.HasConfidence && r.Confidence < thr && eff >= AskFirst && !spec.ReadOnly {
		eff = Suggest
		d.Reasons = append(d.Reasons, fmt.Sprintf("Confidence %.2f is below %.2f, so Kestiro only suggests.", r.Confidence, thr))
	}
	d.Effective = eff

	// Outcome from the level.
	switch {
	case spec.ReadOnly:
		d.Outcome = OutcomeExecute
	case eff >= ActAndTell:
		d.Outcome = OutcomeExecuteNotify
		if eff == FullyAutomatic {
			d.Outcome = OutcomeExecute
		}
	case eff == AskFirst:
		d.Outcome = OutcomeNeedsApproval
	case eff == Suggest:
		d.Outcome = OutcomeSuggestOnly
	default:
		d.Outcome = OutcomeObserveOnly
	}

	// The six human gates. Notes are deliberately not consulted.
	d.Gates = gates(r, spec, cfg)
	for _, g := range d.Gates {
		switch g {
		case GateUnverified:
			d.Outcome = OutcomeRefused
			d.Reasons = append(d.Reasons, "The target is not a verified system in your asset list, so Kestiro will not act on it.")
		case GateThirdParty:
			if d.Outcome != OutcomeRefused && d.Outcome != OutcomeObserveOnly {
				d.Outcome = OutcomeSuggestOnly
			}
			d.Reasons = append(d.Reasons, "Kestiro drafts it; a person must send it.")
		default:
			if d.Outcome.Runs() {
				d.Outcome = OutcomeNeedsApproval
			}
			d.Reasons = append(d.Reasons, g.Label()+" always needs a person.")
		}
	}
	if d.Outcome.Runs() && len(d.Reasons) == 0 {
		d.Reasons = append(d.Reasons, Level(eff).Explain())
	}
	return d
}

func gates(r Request, spec ActionSpec, cfg Config) []Gate {
	var out []Gate
	if r.SendsToThirdParty || r.Action == ActDisclosure {
		out = append(out, GateThirdParty)
	}
	if r.MovesMoney {
		perTx := clamp64(cfg.AutoPaymentPerTxMinor, HardMaxAutoPaymentPerTxMinor)
		perDay := clamp64(cfg.AutoPaymentPerDayMinor, HardMaxAutoPaymentPerDayMinor)
		if r.AmountMinor <= 0 || r.AmountMinor > perTx || r.MovedTodayMinor+r.AmountMinor > perDay {
			out = append(out, GateMoney)
		}
	}
	if r.Action == ActRecovery || r.RecoveryRows > 0 || r.RecoveryTouchesMoney || r.RecoveryTouchesPII {
		rows := cfg.RecoveryRowLimit
		if rows < 0 {
			rows = 0
		}
		if rows > HardMaxRecoveryRows {
			rows = HardMaxRecoveryRows
		}
		if r.RecoveryTouchesMoney || r.RecoveryTouchesPII || r.RecoveryRows > rows || r.RecoveryRows <= 0 {
			out = append(out, GateRecovery)
		}
	}
	if r.DisablesControl {
		out = append(out, GateSafetyControl)
	}
	if spec.TargetsAsset && !r.AssetVerified {
		out = append(out, GateUnverified)
	}
	if r.RaisesLevel || r.LoosensPolicy || r.WidensScope {
		out = append(out, GateWidening)
	}
	return out
}

// Recorder appends autonomous decisions to the hash-chained session log
// (recorder.Recorder satisfies it through RecordFunc).
type Recorder interface {
	RecordDecision(ctx context.Context, sessionID string, d Decision, r Request) error
}

// ErrNoRecorder is returned by a Router that has no Recorder.
var ErrNoRecorder = errors.New("automation decisions need a recorder")

// Router routes requests and records every decision (AUT-010).
type Router struct {
	Config    Config
	Recorder  Recorder
	SessionID string
}

// Route decides and records. A decision that cannot be recorded is
// returned as refused: an unrecorded autonomous action never runs.
func (rt *Router) Route(ctx context.Context, r Request) (Decision, error) {
	d := Route(r, rt.Config)
	if rt.Recorder == nil {
		// Without a recorder the decision cannot be recorded, so it must
		// not run on its own (AUT-010). Use the Route function for a
		// what-if answer that is never acted on.
		d.Outcome = OutcomeRefused
		d.Reasons = append(d.Reasons, "The decision could not be recorded, so Kestiro will not act.")
		return d, ErrNoRecorder
	}
	if err := rt.Recorder.RecordDecision(ctx, rt.SessionID, d, r); err != nil {
		d.Outcome = OutcomeRefused
		d.Reasons = append(d.Reasons, "The decision could not be recorded, so Kestiro will not act.")
		return d, fmt.Errorf("record decision: %w", err)
	}
	return d, nil
}
