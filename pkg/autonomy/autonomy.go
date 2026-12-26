// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package autonomy decides how far Kestiro may act on its own (16, AUT-001,
// AUT-005, AUT-010; gap analysis GAP-072 and GAP-073).
//
// Every action has an automation level from 0 (watch only) to 4 (fully
// automatic). The level a job may use is the smallest of:
//
//	the action's maximum (16 §1.1),
//	the environment's maximum (lab 4, staging 3, production 2; an
//	environment nobody declared is production),
//	the level a policy asks for (policy can only lower it),
//	the critical-system rule (at most "Ask first"),
//	the confidence rule (below the threshold, at most "Suggest").
//
// Production can be raised above "Ask first" only by an Owner, with a
// reason, and never above "Act and tell me".
//
// On top of the level, six human gates (16 §6) always hold. They are code,
// not configuration: no setting, policy, prompt or text found in scanned
// content can switch them off. Thresholds the gates use have hard maximums
// that configuration cannot exceed.
package autonomy

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/assets"
)

// Level is an automation level.
type Level int

const (
	WatchOnly      Level = 0 // read only, no change to any system
	Suggest        Level = 1 // produce something a person applies
	AskFirst       Level = 2 // prepare, then wait for approval
	ActAndTell     Level = 3 // act inside policy, notify afterwards
	FullyAutomatic Level = 4 // choose goals within a standing charter
)

// Levels lists every level in order.
var Levels = []Level{WatchOnly, Suggest, AskFirst, ActAndTell, FullyAutomatic}

// Label is the customer-facing name (gap analysis §7).
func (l Level) Label() string {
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
	return "Unknown"
}

// Explain is the one-line explanation shown with the label.
func (l Level) Explain() string {
	switch l {
	case WatchOnly:
		return "Kestiro looks but changes nothing."
	case Suggest:
		return "Kestiro prepares a change for you to apply."
	case AskFirst:
		return "Kestiro prepares the change and waits for your approval."
	case ActAndTell:
		return "Kestiro makes reversible changes and tells you afterwards."
	case FullyAutomatic:
		return "Kestiro picks and runs its own tasks within your rules."
	}
	return ""
}

// Code is the short code for advanced views ("L2").
func (l Level) Code() string { return "L" + strconv.Itoa(int(l)) }

// slug is the label as an identifier ("ask-first"); records use it so the
// short codes never reach people.
func (l Level) slug() string {
	return strings.ReplaceAll(strings.ToLower(l.Label()), " ", "-")
}

// Valid reports whether l is 0 to 4.
func (l Level) Valid() bool { return l >= WatchOnly && l <= FullyAutomatic }

// ParseLevel accepts 0-4, L0-L4 or a label.
func ParseLevel(s string) (Level, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	t = strings.TrimPrefix(t, "l")
	if n, err := strconv.Atoi(t); err == nil && Level(n).Valid() {
		return Level(n), nil
	}
	for _, l := range Levels {
		if strings.EqualFold(strings.TrimSpace(s), l.Label()) {
			return l, nil
		}
	}
	return 0, fmt.Errorf("unknown automation level %q (use watch only, suggest, ask first, act and tell me or fully automatic)", s)
}

func minLevel(ls ...Level) Level {
	m := FullyAutomatic
	for _, l := range ls {
		if l < m {
			m = l
		}
	}
	if m < WatchOnly {
		return WatchOnly
	}
	return m
}

// Action is a kind of thing Kestiro can do.
type Action string

const (
	ActScan              Action = "scan"
	ActVerify            Action = "verify"
	ActPentestLab        Action = "pentest_lab"
	ActPentestProduction Action = "pentest_production"
	ActOpenFixPR         Action = "open_fix_pr"
	ActMergeFix          Action = "merge_fix"
	ActDeploy            Action = "deploy"
	ActEdgeBlock         Action = "edge_block"
	ActGuardBlock        Action = "guard_block"
	ActKillSwitchAuto    Action = "kill_switch_auto"
	ActRecovery          Action = "recovery"
	ActDisclosure        Action = "disclosure"
	// ActConnectorWrite changes something in a service the person connected
	// (a comment, an issue, a chat message). Reads through a connector use
	// ActScan.
	ActConnectorWrite Action = "connector_write"
)

// ActionSpec is an action's default and maximum level (16 §1.1).
type ActionSpec struct {
	Label   string
	Default Level
	Max     Level
	// ReadOnly actions change nothing outside Kestiro's sandbox.
	ReadOnly bool
	// TargetsAsset actions touch a live system that must be registered and
	// verified.
	TargetsAsset bool
}

var actions = map[Action]ActionSpec{
	ActScan:              {"Scan code and build inventories", FullyAutomatic, FullyAutomatic, true, false},
	ActVerify:            {"Reproduce a finding safely, away from your system", FullyAutomatic, FullyAutomatic, true, false},
	ActPentestLab:        {"Test a registered lab system", ActAndTell, FullyAutomatic, false, true},
	ActPentestProduction: {"Run safe checks on a registered production system", AskFirst, ActAndTell, false, true},
	ActOpenFixPR:         {"Open a fix pull request on a new branch", ActAndTell, FullyAutomatic, false, false},
	ActMergeFix:          {"Merge a fix", AskFirst, ActAndTell, false, false},
	ActDeploy:            {"Deploy or roll back", AskFirst, ActAndTell, false, true},
	ActEdgeBlock:         {"Add a temporary block rule at the edge", ActAndTell, FullyAutomatic, false, true},
	ActGuardBlock:        {"Block or hold an agent's action", ActAndTell, FullyAutomatic, false, false},
	ActKillSwitchAuto:    {"Stop an agent automatically", ActAndTell, ActAndTell, false, false},
	ActRecovery:          {"Recover data an agent changed", AskFirst, AskFirst, false, true},
	ActDisclosure:        {"Send a report to an outside party", Suggest, Suggest, false, false},
	ActConnectorWrite:    {"Change something in a connected service (comment, issue, message)", AskFirst, ActAndTell, false, false},
}

// unknownAction applies to actions this build does not know: suggest only.
var unknownAction = ActionSpec{Label: "Unknown action", Default: Suggest, Max: Suggest}

// Spec returns an action's spec.
func Spec(a Action) (ActionSpec, bool) {
	s, ok := actions[a]
	if !ok {
		return unknownAction, false
	}
	return s, true
}

// Actions lists the known actions.
func Actions() []Action {
	out := make([]Action, 0, len(actions))
	for a := range actions {
		out = append(out, a)
	}
	return out
}

// Environment maximums (16 §5).
const (
	LabMax        = FullyAutomatic
	StagingMax    = ActAndTell
	ProductionMax = AskFirst
	// ProductionRaisedMax is the most an Owner can raise production to.
	ProductionRaisedMax = ActAndTell
)

// NormalizeEnv returns the environment class; anything not declared as lab
// or staging is production (the safest default).
func NormalizeEnv(s string) assets.Env {
	e, err := assets.ParseEnv(s)
	if err != nil {
		return assets.EnvProduction
	}
	return e
}

// Raise lifts the production maximum above "Ask first".
type Raise struct {
	To     Level  `json:"to"`
	By     string `json:"by"`
	Role   string `json:"role"`
	Reason string `json:"reason"`
}

// Errors for raises and configuration.
var (
	ErrRaiseNotOwner   = errors.New("only an Owner can raise the most Kestiro may do in production")
	ErrRaiseNoReason   = errors.New("raising the production maximum needs a reason")
	ErrRaiseTooHigh    = errors.New("production can be raised to \"Act and tell me\" at most")
	ErrAboveHardMax    = errors.New("setting is above the hard maximum")
	ErrNegativeSetting = errors.New("setting must not be negative")
)

// Check validates a raise.
func (r Raise) Check() error {
	switch {
	case !strings.EqualFold(strings.TrimSpace(r.Role), "owner") || strings.TrimSpace(r.By) == "":
		return ErrRaiseNotOwner
	case len(strings.TrimSpace(r.Reason)) < 4:
		return ErrRaiseNoReason
	case r.To > ProductionRaisedMax:
		return ErrRaiseTooHigh
	}
	return nil
}

// EnvMax returns the most an environment allows, applying a valid raise to
// production. An invalid raise is ignored.
func EnvMax(env assets.Env, raise *Raise) Level {
	switch env {
	case assets.EnvLab:
		return LabMax
	case assets.EnvStaging:
		return StagingMax
	}
	if raise != nil && raise.Check() == nil && raise.To > ProductionMax {
		return raise.To
	}
	return ProductionMax
}
