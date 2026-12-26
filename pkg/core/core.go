// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package core holds the types shared by every Kestiro engine, the CLI, the
// local API and the Cloud server.
package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Version information, set at build time with -ldflags.
var (
	Version   = "0.1.0-dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// Banner is printed on interactive start.
func Banner() string {
	return fmt.Sprintf("Kestiro v%s — Find it first. Fix it fast. Undo the damage.", Version)
}

// Severity of a finding.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// Rank orders severities: critical=4 ... info=0. Unknown is -1.
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	case SevInfo:
		return 0
	}
	return -1
}

// ParseSeverity accepts any case.
func ParseSeverity(s string) (Severity, error) {
	switch Severity(lower(s)) {
	case SevCritical, SevHigh, SevMedium, SevLow, SevInfo:
		return Severity(lower(s)), nil
	}
	return "", fmt.Errorf("unknown severity %q (use critical, high, medium, low or info)", s)
}

// ProofLabel says how sure Kestiro is. "verified" requires a reproduced proof
// in a signed evidence bundle (non-negotiable 1).
type ProofLabel string

const (
	LabelVerified ProofLabel = "verified"
	LabelLikely   ProofLabel = "likely"
	LabelLead     ProofLabel = "lead"
)

// FindingStatus is the lifecycle state of a finding.
type FindingStatus string

const (
	StatusOpen     FindingStatus = "open"
	StatusFixing   FindingStatus = "fixing"
	StatusFixed    FindingStatus = "fixed"
	StatusAccepted FindingStatus = "accepted"
	// StatusNotReproduced replaces "false positive" in all product wording.
	StatusNotReproduced FindingStatus = "not_reproduced"
)

// Location points at code.
type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}

// Finding is one security issue.
type Finding struct {
	ID          string        `json:"id"`  // stable, e.g. "EP-12"
	Seq         int64         `json:"seq"` // the 12 in EP-12
	ProjectID   string        `json:"project_id"`
	Fingerprint string        `json:"fingerprint"`
	Kind        string        `json:"kind"` // code, secrets, deps, config, ci, ai, mcp
	RuleID      string        `json:"rule_id"`
	CWE         string        `json:"cwe,omitempty"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Severity    Severity      `json:"severity"`
	Label       ProofLabel    `json:"label"`
	Status      FindingStatus `json:"status"`
	Confidence  float64       `json:"confidence"`
	Location    Location      `json:"location"`
	Remediation string        `json:"remediation,omitempty"`
	References  []string      `json:"references,omitempty"`
	EvidenceRef string        `json:"evidence_ref,omitempty"`
	FirstSeen   time.Time     `json:"first_seen"`
	LastSeen    time.Time     `json:"last_seen"`
}

// NewID returns a random hex id with a prefix, e.g. "ses_9f2c...".
func NewID(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// Exit codes (04-cli-spec section 7).
const (
	ExitOK       = 0
	ExitFindings = 1
	ExitUsage    = 2
	ExitRefused  = 3
	ExitPartial  = 4
	ExitInternal = 5
)

// ExitError carries an exit code through cobra.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

// Refused builds a safety refusal (exit code 3).
func Refused(format string, a ...any) error {
	return &ExitError{Code: ExitRefused, Err: fmt.Errorf(format, a...)}
}

// Usage builds a usage error (exit code 2).
func Usage(format string, a ...any) error {
	return &ExitError{Code: ExitUsage, Err: fmt.Errorf(format, a...)}
}

// CodeOf returns the exit code for an error.
func CodeOf(err error) int {
	if err == nil {
		return ExitOK
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	return ExitInternal
}

// Problem is an RFC 9457 problem document used by every HTTP API.
type Problem struct {
	Type     string `json:"type,omitempty"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
	Code     string `json:"code,omitempty"` // machine code, e.g. "plan_limit_reached"
}

func (p *Problem) Error() string { return fmt.Sprintf("%d %s: %s", p.Status, p.Title, p.Detail) }

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
