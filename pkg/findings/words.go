// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// IDPrefix is the customer-facing finding ID prefix (gap analysis §7: KST-12).
const IDPrefix = "KST-"

// DisplayID renders a per-project sequence number as KST-<n>.
func DisplayID(seq int64) string { return IDPrefix + strconv.FormatInt(seq, 10) }

// ParseRef reads a finding reference typed by a user: "KST-12", "kst-12",
// "#12", "12", an internal uid ("fnd_...") or the reference that means the same
// finding on every computer ("kst_..."). It returns the sequence number, or
// the uid or shared reference.
func ParseRef(ref string) (seq int64, uid string, err error) {
	r := strings.TrimSpace(ref)
	if strings.HasPrefix(r, "fnd_") {
		return 0, r, nil
	}
	if k := strings.ToLower(r); sharedRef.MatchString(k) {
		return 0, k, nil
	}
	up := strings.ToUpper(r)
	up = strings.TrimPrefix(up, IDPrefix)
	up = strings.TrimPrefix(up, "#")
	n, perr := strconv.ParseInt(up, 10, 64)
	if perr != nil || n <= 0 {
		return 0, "", invalid("%q is not a finding ID; use the form KST-12", ref)
	}
	return n, "", nil
}

// LabelText is the customer word for a proof label (gap analysis §7).
func LabelText(l core.ProofLabel) string {
	switch l {
	case core.LabelVerified:
		return "Confirmed (proof attached)"
	case core.LabelLikely:
		return "Likely"
	case core.LabelLead:
		return "Unconfirmed"
	}
	return string(l)
}

// LabelShort is the compact customer word for tables.
func LabelShort(l core.ProofLabel) string {
	switch l {
	case core.LabelVerified:
		return "Confirmed"
	case core.LabelLikely:
		return "Likely"
	case core.LabelLead:
		return "Unconfirmed"
	}
	return string(l)
}

// StatusText is the customer word for a status.
func StatusText(s core.FindingStatus) string {
	switch s {
	case core.StatusOpen:
		return "Open"
	case core.StatusFixing:
		return "Being fixed"
	case core.StatusFixed:
		return "Fixed"
	case core.StatusAccepted:
		return "Risk accepted"
	case core.StatusNotReproduced:
		return "Not reproduced"
	}
	return string(s)
}

// SeverityText pairs severity with a shape so it never relies on color
// alone (07 §3.1: Critical ▲, High ▲, Medium ■, Low ▼).
func SeverityText(s core.Severity) string {
	switch s {
	case core.SevCritical:
		return "▲ Critical"
	case core.SevHigh:
		return "▲ High"
	case core.SevMedium:
		return "■ Medium"
	case core.SevLow:
		return "▼ Low"
	case core.SevInfo:
		return "● Info"
	}
	return string(s)
}

// SeverityWord is the severity in sentence case without a shape.
func SeverityWord(s core.Severity) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(string(s[:1])) + string(s[1:])
}

// ParseStatus accepts the stored code or the customer wording, any case.
func ParseStatus(s string) (core.FindingStatus, error) {
	k := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(s)))
	switch k {
	case "open", "reopen", "reopened":
		return core.StatusOpen, nil
	case "fixing", "in_progress":
		return core.StatusFixing, nil
	case "fixed", "resolved":
		return core.StatusFixed, nil
	case "accepted", "accepted_risk", "accept":
		return core.StatusAccepted, nil
	case "not_reproduced", "dismissed", "false_positive":
		return core.StatusNotReproduced, nil
	}
	return "", invalid("unknown status %q (use open, fixing, fixed, accepted or not-reproduced)", s)
}

// ParseLabel accepts the stored code or the customer wording.
func ParseLabel(s string) (core.ProofLabel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "verified", "confirmed":
		return core.LabelVerified, nil
	case "likely":
		return core.LabelLikely, nil
	case "lead", "unconfirmed":
		return core.LabelLead, nil
	}
	return "", invalid("unknown proof label %q (use confirmed, likely or unconfirmed)", s)
}

// ActiveStatus reports whether a status counts as still to be dealt with.
func ActiveStatus(s core.FindingStatus) bool {
	return s == core.StatusOpen || s == core.StatusFixing
}

// ErrorKind classifies store errors so callers can map them to exit codes or
// HTTP statuses.
type ErrorKind int

const (
	// KindInvalid: the request is malformed or breaks a field rule (exit 2, HTTP 400).
	KindInvalid ErrorKind = iota + 1
	// KindNotFound: no such project, scan or finding (exit 2, HTTP 404).
	KindNotFound
	// KindRefused: a safety rule refused the change, e.g. marking a finding
	// confirmed without a valid signed proof (exit 3, HTTP 409).
	KindRefused
)

// Error is a user-facing store error. Msg is written for customers.
type Error struct {
	Kind ErrorKind
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func invalid(format string, a ...any) error {
	return &Error{Kind: KindInvalid, Msg: fmt.Sprintf(format, a...)}
}

func notFound(format string, a ...any) error {
	return &Error{Kind: KindNotFound, Msg: fmt.Sprintf(format, a...)}
}

func refused(format string, a ...any) error {
	return &Error{Kind: KindRefused, Msg: fmt.Sprintf(format, a...)}
}
