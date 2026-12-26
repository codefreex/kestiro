// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// Problem is an RFC 9457 problem document: core.Problem plus request_id and
// errors (docs/api/local-api.md section 3). It lives here until core.Problem
// gains the two fields.
type Problem struct {
	Type      string `json:"type,omitempty"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Detail    string `json:"detail,omitempty"`
	Instance  string `json:"instance,omitempty"`
	Code      string `json:"code,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	// ApprovalID is the request a person confirms on their device before
	// they try again (code device_confirmation).
	ApprovalID string       `json:"approval_id,omitempty"`
	Errors     []FieldError `json:"errors,omitempty"`
}

// FieldError is one field problem in a 422.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (p *Problem) Error() string { return fmt.Sprintf("%d %s: %s", p.Status, p.Title, p.Detail) }

// Titles per code. Titles and details are shown to people as they are, so
// they use plain customer words (gap analysis section 7).
var codeTitle = map[string]string{
	"bad_request":            "That request could not be read",
	"unauthorized":           "Open the link from kestiro ui",
	"budget_exceeded":        "This would go over the model budget",
	"forbidden":              "You do not have permission to do this",
	"device_confirmation":    "Confirm this on your device",
	"missing_request_header": "This request is missing a required header",
	"not_found":              "Not found",
	"method_not_allowed":     "That action is not supported here",
	"conflict":               "This changed since you last looked",
	"version_mismatch":       "A newer version was saved",
	"already_decided":        "This request was already answered",
	"expired":                "This request expired and was denied",
	"plan_changed":           "The data changed since the preview",
	"policy_not_signed":      "The policy is not signed",
	"invalid":                "Some values need attention",
	"above_maximum":          "That is above the maximum allowed",
	"reason_required":        "A reason is needed",
	"rate_limited":           "Too many requests",
	"engine_unavailable":     "This is not available on this machine",
	"gone":                   "This can no longer be undone",
	"internal":               "Something went wrong",
}

// statusOf maps a code to its HTTP status.
var codeStatus = map[string]int{
	"bad_request":            400,
	"unauthorized":           401,
	"budget_exceeded":        402,
	"forbidden":              403,
	"device_confirmation":    403,
	"missing_request_header": 403,
	"not_found":              404,
	"method_not_allowed":     405,
	"conflict":               409,
	"version_mismatch":       409,
	"already_decided":        409,
	"expired":                409,
	"plan_changed":           409,
	"policy_not_signed":      409,
	"gone":                   410,
	"invalid":                422,
	"above_maximum":          422,
	"reason_required":        422,
	"rate_limited":           429,
	"engine_unavailable":     503,
	"internal":               500,
}

// problemf builds a problem for a code with a detail.
func problemf(code, format string, a ...any) *Problem {
	st, ok := codeStatus[code]
	if !ok {
		st = 500
	}
	p := &Problem{Type: "https://kestiro.io/problems/" + code, Title: codeTitle[code], Status: st, Code: code}
	if format != "" {
		p.Detail = fmt.Sprintf(format, a...)
	}
	return p
}

// invalidField is a 422 for one field.
func invalidField(field, msg string) *Problem {
	p := problemf("invalid", "%s", msg)
	p.Errors = []FieldError{{Field: field, Message: msg}}
	return p
}

// writeProblem writes p with the request id.
func writeProblem(w http.ResponseWriter, r *http.Request, p *Problem) {
	cp := *p
	if cp.RequestID == "" {
		cp.RequestID = requestID(r)
	}
	if cp.Title == "" {
		cp.Title = codeTitle["internal"]
	}
	if cp.Status == 0 {
		cp.Status = 500
	}
	h := w.Header()
	h.Set("Content-Type", "application/problem+json")
	h.Set("Cache-Control", "no-store")
	if cp.Status == http.StatusTooManyRequests && h.Get("Retry-After") == "" {
		h.Set("Retry-After", "5")
	}
	w.WriteHeader(cp.Status)
	_ = json.NewEncoder(w).Encode(cp)
}

// toProblem maps an engine error to a problem. Engine messages are written
// for customers, so they pass through as the detail; anything unknown is a
// 500 whose detail never carries internals.
func (s *Server) toProblem(r *http.Request, err error) *Problem {
	var p *Problem
	if errors.As(err, &p) {
		return p
	}
	var fe *findings.Error
	if errors.As(err, &fe) {
		switch fe.Kind {
		case findings.KindNotFound:
			return problemf("not_found", "%s", fe.Msg)
		case findings.KindRefused:
			return problemf("conflict", "%s", fe.Msg)
		default:
			return problemf("invalid", "%s", fe.Msg)
		}
	}
	var ee *core.ExitError
	if errors.As(err, &ee) {
		switch ee.Code {
		case core.ExitRefused:
			return problemf("conflict", "%s", plainJobError(ee.Err))
		case core.ExitUsage:
			return problemf("invalid", "%s", plainJobError(ee.Err))
		}
	}
	var be *budget.ExceededError
	if errors.As(err, &be) {
		return problemf("budget_exceeded", "%s", be.Error())
	}
	var need *approvals.NeedsDevice
	if errors.As(err, &need) {
		p := problemf("device_confirmation", "This needs your fingerprint, face, PIN or passphrase, so that no program can do it for you.")
		p.ApprovalID = need.Request.ID
		return p
	}
	switch {
	case errors.Is(err, approvals.ErrStepUp):
		p := problemf("device_confirmation", "%s", sentence(err.Error()))
		p.ApprovalID = r.PathValue("approval_id")
		return p
	case errors.Is(err, approvals.ErrDigestMismatch), errors.Is(err, approvals.ErrNotApproved), errors.Is(err, approvals.ErrConsumed), errors.Is(err, approvals.ErrLapsed):
		return problemf("conflict", "%s", sentence(err.Error()))
	case errors.Is(err, context.Canceled):
		return problemf("conflict", "The request was canceled.")
	case errors.Is(err, approvals.ErrNotFound), errors.Is(err, recorder.ErrNotFound),
		errors.Is(err, assets.ErrNotFound), errors.Is(err, os.ErrNotExist):
		return problemf("not_found", "%s", plainNotFound(err))
	case errors.Is(err, approvals.ErrAlreadyDecided):
		return problemf("already_decided", "%s", approvals.ErrAlreadyDecided.Error())
	case errors.Is(err, approvals.ErrExpired):
		return problemf("expired", "%s", approvals.ErrExpired.Error())
	case errors.Is(err, approvals.ErrSelfApproval), errors.Is(err, approvals.ErrNotApprover):
		return problemf("forbidden", "%s", err.Error())
	case errors.Is(err, killswitch.ErrNeedReason):
		p := problemf("reason_required", "%s", killswitch.ErrNeedReason.Error())
		p.Errors = []FieldError{{Field: "reason", Message: "Give a reason of at least 4 characters."}}
		return p
	case errors.Is(err, killswitch.ErrNoTarget), errors.Is(err, killswitch.ErrUnknownScope):
		return invalidField("target", err.Error())
	}
	s.logf("request %s failed: %v", requestID(r), err)
	return problemf("internal", "Kestiro could not finish this request. The request id helps when reporting it.")
}

// sentence makes an error text a sentence.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.TrimSuffix(strings.ToUpper(s[:1])+s[1:], ".") + "."
}

func plainNotFound(err error) string {
	switch {
	case errors.Is(err, approvals.ErrNotFound):
		return "There is no such approval request."
	case errors.Is(err, recorder.ErrNotFound):
		return "There is no such agent session."
	case errors.Is(err, assets.ErrNotFound):
		return "There is no such asset."
	}
	return "Nothing was found with that id."
}

// fail writes the problem for err.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	writeProblem(w, r, s.toProblem(r, err))
}
