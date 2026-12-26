// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package rotate replaces a leaked credential through its provider's API,
// updates the places that use it, revokes the old one and confirms the old
// one no longer works (FIX-017).
//
// Rules that hold for every rotation:
//   - A person approves every rotation. There is no automatic mode; the
//     engine refuses to run without an approval function.
//   - --dry-run makes no network call and changes nothing.
//   - Nothing is revoked until the replacement works and every place that
//     uses the credential has been updated, so the app keeps working.
//   - The old credential is checked until the provider rejects it. A
//     rotation is only reported as done when that check succeeds.
//   - Secret values never appear in plans, reports, errors or logs; only a
//     masked form (first characters and the last four) is shown.
package rotate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Credential is one secret.
type Credential struct {
	// Provider is the adapter name: github, aws, stripe, slack and so on.
	Provider string `json:"provider"`
	// Kind is the credential type in plain words ("fine-grained token").
	Kind string `json:"kind"`
	// ID is the public part when there is one (an AWS access key ID).
	ID string `json:"id,omitempty"`
	// Value is the secret itself. It is never serialised.
	Value string `json:"-"`
	// Owner is who the credential belongs to at the provider when known
	// (an IAM user name). Not secret.
	Owner string `json:"owner,omitempty"`
}

// Masked shows enough to recognise the credential without revealing it.
func (c Credential) Masked() string {
	if c.ID != "" {
		return c.ID
	}
	return Mask(c.Value)
}

// Mask keeps only the prefix that says what kind of key it is. No character
// of the secret itself is shown or stored (ENT-009).
func Mask(v string) string {
	if v == "" {
		return ""
	}
	pre := 4
	if i := strings.IndexAny(v, "_-"); i >= 0 && i < 12 {
		pre = i + 1
		// Keep a second segment for prefixes like sk_live_ and github_pat_.
		if j := strings.IndexAny(v[i+1:], "_-"); j >= 0 && j < 8 {
			pre = i + 1 + j + 1
		}
	}
	if len(v) <= pre+4 {
		return strings.Repeat("*", len(v))
	}
	return v[:pre] + "..."
}

// Status is the result of a live check.
type Status struct {
	Live bool `json:"live"`
	// Account names who the credential belongs to (a login, an ARN, a
	// workspace), never a secret.
	Account string `json:"account,omitempty"`
	// Detail is the provider's answer in plain words.
	Detail     string `json:"detail,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

// Provider is one credential provider.
type Provider interface {
	// Name is the adapter name (github, aws, stripe, slack).
	Name() string
	// Label is the credential type in plain words.
	Label() string
	// Check asks the provider whether the credential works. It changes
	// nothing. An error means the check could not be made.
	Check(ctx context.Context, c Credential) (Status, error)
	// CanCreate reports whether the replacement can be made through the API.
	CanCreate() bool
	// Create makes the replacement for old. Only called when CanCreate.
	Create(ctx context.Context, old Credential) (Credential, error)
	// CreateHelp tells a person how to make the replacement by hand.
	CreateHelp(old Credential) string
	// Revoke disables old. ErrManualRevoke means a person must do it; the
	// engine then waits until old stops working.
	Revoke(ctx context.Context, old Credential) error
	// RevokeHelp tells a person how to revoke by hand.
	RevokeHelp(old Credential) string
	// Undo removes a replacement that was created but not put into use.
	Undo(ctx context.Context, created Credential) error
}

// ErrManualRevoke means the provider has no API to revoke this credential.
var ErrManualRevoke = errors.New("this credential can only be revoked by a person in the provider's dashboard")

// Endpoints overrides provider API addresses (tests, GitHub Enterprise).
type Endpoints struct {
	GitHub string // default https://api.github.com
	AWSIAM string // default https://iam.amazonaws.com
	AWSSTS string // default https://sts.amazonaws.com
	Stripe string // default https://api.stripe.com
	Slack  string // default https://slack.com/api
	// API holds the address of any other service by its adapter name: a
	// GitLab server of your own ("gitlab"), or a test server.
	API map[string]string
}

// Options configure provider adapters.
type Options struct {
	Endpoints  Endpoints
	HTTPClient *http.Client
	Now        func() time.Time
	// AWSActor, when set, makes the IAM calls instead of the leaked key
	// itself (an administrator key). Its value is never logged.
	AWSActor *Credential
	// Admin holds administrator keys by adapter name, for services where
	// only an administrator can make keys or switch them off (openai, with
	// the project id in Owner; anthropic). Never logged.
	Admin map[string]*Credential
	// AllowHost says which database servers may be contacted besides this
	// computer. The address in a repository alone is never enough.
	AllowHost func(host string) bool
}

func (o Options) client() *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// Detect names the provider and kind for a secret value. ok is false when
// no adapter supports it.
func Detect(value string) (provider, kind string, ok bool) {
	v := strings.TrimSpace(value)
	switch {
	case strings.HasPrefix(v, "github_pat_"):
		return "github", "GitHub fine-grained token", true
	case strings.HasPrefix(v, "ghp_"):
		return "github", "GitHub personal access token (classic)", true
	case strings.HasPrefix(v, "gho_"):
		return "github", "GitHub OAuth token", true
	case strings.HasPrefix(v, "ghu_"):
		return "github", "GitHub app user token", true
	case strings.HasPrefix(v, "ghs_"), strings.HasPrefix(v, "ghr_"):
		return "github", "GitHub app token", true
	case strings.HasPrefix(v, "AKIA"):
		return "aws", "AWS access key", true
	case strings.HasPrefix(v, "rk_live_"), strings.HasPrefix(v, "rk_test_"):
		return "stripe", "Stripe restricted key", true
	case strings.HasPrefix(v, "sk_live_"), strings.HasPrefix(v, "sk_test_"):
		return "stripe", "Stripe secret key", true
	case strings.HasPrefix(v, "xoxb-"):
		return "slack", "Slack bot token", true
	case strings.HasPrefix(v, "xoxp-"):
		return "slack", "Slack user token", true
	case strings.HasPrefix(v, "xoxe.") || strings.HasPrefix(v, "xoxe-"):
		return "slack", "Slack rotating token", true
	case strings.HasPrefix(v, "xoxa-"), strings.HasPrefix(v, "xoxr-"):
		return "slack", "Slack token", true
	}
	if a, ok := detectToken(v); ok {
		return a.name, a.kind, true
	}
	if _, ok := parseGCPKey(v); ok {
		return "gcp", "Google Cloud service account key", true
	}
	if c, ok := DatabaseCredential(v); ok && dbURLRe.MatchString(v) {
		return c.Provider, c.Kind, true
	}
	return "", "", false
}

// Complete fills in the parts of a credential that its value holds: the key
// id and owner of a service account file, the user of a database address.
func (c *Credential) Complete() {
	switch c.Provider {
	case "gcp":
		if k, ok := parseGCPKey(c.Value); ok {
			c.ID, c.Owner = k.KeyID, k.Email
		}
	case "database":
		if d, ok := DatabaseCredential(c.Value); ok {
			c.ID, c.Kind = d.ID, d.Kind
		}
	}
}

var (
	guidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	twilioSID  = regexp.MustCompile(`^AC[0-9a-f]{32}$`)
	sidInText  = regexp.MustCompile(`\bAC[0-9a-f]{32}\b`)
	twilioTok  = regexp.MustCompile(`(?i:twilio\w*(?:auth)?_?token|auth_?token)["']?\s*[:=]\s*["']?([0-9a-f]{32})\b`)
	azSecretRe = regexp.MustCompile(`[A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.\-]{31,34}`)
	azClientRe = regexp.MustCompile(`(?i:client_?id|app(?:lication)?_?id)["']?\s*[:=]\s*["']?([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})`)
	azTenantRe = regexp.MustCompile(`(?i:tenant_?(?:id)?|directory_?id)["']?\s*[:=]\s*["']?([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})`)
)

// FindIn looks for a credential Kestiro can work with at lines first to last
// (from 1) of a file, together with the parts that stand elsewhere in it: an
// account id, a tenant id. It covers what needs more than the value itself.
func FindIn(text string, first, last int) (Credential, bool) {
	lines := strings.SplitAfter(text, "\n")
	first, last = max(first, 1), min(max(last, first), len(lines))
	if first > len(lines) {
		return Credential{}, false
	}
	here := strings.Join(lines[first-1:last], "")
	if k, ok := parseGCPKey(text); ok {
		return Credential{Provider: "gcp", Kind: "Google Cloud service account key", ID: k.KeyID, Owner: k.Email, Value: strings.TrimSpace(text)}, true
	}
	if m := dbURLRe.FindString(here); m != "" {
		if c, ok := DatabaseCredential(m); ok {
			return c, true
		}
	}
	if m := azSecretRe.FindString(here); m != "" {
		c := Credential{Provider: "azure", Kind: "Azure client secret", Value: m}
		if id := azClientRe.FindStringSubmatch(text); id != nil {
			c.ID = id[1]
		}
		if id := azTenantRe.FindStringSubmatch(text); id != nil {
			c.Owner = id[1]
		}
		return c, true
	}
	if m := twilioTok.FindStringSubmatch(here); m != nil {
		if sid := sidInText.FindString(text); sid != "" {
			return Credential{Provider: "twilio", Kind: "Twilio auth token", ID: sid, Value: m[1]}, true
		}
	}
	for _, a := range tokenAPIs { // a token inside a longer line
		for _, m := range tokenInTextRe[a.name].FindAllStringIndex(here, 8) {
			v := here[m[0]:m[1]]
			if m[0] > 0 && wordByte(here[m[0]-1]) || m[1] < len(here) && wordByte(here[m[1]]) {
				continue
			}
			if d, ok := detectToken(v); ok && d == a {
				return Credential{Provider: a.name, Kind: a.kind, Value: v}, true
			}
		}
	}
	return Credential{}, false
}

// NewProvider returns the adapter for a provider name.
func NewProvider(name string, o Options) (Provider, error) {
	switch name {
	case "github":
		return &GitHub{opts: o}, nil
	case "aws":
		return &AWS{opts: o}, nil
	case "stripe":
		return &Stripe{opts: o}, nil
	case "slack":
		return &Slack{opts: o}, nil
	case "gcp":
		return &GCP{opts: o}, nil
	case "azure":
		return &Azure{opts: o}, nil
	case "twilio":
		return &Twilio{opts: o}, nil
	case "database":
		return &Database{opts: o}, nil
	}
	if a := tokenAPINamed(name); a != nil {
		t := Token{api: a, opts: o}
		switch name {
		case "openai":
			return &OpenAI{Token: t}, nil
		case "sendgrid":
			return &SendGrid{Token: t}, nil
		}
		return &t, nil
	}
	return nil, core.Usage("Kestiro cannot check or rotate this kind of credential through an API; kestiro rotate <finding> --dry-run shows the steps to do it by hand")
}

// Supported names every service Kestiro can ask whether a credential works.
func Supported() []string {
	out := []string{"AWS", "Azure", "Google Cloud", "GitHub", "MySQL and MariaDB", "PostgreSQL", "Slack", "Stripe", "Twilio"}
	for _, a := range tokenAPIs {
		if !slices.Contains(out, a.label) {
			out = append(out, a.label)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out
}

// Store is a place that uses the credential and must get the new value.
type Store interface {
	// Name identifies the store ("file .env").
	Name() string
	// Ready reports whether the store can be updated on this machine.
	Ready(ctx context.Context) error
	// Contains reports whether the store currently holds old (when it can
	// tell; ok is false when it cannot read the value back).
	Contains(ctx context.Context, old Credential) (has, ok bool, err error)
	// Replace writes new in place of old.
	Replace(ctx context.Context, old, new Credential) error
	// Restore puts old back after a failed rotation, when possible.
	Restore(ctx context.Context, old, new Credential) error
}

// StepKind names a step of a rotation.
type StepKind string

const (
	StepCheckOld   StepKind = "check_old"
	StepCreate     StepKind = "create_new"
	StepManualNew  StepKind = "manual_new"
	StepCheckNew   StepKind = "check_new"
	StepUpdate     StepKind = "update_store"
	StepRevoke     StepKind = "revoke_old"
	StepManualRvk  StepKind = "manual_revoke"
	StepConfirmOld StepKind = "confirm_old_dead"
	StepRecheckNew StepKind = "confirm_new_works"
)

// Step is one planned action.
type Step struct {
	N         int      `json:"n"`
	Kind      StepKind `json:"kind"`
	Text      string   `json:"text"`
	Automatic bool     `json:"automatic"`
	// Done and Detail are filled while running.
	Done   bool   `json:"done"`
	Detail string `json:"detail,omitempty"`
}

// Plan is what a rotation will do.
type Plan struct {
	Provider   string   `json:"provider"`
	Credential string   `json:"credential"`
	Kind       string   `json:"kind"`
	Steps      []Step   `json:"steps"`
	Stores     []string `json:"stores"`
	Undo       string   `json:"undo"`
	// Notes are things to know before saying yes.
	Notes []string `json:"notes,omitempty"`
}

// Request asks for one rotation.
type Request struct {
	Old      Credential
	Provider Provider
	Stores   []Store
	// New is a replacement made by a person, for providers that cannot
	// create one through the API.
	New *Credential
	// DryRun only builds the plan.
	DryRun bool
	// Approve must return who approved the plan. It is required: without it
	// the rotation is refused.
	Approve func(ctx context.Context, p Plan) (approvedBy string, err error)
	// ConfirmTimeout bounds the wait for the old credential to stop working
	// (default 2 minutes; 15 minutes when a person must revoke it).
	ConfirmTimeout time.Duration
	// PollEvery is the wait between checks (default 5 seconds).
	PollEvery time.Duration
	// Sleep waits (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error
	// Notify receives progress lines for people. Never secrets.
	Notify func(string)
}

// Outcome of a rotation.
type Outcome string

const (
	OutcomePlanned     Outcome = "planned"
	OutcomeRotated     Outcome = "rotated"
	OutcomeAlreadyDead Outcome = "already_dead"
	OutcomePartial     Outcome = "partial"
	OutcomeAborted     Outcome = "aborted"
)

// Text is the customer wording.
func (o Outcome) Text() string {
	switch o {
	case OutcomePlanned:
		return "Plan only, nothing changed"
	case OutcomeRotated:
		return "Rotated: the old credential no longer works"
	case OutcomeAlreadyDead:
		return "The old credential already no longer works"
	case OutcomePartial:
		return "Not finished: the old credential still works"
	case OutcomeAborted:
		return "Stopped before revoking anything"
	}
	return string(o)
}

// Report is what happened.
type Report struct {
	Plan       Plan    `json:"plan"`
	Outcome    Outcome `json:"outcome"`
	ApprovedBy string  `json:"approved_by,omitempty"`
	NewID      string  `json:"new_credential,omitempty"`
	OldDead    bool    `json:"old_dead"`
	NewWorks   bool    `json:"new_works"`
	Account    string  `json:"account,omitempty"`
	Message    string  `json:"message"`
	// New is the replacement (so the caller can show where it went). Its
	// value is never serialised.
	New *Credential `json:"-"`
}

// BuildPlan lists the steps for a rotation without running anything.
func BuildPlan(req Request) Plan {
	p := Plan{Provider: req.Provider.Label(), Credential: req.Old.Masked(), Kind: req.Old.Kind}
	add := func(k StepKind, auto bool, text string) {
		p.Steps = append(p.Steps, Step{N: len(p.Steps) + 1, Kind: k, Text: text, Automatic: auto})
	}
	add(StepCheckOld, true, "Check whether "+req.Old.Masked()+" still works")
	switch {
	case req.Provider.CanCreate():
		add(StepCreate, true, "Create a replacement through the "+req.Provider.Label()+" API")
	case req.New != nil:
		add(StepManualNew, false, "Use the replacement you made ("+req.New.Masked()+")")
	default:
		add(StepManualNew, false, req.Provider.CreateHelp(req.Old))
	}
	add(StepCheckNew, true, "Check that the replacement works")
	for _, s := range req.Stores {
		p.Stores = append(p.Stores, s.Name())
		add(StepUpdate, true, "Put the replacement into "+s.Name())
	}
	if len(req.Stores) == 0 {
		add(StepUpdate, false, "Nothing to update was given: put the replacement wherever the app reads it before the old one is revoked")
	}
	if probe, ok := req.Provider.(interface{ APIRevoke() bool }); ok && !probe.APIRevoke() {
		add(StepManualRvk, false, req.Provider.RevokeHelp(req.Old))
	} else {
		add(StepRevoke, true, "Revoke "+req.Old.Masked())
	}
	add(StepConfirmOld, true, "Check until "+req.Old.Masked()+" is rejected")
	add(StepRecheckNew, true, "Check that the replacement still works")
	if n, ok := req.Provider.(interface{ Notes(Credential) []string }); ok {
		p.Notes = n.Notes(req.Old)
	}
	p.Undo = "A revoked credential cannot be restored. Until the revoke step, Kestiro puts the old value back if anything fails."
	return p
}

// Rotate runs a rotation. It refuses without an approval function, and it
// never revokes the old credential before the replacement works and every
// store holds it.
func Rotate(ctx context.Context, req Request) (*Report, error) {
	if req.Provider == nil {
		return nil, core.Usage("no provider for this credential")
	}
	if strings.TrimSpace(req.Old.Value) == "" {
		return nil, core.Usage("the credential value is empty")
	}
	if req.Sleep == nil {
		req.Sleep = sleep
	}
	if req.PollEvery <= 0 {
		req.PollEvery = 5 * time.Second
	}
	notify := func(format string, a ...any) {
		if req.Notify != nil {
			req.Notify(redact.String(fmt.Sprintf(format, a...)))
		}
	}
	if p, ok := req.Provider.(interface {
		Prepare(context.Context, Credential) error
	}); ok && !req.DryRun {
		if err := p.Prepare(ctx, req.Old); err != nil {
			return nil, &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("could not ask %s about the credential: %w", req.Provider.Label(), err)}
		}
	}
	plan := BuildPlan(req)
	rep := &Report{Plan: plan, Outcome: OutcomePlanned, Message: OutcomePlanned.Text()}
	if req.DryRun {
		return rep, nil
	}
	if req.Approve == nil {
		return rep, core.Refused("rotating a credential always needs a person's approval")
	}
	for _, s := range req.Stores {
		if err := s.Ready(ctx); err != nil {
			return rep, core.Refused("%s cannot be updated here: %v", s.Name(), err)
		}
	}
	if !req.Provider.CanCreate() && req.New == nil {
		return rep, core.Usage("%s", req.Provider.CreateHelp(req.Old))
	}
	by, err := req.Approve(ctx, plan)
	if err != nil {
		return rep, err
	}
	if strings.TrimSpace(by) == "" {
		return rep, core.Refused("the rotation was not approved")
	}
	rep.ApprovedBy = by
	step := func(k StepKind, detail string) {
		for i := range rep.Plan.Steps {
			if rep.Plan.Steps[i].Kind == k && !rep.Plan.Steps[i].Done {
				rep.Plan.Steps[i].Done = true
				rep.Plan.Steps[i].Detail = redact.String(detail)
				return
			}
		}
	}

	// 1. Is the old one still live?
	st, err := req.Provider.Check(ctx, req.Old)
	if err != nil {
		return abort(rep, "could not check the old credential: %v", err)
	}
	rep.Account = st.Account
	if !st.Live {
		step(StepCheckOld, "already rejected: "+st.Detail)
		rep.OldDead = true
		rep.Outcome = OutcomeAlreadyDead
		rep.Message = OutcomeAlreadyDead.Text() + ". Remove it from the code anyway."
		return rep, nil
	}
	step(StepCheckOld, "still works ("+orDash(st.Account)+")")
	notify("%s still works; making a replacement.", req.Old.Masked())

	// 2. The replacement.
	var nc Credential
	created := false
	if req.Provider.CanCreate() {
		nc, err = req.Provider.Create(ctx, req.Old)
		if err != nil {
			return abort(rep, "could not create a replacement: %v", err)
		}
		created = true
		if u, ok := req.Provider.(interface{ UseReplacement(Credential) }); ok {
			u.UseReplacement(nc)
		}
		step(StepCreate, "created "+nc.Masked())
	} else {
		nc = *req.New
		if nc.Provider == "" {
			nc.Provider = req.Old.Provider
		}
		step(StepManualNew, "using "+nc.Masked())
	}
	if nc.Value == req.Old.Value {
		return abort(rep, "the replacement is the same as the old credential")
	}
	rep.NewID = nc.Masked()
	rep.New = &nc
	undoNew := func() {
		if created {
			if err := req.Provider.Undo(ctx, nc); err != nil {
				notify("Could not remove the unused replacement %s: %v", nc.Masked(), err)
			}
		}
	}

	// 3. The replacement must work before anything uses it. New AWS keys
	// take a few seconds to become valid everywhere.
	ok, detail, err := waitFor(ctx, req, func() (bool, string, error) {
		s, err := req.Provider.Check(ctx, nc)
		return s.Live, s.Detail, err
	}, 60*time.Second)
	if err != nil || !ok {
		undoNew()
		if err == nil {
			err = errors.New(orDash(detail))
		}
		return abort(rep, "the replacement does not work (%v); nothing was changed", err)
	}
	step(StepCheckNew, "works")

	// 4. Stores.
	var done []Store
	for _, s := range req.Stores {
		if err := s.Replace(ctx, req.Old, nc); err != nil {
			for i := len(done) - 1; i >= 0; i-- {
				if rerr := done[i].Restore(ctx, req.Old, nc); rerr != nil {
					notify("Could not put the old value back into %s: %v", done[i].Name(), rerr)
				}
			}
			undoNew()
			return abort(rep, "could not update %s: %v", s.Name(), err)
		}
		done = append(done, s)
		step(StepUpdate, "updated")
		notify("Updated %s.", s.Name())
	}

	// 5. Revoke.
	timeout := req.ConfirmTimeout
	err = req.Provider.Revoke(ctx, req.Old)
	switch {
	case errors.Is(err, ErrManualRevoke):
		notify("%s", req.Provider.RevokeHelp(req.Old))
		notify("Waiting for %s to stop working...", req.Old.Masked())
		step(StepManualRvk, "waiting for a person to revoke it")
		if timeout <= 0 {
			timeout = 15 * time.Minute
		}
	case err != nil:
		// The replacement is in use and works; the old one may still be live.
		rep.Outcome = OutcomePartial
		rep.NewWorks = true
		rep.Message = fmt.Sprintf("The replacement is in place, but revoking the old credential failed: %v. Revoke it by hand: %s",
			redact.String(err.Error()), req.Provider.RevokeHelp(req.Old))
		return rep, &core.ExitError{Code: core.ExitPartial, Err: errors.New(rep.Message)}
	default:
		step(StepRevoke, "revoke sent")
		notify("Revoked %s; checking that it is rejected.", req.Old.Masked())
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}

	// 6. Confirm the old one is dead.
	dead, detail, err := waitFor(ctx, req, func() (bool, string, error) {
		s, err := req.Provider.Check(ctx, req.Old)
		return !s.Live, s.Detail, err
	}, timeout)
	if err != nil || !dead {
		rep.Outcome = OutcomePartial
		rep.NewWorks = true
		why := orDash(detail)
		if err != nil {
			why = err.Error()
		}
		rep.Message = fmt.Sprintf("The replacement is in place, but the old credential still works after %s (%s). %s",
			timeout.Round(time.Second), redact.String(why), req.Provider.RevokeHelp(req.Old))
		return rep, &core.ExitError{Code: core.ExitPartial, Err: errors.New(rep.Message)}
	}
	rep.OldDead = true
	step(StepConfirmOld, "rejected: "+orDash(detail))

	// 7. The replacement still works.
	ns, err := req.Provider.Check(ctx, nc)
	if err != nil || !ns.Live {
		rep.Outcome = OutcomePartial
		rep.Message = "The old credential is dead, but the replacement did not answer the final check. Check the app now."
		return rep, &core.ExitError{Code: core.ExitPartial, Err: errors.New(rep.Message)}
	}
	rep.NewWorks = true
	step(StepRecheckNew, "works")
	rep.Outcome = OutcomeRotated
	rep.Message = OutcomeRotated.Text() + "; the replacement works."
	return rep, nil
}

func abort(rep *Report, format string, a ...any) (*Report, error) {
	rep.Outcome = OutcomeAborted
	rep.Message = redact.String(fmt.Sprintf(format, a...))
	return rep, &core.ExitError{Code: core.ExitPartial, Err: errors.New(rep.Message)}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// waitFor polls f until it reports true or max passes.
func waitFor(ctx context.Context, req Request, f func() (bool, string, error), max time.Duration) (bool, string, error) {
	// Waiting is counted in poll intervals, not wall time, so the bound
	// holds however long each check takes.
	var waited time.Duration
	for {
		ok, detail, err := f()
		if err == nil && ok {
			return true, detail, nil
		}
		if waited+req.PollEvery > max {
			return false, detail, err
		}
		if serr := req.Sleep(ctx, req.PollEvery); serr != nil {
			return false, detail, serr
		}
		waited += req.PollEvery
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
