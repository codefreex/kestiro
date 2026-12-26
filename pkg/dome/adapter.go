// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// Action is one concrete response sent to a vendor.
type Action struct {
	Kind   string            `json:"kind"`
	Target string            `json:"target"`
	TTL    time.Duration     `json:"time_limit_ns,omitempty"`
	Reason string            `json:"reason"`
	Params map[string]string `json:"params,omitempty"`
}

// Receipt identifies what an adapter created, so it can be verified and
// undone later.
type Receipt struct {
	Adapter   string    `json:"adapter"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	VendorRef string    `json:"vendor_ref,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Check is the result of looking at the vendor to see whether an action's
// effect is in place.
type Check struct {
	// Present is true when the effect is in place (rule live, host
	// isolated, account suspended).
	Present bool `json:"present"`
	// Known is false when the vendor cannot tell (for example Okta does not
	// list a user's sessions); the action is then reported as unverified.
	Known  bool   `json:"known"`
	Detail string `json:"detail"`
}

// Adapter carries out response actions through one vendor's API. Every
// adapter supports a description of the exact call without sending it
// (Plan), the call (Act), a read-back check (Check) and undo.
type Adapter interface {
	Name() string
	Supports(kind string) bool
	Plan(a Action) (string, error)
	Act(ctx context.Context, a Action) (*Receipt, error)
	Check(ctx context.Context, r *Receipt) (Check, error)
	Undo(ctx context.Context, r *Receipt) error
}

// builtinAdapters lists the connectors this build ships and what they do.
var builtinAdapters = map[string][]string{
	"cloudflare":  {"block_ip"},
	"okta":        {"revoke_sessions", "disable_account"},
	"crowdstrike": {"isolate_host"},
	"entra":       {"revoke_sessions", "disable_account"},
	"sentinelone": {"isolate_host"},
	"defender":    {"isolate_host"},
	"kubernetes":  {"quarantine_workload"},
	"aws-waf":     {"block_ip"},
	"aws-iam":     {"disable_account"},
}

// AdapterSupports reports whether a built-in connector can perform an action.
func AdapterSupports(adapter, kind string) bool {
	for _, k := range builtinAdapters[strings.ToLower(adapter)] {
		if k == kind {
			return true
		}
	}
	return false
}

// AdapterNames lists the built-in connectors.
func AdapterNames() []string {
	return []string{"aws-iam", "aws-waf", "cloudflare", "crowdstrike", "defender", "entra", "kubernetes", "okta", "sentinelone"}
}

// httpDo is shared by the REST adapters: it sends a request, reads a capped
// body and turns vendor errors into plain messages without echoing
// credentials.
func httpDo(ctx context.Context, c *http.Client, req *http.Request) (int, []byte, error) {
	req = req.WithContext(ctx)
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("contact %s: %s", req.URL.Host, redact.String(err.Error()))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read answer from %s: %w", req.URL.Host, err)
	}
	return resp.StatusCode, b, nil
}

func vendorError(vendor string, status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	if len(msg) > 300 {
		msg = msg[:300]
	}
	switch status {
	case 401, 403:
		return fmt.Errorf("%s refused the credentials (status %d); check the token and its permissions", vendor, status)
	case 404:
		return fmt.Errorf("%s could not find the target (status 404)", vendor)
	case 429:
		return fmt.Errorf("%s is rate limiting requests; try again shortly", vendor)
	}
	return fmt.Errorf("%s answered status %d: %s", vendor, status, redact.String(msg))
}

// ---------------------------------------------------------------- executor

func init() {
	store.Register("dome", 1, `
CREATE TABLE dome_actions(
	id TEXT PRIMARY KEY,
	adapter TEXT NOT NULL,
	kind TEXT NOT NULL,
	target TEXT NOT NULL,
	reason TEXT NOT NULL,
	state TEXT NOT NULL,
	dry_run INTEGER NOT NULL,
	plan TEXT NOT NULL,
	vendor_ref TEXT NOT NULL DEFAULT '',
	approved_by TEXT NOT NULL DEFAULT '',
	level TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	expires_at TEXT,
	verified_at TEXT,
	undone_at TEXT
);
CREATE INDEX dome_actions_state ON dome_actions(state, expires_at);
`)
	// receipt_target keeps the exact target the vendor acted on, so undo and
	// expiry address the same account or host. The display target is masked
	// (an Okta login is an email address) and cannot be sent back to a vendor.
	store.Register("dome", 2, `ALTER TABLE dome_actions ADD COLUMN receipt_target TEXT NOT NULL DEFAULT '';`)
}

// Action states.
const (
	StateDryRun     = "dry_run"    // described, nothing sent
	StateActive     = "active"     // sent and verified in place
	StateUnverified = "unverified" // sent, but the effect could not be confirmed: raises an alert
	StateFailed     = "failed"
	StateUndone     = "undone"
	StateExpired    = "expired" // time limit ended and the effect was removed
)

// StateText is the customer-facing state.
func StateText(s string) string {
	switch s {
	case StateDryRun:
		return "Dry run (nothing sent)"
	case StateActive:
		return "Active, confirmed"
	case StateUnverified:
		return "Sent, not confirmed"
	case StateFailed:
		return "Failed"
	case StateUndone:
		return "Undone"
	case StateExpired:
		return "Expired and removed"
	}
	return s
}

// Record is one response action in the local history.
type Record struct {
	ID         string    `json:"id"`
	Adapter    string    `json:"adapter"`
	Kind       string    `json:"kind"`
	Target     string    `json:"target"`
	Reason     string    `json:"reason"`
	State      string    `json:"state"`
	DryRun     bool      `json:"dry_run"`
	Plan       string    `json:"plan"`
	VendorRef  string    `json:"vendor_ref,omitempty"`
	ApprovedBy string    `json:"approved_by,omitempty"`
	Level      string    `json:"level"`
	Detail     string    `json:"detail,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	VerifiedAt time.Time `json:"verified_at,omitzero"`
	UndoneAt   time.Time `json:"undone_at,omitzero"`

	// receiptTarget is the unmasked target from the vendor receipt, used
	// only to verify and undo the action; it is never printed.
	receiptTarget string
}

// AlertFor says whether a response action must raise an alert, how urgent
// it is, and the words that start its title. Every live action alerts; one
// that was sent but could not be confirmed is the most urgent, because it
// may not be in place (20 section 3.1 rule 6: never a silent success). Dry
// runs send nothing and raise nothing.
func AlertFor(r *Record) (send bool, sev core.Severity, prefix string) {
	if r == nil || r.DryRun {
		return false, "", ""
	}
	switch r.State {
	case StateActive:
		return true, core.SevHigh, "Done"
	case StateUnverified:
		return true, core.SevCritical, "Sent, not confirmed"
	case StateFailed:
		return true, core.SevHigh, "Failed"
	}
	return false, "", ""
}

// Approval is a person's go-ahead for a live action.
type Approval struct {
	By     string
	Reason string
}

// Executor runs actions through adapters and keeps their history.
type Executor struct {
	db       *store.DB
	adapters map[string]Adapter
	Now      func() time.Time
}

// NewExecutor returns an executor with the given adapters. Adapters are
// only created when their credentials were given explicitly.
func NewExecutor(db *store.DB, adapters ...Adapter) *Executor {
	m := map[string]Adapter{}
	for _, a := range adapters {
		if a != nil {
			m[a.Name()] = a
		}
	}
	return &Executor{db: db, adapters: m, Now: time.Now}
}

func (x *Executor) now() time.Time {
	if x.Now != nil {
		return x.Now().UTC()
	}
	return time.Now().UTC()
}

// Request is one action to run.
type Request struct {
	Adapter  string
	Action   Action
	Decision Decision
	// Live sends the action. Without it the action is only described.
	Live     bool
	Approval *Approval
}

// Run carries out a request. Dry runs only describe the vendor call. A
// live run needs the adapter's credentials, a named approver and a reason,
// and is checked with the vendor afterwards; an action that cannot be
// confirmed is stored as "unverified", never as a silent success.
func (x *Executor) Run(ctx context.Context, r Request) (*Record, error) {
	spec, ok := Spec(r.Action.Kind)
	if !ok {
		return nil, core.Usage("unknown action %q", r.Action.Kind)
	}
	if strings.TrimSpace(r.Action.Target) == "" {
		return nil, core.Usage("the action needs a target")
	}
	if !AdapterSupports(r.Adapter, r.Action.Kind) {
		return nil, core.Usage("the %s connector cannot %s", r.Adapter, strings.ToLower(spec.Title))
	}
	if r.Decision.Refused != "" {
		return nil, core.Refused("%s", r.Decision.Refused)
	}
	if spec.NeedsTTL {
		if r.Action.TTL <= 0 {
			r.Action.TTL = r.Decision.TTL
		}
		if r.Action.TTL <= 0 {
			r.Action.TTL = DefaultTTL
		}
		if r.Action.TTL > MaxTTL {
			return nil, core.Usage("a block can last at most 7 days; renew it later as a new decision")
		}
	}
	now := x.now()
	rec := &Record{ID: core.NewID("act"), Adapter: r.Adapter, Kind: r.Action.Kind, Target: redact.String(r.Action.Target),
		Reason: redact.String(r.Action.Reason), Level: r.Decision.Effective.Text(), CreatedAt: now, DryRun: !r.Live}
	if spec.NeedsTTL {
		rec.ExpiresAt = now.Add(r.Action.TTL)
	}
	ad := x.adapters[r.Adapter]
	if ad == nil {
		ad = planOnly(r.Adapter)
	}
	plan, err := ad.Plan(r.Action)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	rec.Plan = plan
	if !r.Live {
		rec.State = StateDryRun
		return rec, x.save(ctx, rec)
	}
	// Live: explicit credentials and a person's approval are required.
	if _, ok := x.adapters[r.Adapter]; !ok {
		return nil, core.Refused("the %s connector has no credentials in this session, so nothing was sent; see kestiro coverage act --help", r.Adapter)
	}
	if r.Approval == nil || strings.TrimSpace(r.Approval.By) == "" || strings.TrimSpace(r.Approval.Reason) == "" {
		return nil, core.Refused("a live action needs the name of the person approving it and a reason")
	}
	if r.Decision.Effective < AskFirst {
		return nil, core.Refused("this action is limited to %s here, so Kestiro will not carry it out", r.Decision.Effective.Text())
	}
	rec.ApprovedBy = redact.Secrets(r.Approval.By)
	rc, err := ad.Act(ctx, r.Action)
	if err != nil {
		rec.State, rec.Detail = StateFailed, redact.String(err.Error())
		_ = x.save(ctx, rec)
		return rec, fmt.Errorf("%s: %w", r.Adapter, err)
	}
	rec.VendorRef = rc.VendorRef
	rec.receiptTarget = rc.Target
	if rec.receiptTarget == "" {
		rec.receiptTarget = r.Action.Target
	}
	chk, err := ad.Check(ctx, rc)
	switch {
	case err != nil:
		rec.State, rec.Detail = StateUnverified, "Sent, but the check failed: "+redact.String(err.Error())
	case !chk.Known:
		rec.State, rec.Detail = StateUnverified, chk.Detail
	case !chk.Present:
		rec.State, rec.Detail = StateUnverified, "Sent, but the vendor does not show it in place: "+chk.Detail
	default:
		rec.State, rec.Detail, rec.VerifiedAt = StateActive, chk.Detail, x.now()
	}
	return rec, x.save(ctx, rec)
}

// planOnly describes actions for a connector that has no credentials yet.
func planOnly(name string) Adapter {
	switch name {
	case "cloudflare":
		return &Cloudflare{BaseURL: defaultCloudflareURL, ZoneID: "your-zone-id"}
	case "okta":
		return &Okta{BaseURL: "https://your-org.okta.com"}
	case "crowdstrike":
		return &CrowdStrike{BaseURL: defaultCrowdStrikeURL}
	case "entra":
		return &Entra{BaseURL: "https://graph.microsoft.com/v1.0"}
	case "sentinelone":
		return &SentinelOne{BaseURL: "https://your-console.sentinelone.net"}
	case "defender":
		return &Defender{BaseURL: "https://api.securitycenter.microsoft.com"}
	case "kubernetes":
		return &Kubernetes{BaseURL: "https://kubernetes.default.svc"}
	case "aws-waf":
		return &AWSWAF{BaseURL: "https://wafv2.us-east-1.amazonaws.com", IPSetName: "your-ip-set", IPSetID: "your-ip-set-id", Scope: "REGIONAL", Region: "us-east-1"}
	case "aws-iam":
		return &AWSIAM{BaseURL: "https://iam.amazonaws.com"}
	}
	return nil
}

func (x *Executor) save(ctx context.Context, r *Record) error {
	nullTime := func(t time.Time) any {
		if t.IsZero() {
			return nil
		}
		return t.UTC().Format(tsLayout)
	}
	dry := 0
	if r.DryRun {
		dry = 1
	}
	_, err := x.db.ExecContext(ctx, `INSERT INTO dome_actions(id,adapter,kind,target,reason,state,dry_run,plan,vendor_ref,approved_by,level,detail,created_at,expires_at,verified_at,undone_at,receipt_target)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET state=excluded.state, vendor_ref=excluded.vendor_ref, detail=excluded.detail, verified_at=excluded.verified_at, undone_at=excluded.undone_at, receipt_target=excluded.receipt_target`,
		r.ID, r.Adapter, r.Kind, r.Target, r.Reason, r.State, dry, r.Plan, r.VendorRef, r.ApprovedBy, r.Level, r.Detail,
		r.CreatedAt.UTC().Format(tsLayout), nullTime(r.ExpiresAt), nullTime(r.VerifiedAt), nullTime(r.UndoneAt), r.receiptTarget)
	if err != nil {
		return fmt.Errorf("save response action: %w", err)
	}
	return nil
}

// tsLayout has a fixed width so stored times sort as text.
const tsLayout = "2006-01-02T15:04:05.000000000Z07:00"

const recordCols = `id,adapter,kind,target,reason,state,dry_run,plan,vendor_ref,approved_by,level,detail,created_at,COALESCE(expires_at,''),COALESCE(verified_at,''),COALESCE(undone_at,''),receipt_target`

func scanRecord(row interface{ Scan(...any) error }) (*Record, error) {
	var r Record
	var dry int
	var cr, ex, ve, un string
	if err := row.Scan(&r.ID, &r.Adapter, &r.Kind, &r.Target, &r.Reason, &r.State, &dry, &r.Plan, &r.VendorRef, &r.ApprovedBy, &r.Level, &r.Detail, &cr, &ex, &ve, &un, &r.receiptTarget); err != nil {
		return nil, err
	}
	r.DryRun = dry == 1
	p := func(s string) time.Time { t, _ := time.Parse(tsLayout, s); return t }
	r.CreatedAt, r.ExpiresAt, r.VerifiedAt, r.UndoneAt = p(cr), p(ex), p(ve), p(un)
	return &r, nil
}

// Get returns one record.
func (x *Executor) Get(ctx context.Context, id string) (*Record, error) {
	r, err := scanRecord(x.db.QueryRowContext(ctx, `SELECT `+recordCols+` FROM dome_actions WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.Usage("no response action %s", id)
	}
	return r, err
}

// List returns recent records, newest first.
func (x *Executor) List(ctx context.Context, limit int) ([]Record, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := x.db.QueryContext(ctx, `SELECT `+recordCols+` FROM dome_actions ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// Undo removes a live action's effect and checks that it is gone.
func (x *Executor) Undo(ctx context.Context, id string) (*Record, error) {
	return x.remove(ctx, id, StateUndone)
}

func (x *Executor) remove(ctx context.Context, id, final string) (*Record, error) {
	r, err := x.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	switch r.State {
	case StateDryRun:
		return nil, core.Usage("%s was a dry run; nothing was sent, so there is nothing to undo", id)
	case StateUndone, StateExpired, StateFailed:
		return nil, core.Usage("%s is already %s", id, strings.ToLower(StateText(r.State)))
	}
	ad := x.adapters[r.Adapter]
	if ad == nil {
		return nil, core.Refused("the %s connector has no credentials in this session, so the action was not undone", r.Adapter)
	}
	target := r.receiptTarget
	if target == "" {
		target = r.Target
	}
	if strings.Contains(target, "[REDACTED:") {
		return nil, core.Refused("the target of %s was stored masked, so Kestiro cannot address it safely; undo it in the %s console", id, r.Adapter)
	}
	rc := &Receipt{Adapter: r.Adapter, Kind: r.Kind, Target: target, VendorRef: r.VendorRef, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}
	if err := ad.Undo(ctx, rc); err != nil {
		return nil, fmt.Errorf("undo with %s: %w", r.Adapter, err)
	}
	chk, err := ad.Check(ctx, rc)
	switch {
	case err != nil:
		r.Detail = "Undo sent, but the check failed: " + redact.String(err.Error())
	case chk.Known && chk.Present:
		return nil, fmt.Errorf("%s still shows the action in place after undo: %s", r.Adapter, chk.Detail)
	case !chk.Known:
		r.Detail = "Undo sent, not confirmed: " + chk.Detail
	default:
		r.Detail = "Undo confirmed: " + chk.Detail
	}
	r.State, r.UndoneAt = final, x.now()
	return r, x.save(ctx, r)
}

// ExpireDue removes every live block whose time limit has passed. Run it
// on a schedule; no block stays silently forever.
func (x *Executor) ExpireDue(ctx context.Context) ([]Record, []error) {
	rows, err := x.db.QueryContext(ctx, `SELECT id FROM dome_actions WHERE state IN ('active','unverified') AND expires_at IS NOT NULL AND expires_at <= ?`,
		x.now().Format(tsLayout))
	if err != nil {
		return nil, []error{err}
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	var done []Record
	var errs []error
	for _, id := range ids {
		r, err := x.remove(ctx, id, StateExpired)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
			continue
		}
		done = append(done, *r)
	}
	return done, errs
}
