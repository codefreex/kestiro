// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package approvals is the one human-in-the-loop approval service shared by
// fixes, Guard, Recovery and disclosures (INT-012, GRD-012).
//
// Rules that hold for every caller:
//   - A request says what will happen, to what, who asked, how to undo it
//     and when the request expires.
//   - An unanswered request is denied when it expires. Nothing ever turns a
//     timeout into an approval.
//   - The requester can never approve its own request.
//   - A decision is final and can be recorded once; an approval can be used
//     (consumed) once, and only for the exact action it was given for (the
//     digest), so an approval cannot be replayed for a different action.
//   - An approval that is not used soon after it was given lapses (15
//     minutes by default, configurable), so an old "yes" cannot be picked
//     up hours later for an action the person no longer expects.
//   - Requests marked as a human gate (moving money, recovery, raising an
//     automation level, resuming after a stop) need a presence proof from a
//     registered device when a verifier is configured (GAP-077).
package approvals

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// tsFormat is a fixed-width UTC timestamp, so stored times sort and compare
// correctly as text.
const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	store.Register("approvals", 1, `
CREATE TABLE approvals(
	id           TEXT PRIMARY KEY,
	source       TEXT NOT NULL,
	kind         TEXT NOT NULL,
	what         TEXT NOT NULL,
	target       TEXT NOT NULL,
	requester    TEXT NOT NULL,
	undo         TEXT NOT NULL DEFAULT '',
	approvers    TEXT NOT NULL DEFAULT '[]',
	gate         INTEGER NOT NULL DEFAULT 0,
	digest       TEXT NOT NULL,
	status       TEXT NOT NULL CHECK(status IN ('pending','approved','denied','expired','cancelled')),
	created_at   TEXT NOT NULL,
	expires_at   TEXT NOT NULL,
	decided_by   TEXT NOT NULL DEFAULT '',
	decided_at   TEXT,
	reason       TEXT NOT NULL DEFAULT '',
	presence_key TEXT NOT NULL DEFAULT '',
	consumed_at  TEXT,
	data         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX approvals_status ON approvals(status, expires_at);
CREATE TABLE approval_events(
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	approval_id TEXT NOT NULL,
	at          TEXT NOT NULL,
	actor       TEXT NOT NULL,
	action      TEXT NOT NULL,
	detail      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE approval_devices(
	approver  TEXT NOT NULL,
	key_id    TEXT NOT NULL,
	pubkey    TEXT NOT NULL,
	label     TEXT NOT NULL DEFAULT '',
	added_at  TEXT NOT NULL,
	PRIMARY KEY(approver, key_id)
);`)
	// use_by: an approved request must be used before this time.
	// valid_for_ms: how long an approval stays usable once given.
	store.Register("approvals", 2, `
ALTER TABLE approvals ADD COLUMN valid_for_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE approvals ADD COLUMN use_by TEXT;`)
}

// Source is the product area asking for approval.
type Source string

const (
	SourceGuard      Source = "guard"      // held agent tool calls
	SourceFix        Source = "fix"        // merging or deploying a fix
	SourceRecovery   Source = "recovery"   // applying a recovery plan
	SourceDisclosure Source = "disclosure" // sending a report to a third party
	SourceAutonomy   Source = "autonomy"   // Kestiro's own actions at a human gate
)

// Valid reports whether s is a known source.
func (s Source) Valid() bool {
	switch s {
	case SourceGuard, SourceFix, SourceRecovery, SourceDisclosure, SourceAutonomy:
		return true
	}
	return false
}

// Status of a request.
type Status string

const (
	StatusPending   Status = "pending"
	StatusApproved  Status = "approved"
	StatusDenied    Status = "denied"
	StatusExpired   Status = "expired"
	StatusCancelled Status = "cancelled"
)

// Label is the customer-facing status text.
func (s Status) Label() string {
	switch s {
	case StatusPending:
		return "Waiting for approval"
	case StatusApproved:
		return "Approved"
	case StatusDenied:
		return "Denied"
	case StatusExpired:
		return "Denied (no answer in time)"
	case StatusCancelled:
		return "Canceled"
	}
	return string(s)
}

// ThenAsksHere is the "then" of a request (in Data, next to "answer_by")
// that ends early without an answer: the agent asks at its computer.
const ThenAsksHere = "asks_at_computer"

// Timeouts.
const (
	DefaultTimeout = 15 * time.Minute
	MaxTimeout     = 24 * time.Hour
	// DefaultValidFor is how long an approval stays usable after a person
	// gives it. MaxValidFor bounds any configured value.
	DefaultValidFor = 15 * time.Minute
	MaxValidFor     = 24 * time.Hour
)

// EnvValidFor overrides DefaultValidFor for every service in the process
// that does not set Options.ValidFor (a Go duration such as 5m or 1h).
const EnvValidFor = "KESTIRO_APPROVAL_VALID_FOR"

// Request asks a person to approve one action.
type Request struct {
	ID     string `json:"id"`
	Source Source `json:"source"`
	// Kind names the action type, e.g. tool_call, merge, recovery, resume.
	Kind string `json:"kind"`
	// What happens, in plain words: "Refund USD 120.00 to customer cus_42".
	What string `json:"what"`
	// Target is what it happens to: "stripe (production)".
	Target string `json:"target"`
	// Who asked: an agent id or a person.
	Who string `json:"who"`
	// Undo says how to reverse it; empty means it cannot be undone.
	Undo string `json:"undo,omitempty"`
	// Approvers who may answer: user names or "role:<name>". Empty means
	// anyone allowed to approve on this machine.
	Approvers []string `json:"approvers,omitempty"`
	// Gate marks a human gate that needs step-up when a verifier is set.
	Gate bool `json:"gate,omitempty"`
	// Digest binds the approval to one exact action. Callers should set it
	// to a hash of the action (tool and arguments). Empty: computed from
	// kind, what, target and data.
	Digest string `json:"digest"`
	// Timeout from now; 0 uses DefaultTimeout. Ignored when ExpiresAt is set.
	Timeout time.Duration `json:"-"`
	// ValidFor is how long the approval stays usable once given; 0 uses the
	// service's setting. It is capped at MaxValidFor.
	ValidFor  time.Duration  `json:"-"`
	ExpiresAt time.Time      `json:"expires_at"`
	CreatedAt time.Time      `json:"created_at"`
	Data      map[string]any `json:"data,omitempty"`
}

// UndoText is the customer-facing undo line.
func (r Request) UndoText() string {
	if strings.TrimSpace(r.Undo) == "" {
		return "Cannot be undone"
	}
	return r.Undo
}

// Record is a request with its current state.
type Record struct {
	Request
	Status      Status     `json:"status"`
	DecidedBy   string     `json:"decided_by,omitempty"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	PresenceKey string     `json:"presence_key,omitempty"`
	ConsumedAt  *time.Time `json:"consumed_at,omitempty"`
	// UseBy is when an approval stops being usable if nobody used it.
	UseBy *time.Time `json:"use_by,omitempty"`
}

// Approved reports whether the request was approved.
func (r Record) Approved() bool { return r.Status == StatusApproved }

// Final reports whether the request has been answered or has expired.
func (r Record) Final() bool { return r.Status != StatusPending }

// Lapsed reports whether an approved request was not used in time.
func (r Record) Lapsed(now time.Time) bool {
	return r.Status == StatusApproved && r.ConsumedAt == nil && r.UseBy != nil && !now.Before(*r.UseBy)
}

// Decision answers a request.
type Decision struct {
	Approve bool
	// By is the person answering. Required.
	By string
	// Roles the person holds (from the console or the relay), used to match
	// "role:<name>" approvers.
	Roles  []string
	Reason string
	// Presence is the step-up proof for gate requests.
	Presence *Presence
}

// Errors.
var (
	ErrNotFound       = errors.New("no such approval request")
	ErrAlreadyDecided = errors.New("this request was already answered")
	ErrExpired        = errors.New("this request expired and was denied")
	ErrSelfApproval   = errors.New("the requester cannot approve its own request")
	ErrNotApprover    = errors.New("you are not one of the approvers for this request")
	ErrStepUp         = errors.New("this action needs confirmation from a registered device")
	ErrNotApproved    = errors.New("this action was not approved")
	ErrConsumed       = errors.New("this approval was already used")
	ErrLapsed         = errors.New("this approval was not used in time and has lapsed; ask again")
	ErrDigestMismatch = errors.New("this approval was given for a different action")
	ErrNoApprover     = errors.New("say who is answering")
)

// Notifier tells people about a new request (Slack, email, webhook, phone
// relay). Notifiers receive redacted text only.
type Notifier interface {
	Name() string
	NotifyApproval(ctx context.Context, r Record) error
}

// Options configure the service.
type Options struct {
	Notifiers []Notifier
	// Presence verifies the device confirmation of gate requests. When nil,
	// the approver's registered devices do (DeviceVerifier): a gate is never
	// approved without one.
	Presence PresenceVerifier
	Now      func() time.Time
	// PollInterval is how often Wait re-reads the database for answers
	// given in another process. Default 200 ms.
	PollInterval time.Duration
	// OnNotifyError receives delivery failures; requests stay valid.
	OnNotifyError func(channel string, err error)
	// NotifyTimeout bounds each notifier call. Default 10 seconds.
	NotifyTimeout time.Duration
	// ValidFor is how long an approval stays usable after a person gives
	// it, for requests that do not set their own. 0 uses EnvValidFor when
	// set, otherwise DefaultValidFor. Capped at MaxValidFor.
	ValidFor time.Duration
}

// Service is the approval service.
type Service struct {
	db   *store.DB
	opts Options
	now  func() time.Time

	mu      sync.Mutex
	waiters map[string][]chan struct{}
}

// New returns the service on db.
func New(db *store.DB, o Options) *Service {
	s := &Service{db: db, opts: o, now: o.Now, waiters: map[string][]chan struct{}{}}
	if s.now == nil {
		s.now = time.Now
	}
	if s.opts.PollInterval <= 0 {
		s.opts.PollInterval = 200 * time.Millisecond
	}
	if s.opts.NotifyTimeout <= 0 {
		s.opts.NotifyTimeout = 10 * time.Second
	}
	if s.opts.ValidFor <= 0 {
		s.opts.ValidFor = DefaultValidFor
		if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv(EnvValidFor))); err == nil && d > 0 {
			s.opts.ValidFor = d
		}
	}
	s.opts.ValidFor = capValidFor(s.opts.ValidFor)
	return s
}

func capValidFor(d time.Duration) time.Duration {
	if d > MaxValidFor {
		return MaxValidFor
	}
	return d
}

// ValidFor is how long approvals given through this service stay usable
// when the request does not say.
func (s *Service) ValidFor() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.ValidFor
}

// SetValidFor changes how long a newly given approval stays usable.
func (s *Service) SetValidFor(d time.Duration) {
	if d <= 0 {
		return
	}
	s.mu.Lock()
	s.opts.ValidFor = capValidFor(d)
	s.mu.Unlock()
}

// HasPresenceVerifier reports whether gate requests need step-up.
func (s *Service) HasPresenceVerifier() bool { return s.opts.Presence != nil }

// ActionDigest hashes an action description into a digest. Callers use it
// to bind approvals to exact actions.
func ActionDigest(parts ...any) string {
	b, _ := json.Marshal(parts)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *Service) event(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, id, actor, action, detail string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO approval_events(approval_id,at,actor,action,detail) VALUES(?,?,?,?,?)`,
		id, s.now().UTC().Format(tsFormat), actor, action, redact.String(detail))
	return err
}

// Request records a new request and notifies people. It returns the stored
// record; notification failures do not cancel it.
func (s *Service) Request(ctx context.Context, r Request) (Record, error) {
	if !r.Source.Valid() {
		return Record{}, fmt.Errorf("unknown approval source %q", r.Source)
	}
	r.What = strings.TrimSpace(Readable(redact.String(r.What)))
	r.Target = strings.TrimSpace(Readable(redact.String(r.Target)))
	r.Undo = strings.TrimSpace(redact.String(r.Undo))
	r.Who = strings.TrimSpace(r.Who)
	switch {
	case r.What == "":
		return Record{}, errors.New("an approval request must say what will happen")
	case r.Target == "":
		return Record{}, errors.New("an approval request must say what it affects")
	case r.Who == "":
		return Record{}, errors.New("an approval request must say who is asking")
	}
	if r.Kind == "" {
		r.Kind = "action"
	}
	if r.ID == "" {
		r.ID = core.NewID("apr")
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	r.CreatedAt = now
	if r.ExpiresAt.IsZero() {
		t := r.Timeout
		if t <= 0 {
			t = DefaultTimeout
		}
		if t > MaxTimeout {
			t = MaxTimeout
		}
		r.ExpiresAt = now.Add(t)
	}
	if !r.ExpiresAt.After(now) {
		return Record{}, errors.New("an approval request must expire in the future")
	}
	if r.ExpiresAt.Sub(now) > MaxTimeout {
		r.ExpiresAt = now.Add(MaxTimeout)
	}
	r.ExpiresAt = r.ExpiresAt.UTC().Truncate(time.Millisecond)
	if r.Digest == "" {
		r.Digest = ActionDigest(r.Kind, r.What, r.Target, r.Data)
	}
	if r.ValidFor <= 0 {
		r.ValidFor = s.ValidFor()
	}
	r.ValidFor = capValidFor(r.ValidFor)
	if r.Data == nil {
		r.Data = map[string]any{}
	}
	data, err := json.Marshal(r.Data)
	if err != nil {
		return Record{}, fmt.Errorf("approval data: %w", err)
	}
	approvers, _ := json.Marshal(r.Approvers)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, fmt.Errorf("save approval request: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO approvals(id,source,kind,what,target,requester,undo,approvers,gate,digest,status,created_at,expires_at,data,valid_for_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?)`, r.ID, string(r.Source), r.Kind, r.What, r.Target, r.Who, r.Undo,
		string(approvers), boolInt(r.Gate), r.Digest, now.Format(tsFormat), r.ExpiresAt.Format(tsFormat), redact.String(string(data)),
		r.ValidFor.Milliseconds()); err != nil {
		return Record{}, fmt.Errorf("save approval request: %w", err)
	}
	if err := s.event(ctx, tx, r.ID, r.Who, "requested", r.What); err != nil {
		return Record{}, fmt.Errorf("save approval request: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Record{}, fmt.Errorf("save approval request: %w", err)
	}
	rec := Record{Request: r, Status: StatusPending}
	for _, n := range s.notifiers() {
		// A slow or stuck channel must not hold up the caller (a held agent
		// call is waiting on this); the request is valid either way.
		nctx, cancel := context.WithTimeout(ctx, s.opts.NotifyTimeout)
		err := n.NotifyApproval(nctx, rec)
		cancel()
		if err != nil && s.opts.OnNotifyError != nil {
			s.opts.OnNotifyError(n.Name(), err)
		}
	}
	return rec, nil
}

const cols = `id,source,kind,what,target,requester,undo,approvers,gate,digest,status,created_at,expires_at,decided_by,decided_at,reason,presence_key,consumed_at,data,valid_for_ms,use_by`

func scan(sc interface{ Scan(...any) error }) (Record, error) {
	var r Record
	var source, status, approvers, created, expires, data string
	var gate int
	var decided, consumed, useBy sql.NullString
	var validMS int64
	if err := sc.Scan(&r.ID, &source, &r.Kind, &r.What, &r.Target, &r.Who, &r.Undo, &approvers, &gate, &r.Digest, &status,
		&created, &expires, &r.DecidedBy, &decided, &r.Reason, &r.PresenceKey, &consumed, &data, &validMS, &useBy); err != nil {
		return Record{}, err
	}
	r.ValidFor = time.Duration(validMS) * time.Millisecond
	if useBy.Valid {
		t, _ := time.Parse(time.RFC3339Nano, useBy.String)
		r.UseBy = &t
	}
	r.Source, r.Status, r.Gate = Source(source), Status(status), gate == 1
	_ = json.Unmarshal([]byte(approvers), &r.Approvers)
	_ = json.Unmarshal([]byte(data), &r.Data)
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	r.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if decided.Valid {
		t, _ := time.Parse(time.RFC3339Nano, decided.String)
		r.DecidedAt = &t
	}
	if consumed.Valid {
		t, _ := time.Parse(time.RFC3339Nano, consumed.String)
		r.ConsumedAt = &t
	}
	return r, nil
}

// Get returns a request. A pending request past its expiry is marked
// expired (denied) first.
func (s *Service) Get(ctx context.Context, id string) (Record, error) {
	if _, err := s.expire(ctx, id); err != nil {
		return Record{}, err
	}
	return s.get(ctx, id)
}

func (s *Service) get(ctx context.Context, id string) (Record, error) {
	r, err := scan(s.db.QueryRowContext(ctx, `SELECT `+cols+` FROM approvals WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, fmt.Errorf("read approval: %w", err)
	}
	return r, nil
}

// expire marks pending requests past expiry as expired. id "" expires all.
func (s *Service) expire(ctx context.Context, id string) (int, error) {
	now := s.now().UTC()
	q := `UPDATE approvals SET status='expired', decided_at=?, reason='no answer before the request expired' WHERE status='pending' AND expires_at<=?`
	args := []any{now.Format(tsFormat), now.Format(tsFormat)}
	if id != "" {
		q += ` AND id=?`
		args = append(args, id)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("expire approvals: %w", err)
	}
	defer tx.Rollback()
	// Collect ids first so each expiry is audited.
	sel := `SELECT id FROM approvals WHERE status='pending' AND expires_at<=?`
	selArgs := []any{now.Format(tsFormat)}
	if id != "" {
		sel += ` AND id=?`
		selArgs = append(selArgs, id)
	}
	rows, err := tx.QueryContext(ctx, sel, selArgs...)
	if err != nil {
		return 0, fmt.Errorf("expire approvals: %w", err)
	}
	var ids []string
	for rows.Next() {
		var x string
		if err := rows.Scan(&x); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, x)
	}
	rows.Close()
	if len(ids) == 0 {
		return 0, nil
	}
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		return 0, fmt.Errorf("expire approvals: %w", err)
	}
	for _, x := range ids {
		if err := s.event(ctx, tx, x, "kestiro", "expired", "denied because nobody answered in time"); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	for _, x := range ids {
		s.wake(x)
	}
	return len(ids), nil
}

// ExpireDue denies every pending request whose time has run out.
func (s *Service) ExpireDue(ctx context.Context) (int, error) { return s.expire(ctx, "") }

func (r Record) mayApprove(d Decision) bool {
	if len(r.Approvers) == 0 {
		return true
	}
	for _, a := range r.Approvers {
		if role, ok := strings.CutPrefix(a, "role:"); ok {
			for _, have := range d.Roles {
				if strings.EqualFold(have, role) {
					return true
				}
			}
			continue
		}
		if strings.EqualFold(a, d.By) {
			return true
		}
	}
	return false
}

// Decide records an answer. It enforces expiry, no self-approval, the
// approver list, step-up for gates, and answer-once.
func (s *Service) Decide(ctx context.Context, id string, d Decision) (Record, error) {
	d.By = strings.TrimSpace(d.By)
	if d.By == "" {
		return Record{}, ErrNoApprover
	}
	r, err := s.Get(ctx, id)
	if err != nil {
		return Record{}, err
	}
	switch r.Status {
	case StatusExpired:
		return r, ErrExpired
	case StatusPending:
	default:
		return r, ErrAlreadyDecided
	}
	if strings.EqualFold(d.By, r.Who) {
		_ = s.event(ctx, s.db, id, d.By, "refused", "self-approval")
		return r, ErrSelfApproval
	}
	if d.Approve && !r.mayApprove(d) {
		_ = s.event(ctx, s.db, id, d.By, "refused", "not an approver")
		return r, ErrNotApprover
	}
	presenceKey := ""
	if d.Approve && r.Gate {
		if d.Presence == nil {
			_ = s.event(ctx, s.db, id, d.By, "refused", "no device confirmation")
			return r, ErrStepUp
		}
		verifier := s.opts.Presence
		if verifier == nil {
			verifier = DeviceVerifier{S: s}
		}
		kid, err := verifier.Verify(ctx, d.By, PresenceMessage(r, true), *d.Presence)
		if err != nil {
			_ = s.event(ctx, s.db, id, d.By, "refused", "presence check failed")
			return r, fmt.Errorf("%w: %v", ErrStepUp, err)
		}
		presenceKey = kid
	}
	status := StatusDenied
	if d.Approve {
		status = StatusApproved
	}
	now := s.now().UTC()
	reason := strings.TrimSpace(redact.String(d.Reason))
	var useBy any // NULL for a denial
	if d.Approve {
		valid := r.ValidFor
		if valid <= 0 {
			valid = s.ValidFor()
		}
		useBy = now.Add(capValidFor(valid)).Format(tsFormat)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET status=?, decided_by=?, decided_at=?, reason=?, presence_key=?, use_by=?
		WHERE id=? AND status='pending' AND expires_at>?`, string(status), d.By, now.Format(tsFormat), reason, presenceKey, useBy, id, now.Format(tsFormat))
	if err != nil {
		return r, fmt.Errorf("save decision: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Someone else answered, or it expired, in the meantime.
		cur, err := s.Get(ctx, id)
		if err != nil {
			return r, err
		}
		if cur.Status == StatusExpired {
			return cur, ErrExpired
		}
		return cur, ErrAlreadyDecided
	}
	_ = s.event(ctx, s.db, id, d.By, string(status), reason)
	s.wake(id)
	return s.get(ctx, id)
}

// Cancel withdraws a pending request (for example the agent session ended).
func (s *Service) Cancel(ctx context.Context, id, by, reason string) (Record, error) {
	now := s.now().UTC()
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET status='cancelled', decided_by=?, decided_at=?, reason=? WHERE id=? AND status='pending'`,
		by, now.Format(tsFormat), redact.String(reason), id)
	if err != nil {
		return Record{}, fmt.Errorf("cancel approval: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		r, err := s.get(ctx, id)
		if err != nil {
			return Record{}, err
		}
		return r, ErrAlreadyDecided
	}
	_ = s.event(ctx, s.db, id, by, "cancelled", reason)
	s.wake(id)
	return s.get(ctx, id)
}

// Consume marks an approved request as used for the action with digest.
// It succeeds once; every later call fails with ErrConsumed. An approval
// not used before its use-by time fails with ErrLapsed.
func (s *Service) Consume(ctx context.Context, id, digest string) (Record, error) {
	r, err := s.Get(ctx, id)
	if err != nil {
		return Record{}, err
	}
	if r.Status != StatusApproved {
		return r, ErrNotApproved
	}
	if r.Digest != digest {
		return r, ErrDigestMismatch
	}
	if r.ConsumedAt != nil {
		return r, ErrConsumed
	}
	now := s.now().UTC()
	if r.UseBy == nil && r.DecidedAt != nil {
		// Approved before use-by times were recorded: the default applies.
		t := r.DecidedAt.Add(s.opts.ValidFor)
		r.UseBy = &t
	}
	if r.UseBy == nil || r.Lapsed(now) {
		_ = s.event(ctx, s.db, id, "kestiro", "lapsed", "the approval was not used in time")
		return r, ErrLapsed
	}
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET consumed_at=? WHERE id=? AND status='approved' AND consumed_at IS NULL
		AND (use_by IS NULL OR use_by>?)`, now.Format(tsFormat), id, now.Format(tsFormat))
	if err != nil {
		return r, fmt.Errorf("use approval: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if cur, err := s.get(ctx, id); err == nil && cur.ConsumedAt == nil {
			return cur, ErrLapsed // the use-by time passed in the meantime
		}
		return r, ErrConsumed
	}
	_ = s.event(ctx, s.db, id, "kestiro", "used", "")
	return s.get(ctx, id)
}

// Wait blocks until the request is answered or expires, or until max has
// passed (then the record is still pending). max <= 0 waits until expiry.
// Expiry always resolves to a denial.
func (s *Service) Wait(ctx context.Context, id string, max time.Duration) (Record, error) {
	r, err := s.Get(ctx, id)
	if err != nil || r.Final() {
		return r, err
	}
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.waiters[id] = append(s.waiters[id], ch)
	s.mu.Unlock()
	defer s.unwait(id, ch)

	until := r.ExpiresAt
	if max > 0 {
		if d := s.now().Add(max); d.Before(until) {
			until = d
		}
	}
	tick := time.NewTicker(s.opts.PollInterval)
	defer tick.Stop()
	for {
		wait := until.Sub(s.now())
		if wait < 0 {
			wait = 0
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return r, ctx.Err()
		case <-ch:
		case <-tick.C:
		case <-timer.C:
		}
		timer.Stop()
		// Read the clock before the record: Get expires the request with a
		// reading at least this late, so a wait that reached the expiry
		// time always returns the denial, never a request still pending.
		now := s.now()
		r, err = s.Get(ctx, id)
		if err != nil || r.Final() {
			return r, err
		}
		if !now.Before(until) {
			return r, nil
		}
	}
}

func (s *Service) unwait(id string, ch chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.waiters[id]
	for i, c := range list {
		if c == ch {
			s.waiters[id] = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(s.waiters[id]) == 0 {
		delete(s.waiters, id)
	}
}

func (s *Service) wake(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.waiters[id] {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

// Filter narrows List.
type Filter struct {
	Status Status
	Source Source
	Limit  int
}

// List returns requests, newest first. Expired requests are marked first.
func (s *Service) List(ctx context.Context, f Filter) ([]Record, error) {
	if _, err := s.ExpireDue(ctx); err != nil {
		return nil, err
	}
	q := `SELECT ` + cols + ` FROM approvals WHERE 1=1`
	var args []any
	if f.Status != "" {
		q += ` AND status=?`
		args = append(args, string(f.Status))
	}
	if f.Source != "" {
		q += ` AND source=?`
		args = append(args, string(f.Source))
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	q += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list approvals: %w", err)
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("list approvals: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Event is one audit entry of a request.
type Event struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail,omitempty"`
}

// History returns a request's audit trail, oldest first.
func (s *Service) History(ctx context.Context, id string) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at,actor,action,detail FROM approval_events WHERE approval_id=? ORDER BY id`, id)
	if err != nil {
		return nil, fmt.Errorf("read approval history: %w", err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at string
		if err := rows.Scan(&at, &e.Actor, &e.Action, &e.Detail); err != nil {
			return nil, err
		}
		e.At, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, e)
	}
	return out, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
