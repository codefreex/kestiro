// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package notify delivers Kestiro alerts to people and systems: Slack
// (incoming webhooks with Block Kit), email (SMTP with STARTTLS) and outbound
// webhooks signed with the Standard Webhooks scheme. CON-002.
//
// Every piece of text that leaves the machine passes through redact.String
// first, so a secret that ends up in a finding title or a field value is
// masked before Slack, the mail server or a webhook receiver sees it.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Event types sent to channels (06 §4). Receivers should ignore types they
// do not know.
const (
	EventFindingCreated         = "finding.created"
	EventFindingVerified        = "finding.verified"
	EventFindingFixed           = "finding.fixed"
	EventFixPROpened            = "fix.pr_opened"
	EventFixMerged              = "fix.merged"
	EventGuardBlocked           = "guard.blocked"
	EventGuardApprovalRequested = "guard.approval_requested"
	EventGuardKillSwitch        = "guard.kill_switch"
	EventRewindIncidentOpened   = "rewind.incident_opened"
	EventRewindRecoveryApplied  = "rewind.recovery_applied"
	EventShieldAttackBlocked    = "shield.attack_blocked"
	EventMonitorAlert           = "monitor.alert"
	EventAssetChanged           = "asset.changed"
	EventDisclosureSubmitted    = "disclosure.submitted"
	// Something in Disclosure needs a person: a date comes near, a programme
	// changed its rules, the brake was pulled or an attempt was refused.
	EventDisclosureAttention  = "disclosure.attention"
	EventCanaryTriggered      = "canary.triggered"
	EventControlUnhealthy     = "control.unhealthy"
	EventDomeActionTaken      = "dome.action_taken"
	EventDomeActionUndone     = "dome.action_undone"
	EventIncidentClockStarted = "incident.clock_started"
	EventSecretRotated        = "secret.rotated"
	// An approval that is still open shortly before its time runs out, one
	// that ran out (and was denied), and one a person answered.
	EventApprovalReminder = "approval.reminder"
	EventApprovalExpired  = "approval.expired"
	EventApprovalAnswered = "approval.answered"
	EventAdvisoryUrgent   = "advisory.urgent"
	EventIncidentOpened   = "incident.opened"
	EventBudgetWarning    = "budget.warning"
	EventBudgetReached    = "budget.reached"
	EventJobFailed        = "job.failed"
	EventJobPaused        = "job.paused"
	EventJobResult        = "job.result"
	EventRestoreFailed    = "recovery.check_failed"
	EventFindingOverdue   = "finding.due_soon"
	EventAttackSeen       = "attack.seen"
	// A registered site stopped answering, works again, or has a problem that
	// a check from the outside saw (its certificate is about to expire).
	EventServiceDown    = "service.down"
	EventServiceBack    = "service.back"
	EventServiceProblem = "service.problem"
	// EventTest is sent when a person checks that a channel works.
	EventTest = "kestiro.test"
)

const (
	maxTitle            = 150
	maxSummary          = 2900
	maxFieldValue       = 1900
	maxFields           = 10
	defaultTimeout      = 15 * time.Second
	defaultAttempts     = 3
	maxResponseBodyRead = 64 << 10
	retryAfterCap       = 60 * time.Second
	defaultBackoffBase  = 500 * time.Millisecond
	defaultBackoffMax   = 10 * time.Second
	userAgentPrefix     = "kestiro-notify/"
)

var knownEvents = map[string]bool{
	EventFindingCreated: true, EventFindingVerified: true, EventFindingFixed: true,
	EventFixPROpened: true, EventFixMerged: true, EventGuardBlocked: true,
	EventGuardApprovalRequested: true, EventGuardKillSwitch: true,
	EventRewindIncidentOpened: true, EventRewindRecoveryApplied: true,
	EventShieldAttackBlocked: true, EventMonitorAlert: true, EventAssetChanged: true,
	EventDisclosureSubmitted: true, EventDisclosureAttention: true, EventCanaryTriggered: true, EventControlUnhealthy: true,
	EventDomeActionTaken: true, EventDomeActionUndone: true, EventIncidentClockStarted: true,
	EventSecretRotated: true, EventTest: true,
	EventApprovalReminder: true, EventApprovalExpired: true, EventApprovalAnswered: true,
	EventAdvisoryUrgent: true, EventIncidentOpened: true, EventBudgetWarning: true, EventBudgetReached: true,
	EventJobFailed: true, EventJobPaused: true, EventJobResult: true, EventRestoreFailed: true, EventFindingOverdue: true, EventAttackSeen: true,
	EventServiceDown: true, EventServiceBack: true, EventServiceProblem: true,
}

// KnownEvent reports whether t is one of the documented event types.
func KnownEvent(t string) bool { return knownEvents[t] }

// Field is one labelled value shown with an alert.
type Field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Approval turns an alert into a request a person can answer. The buttons
// and links point at the approvals relay, which signs the person in before
// it records the answer; nothing secret is placed in the link.
type Approval struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// AllowStop adds a "Stop agents" action next to Approve and Deny.
	AllowStop bool `json:"allow_stop,omitempty"`
	// NeedsDevice marks a request that only a registered device can approve:
	// a chat message may deny it, never approve it.
	NeedsDevice bool `json:"needs_device,omitempty"`
	// Command is how to answer in a terminal, for people without a link.
	Command string `json:"command,omitempty"`
}

// Event is one alert. Text fields are redacted before delivery.
type Event struct {
	ID       string        `json:"id"`
	Type     string        `json:"type"`
	Time     time.Time     `json:"time"`
	Title    string        `json:"title"`
	Summary  string        `json:"summary,omitempty"`
	Severity core.Severity `json:"severity,omitempty"`
	// FindingSeq, when set, is shown as KST-<n>.
	FindingSeq int64          `json:"finding_seq,omitempty"`
	Fields     []Field        `json:"fields,omitempty"`
	Link       string         `json:"link,omitempty"`
	Approval   *Approval      `json:"approval,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	// Thread ties alerts about one thing together ("approval:apr_1"). A
	// channel that can close or change an earlier message uses it.
	Thread string `json:"thread,omitempty"`
	// Closes says the thing Thread names is over.
	Closes bool `json:"closes,omitempty"`
	// Urgent alerts go out at once, also in quiet hours when the settings
	// allow it, and are not held back for grouping.
	Urgent bool `json:"urgent,omitempty"`
	// Recipients are extra email addresses and Mentions Slack user ids of
	// the people this alert is for (those who may approve).
	Recipients []string `json:"recipients,omitempty"`
	Mentions   []string `json:"mentions,omitempty"`
}

// FindingLabel is the customer-facing finding reference, e.g. "KST-12".
func FindingLabel(seq int64) string {
	if seq <= 0 {
		return ""
	}
	return "KST-" + strconv.FormatInt(seq, 10)
}

// Validate checks the fields every channel relies on.
func (e Event) Validate() error {
	if strings.TrimSpace(e.Type) == "" {
		return errors.New("alert has no event type")
	}
	if !KnownEvent(e.Type) {
		return fmt.Errorf("unknown event type %q", e.Type)
	}
	if strings.TrimSpace(e.Title) == "" {
		return errors.New("alert has no title")
	}
	if e.Approval != nil && strings.TrimSpace(e.Approval.ID) == "" {
		return errors.New("approval request has no id")
	}
	if e.Approval != nil && !safeID(e.Approval.ID) {
		return errors.New("approval id may only contain letters, digits, '-' and '_'")
	}
	return nil
}

func safeID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		ok := c == '-' || c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// Prepared returns a copy with defaults filled in and every text redacted.
// Channels call this; callers never need to.
func (e Event) Prepared(now time.Time) Event {
	out := e
	if out.ID == "" {
		out.ID = core.NewID("msg")
	}
	if out.Time.IsZero() {
		out.Time = now.UTC()
	}
	out.Title = truncate(oneLine(redact.String(e.Title)), maxTitle)
	out.Summary = truncate(redact.String(e.Summary), maxSummary)
	out.Link = redactURL(e.Link)
	if len(e.Fields) > 0 {
		out.Fields = make([]Field, 0, len(e.Fields))
		for i, f := range e.Fields {
			if i >= maxFields {
				break
			}
			out.Fields = append(out.Fields, Field{
				Label: truncate(oneLine(redact.String(f.Label)), 80),
				Value: truncate(redact.String(f.Value), maxFieldValue),
			})
		}
	}
	if e.Data != nil {
		out.Data = redactData(e.Data)
	}
	if e.Approval != nil {
		a := *e.Approval
		out.Approval = &a
	}
	return out
}

// redactData masks every string in Data, at any depth and whatever Go types
// the caller used (structs, typed slices and maps). It first turns Data into
// its JSON form, which is exactly what a receiver gets, so nothing can slip
// past the walk below. Data that cannot be encoded is dropped, not sent.
func redactData(d map[string]any) map[string]any {
	b, err := json.Marshal(d)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var plain map[string]any
	if err := dec.Decode(&plain); err != nil {
		return nil
	}
	out, _ := redactValue(plain).(map[string]any)
	return out
}

// redactValue walks JSON-like values and masks every string.
func redactValue(v any) any {
	switch t := v.(type) {
	case string:
		return redact.String(t)
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[k] = redactValue(x)
		}
		return m
	case []any:
		s := make([]any, len(t))
		for i, x := range t {
			s[i] = redactValue(x)
		}
		return s
	case []string:
		s := make([]string, len(t))
		for i, x := range t {
			s[i] = redact.String(x)
		}
		return s
	case map[string]string:
		m := make(map[string]string, len(t))
		for k, x := range t {
			m[k] = redact.String(x)
		}
		return m
	default:
		return v
	}
}

// redactURL drops credentials and masks secrets in a link; an unparseable
// link is dropped rather than sent.
func redactURL(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		for k, vs := range q {
			for i := range vs {
				vs[i] = redact.String(vs[i])
			}
			q[k] = vs
		}
		u.RawQuery = q.Encode()
	}
	return redact.String(u.String())
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.ReplaceAll(s, "\n", " ")
}

func truncate(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// SeverityText is the plain label for a severity.
func SeverityText(s core.Severity) string {
	switch s {
	case core.SevCritical:
		return "Critical"
	case core.SevHigh:
		return "High"
	case core.SevMedium:
		return "Medium"
	case core.SevLow:
		return "Low"
	case core.SevInfo:
		return "Info"
	}
	return ""
}

// Notifier is one delivery channel.
type Notifier interface {
	// Name identifies the channel in results, e.g. "slack" or "webhook:ops".
	Name() string
	// Send delivers one alert. It returns the number of attempts made.
	Send(ctx context.Context, e Event) (attempts int, err error)
}

// Result is the outcome of one channel delivery.
type Result struct {
	Channel string `json:"channel"`
	EventID string `json:"event_id"`
	OK      bool   `json:"ok"`
	// Skipped is true when the channel does not take this event type (a
	// webhook subscribed to other events); nothing was sent.
	Skipped  bool          `json:"skipped,omitempty"`
	Attempts int           `json:"attempts"`
	Error    string        `json:"error,omitempty"`
	Duration time.Duration `json:"duration_ns"`
}

// Recorder stores delivery results (see DeliveryLog).
type Recorder interface {
	Record(ctx context.Context, e Event, r Result) error
}

// Dispatcher fans an alert out to every channel at once.
type Dispatcher struct {
	Channels []Notifier
	Recorder Recorder
	Now      func() time.Time
}

// Send delivers e to every channel and returns one result per channel, in
// channel order. A failing channel never blocks the others.
func (d *Dispatcher) Send(ctx context.Context, e Event) ([]Result, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	e = e.Prepared(now())
	results := make([]Result, len(d.Channels))
	var wg sync.WaitGroup
	for i, ch := range d.Channels {
		wg.Add(1)
		go func(i int, ch Notifier) {
			defer wg.Done()
			start := time.Now()
			n, err := ch.Send(ctx, e)
			r := Result{Channel: ch.Name(), EventID: e.ID, OK: err == nil, Skipped: err == nil && n == 0, Attempts: n, Duration: time.Since(start)}
			if err != nil {
				r.Error = redact.String(err.Error())
			}
			results[i] = r
		}(i, ch)
	}
	wg.Wait()
	if d.Recorder != nil {
		for _, r := range results {
			if r.Skipped {
				continue
			}
			if err := d.Recorder.Record(ctx, e, r); err != nil {
				return results, fmt.Errorf("record delivery: %w", err)
			}
		}
	}
	var failed []string
	for _, r := range results {
		if !r.OK {
			failed = append(failed, r.Channel)
		}
	}
	if len(failed) > 0 {
		sort.Strings(failed)
		return results, fmt.Errorf("alert not delivered to: %s", strings.Join(failed, ", "))
	}
	return results, nil
}

// checkEndpoint accepts https URLs, and plain http only for this machine
// (local testing and a local relay).
func checkEndpoint(raw, what string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%s is not a valid URL", what)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, fmt.Errorf("%s must use https", what)
		}
	default:
		return nil, fmt.Errorf("%s must use https", what)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s must not contain a user name or password", what)
	}
	return u, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// httpClient returns a client that never follows redirects: a signed or
// secret-bearing request must go only where it was configured to go.
func httpClient(c *http.Client) *http.Client {
	if c != nil {
		cc := *c
		cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if cc.Timeout == 0 {
			cc.Timeout = defaultTimeout
		}
		return &cc
	}
	return &http.Client{
		Timeout:       defaultTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// statusError is a non-2xx HTTP answer.
type statusError struct {
	Code       int
	RetryAfter time.Duration
	What       string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s answered HTTP %d", e.What, e.Code)
}

func retryable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.Code == http.StatusRequestTimeout || se.Code == http.StatusTooManyRequests || se.Code >= 500
	}
	return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, errPermanent)
}

// errPermanent marks failures that a retry cannot fix (bad configuration,
// refused credentials, a server without TLS). It never shows in messages.
var errPermanent = errors.New("permanent failure")

type permanentError struct{ msg string }

func (e *permanentError) Error() string        { return e.msg }
func (e *permanentError) Is(target error) bool { return target == errPermanent }

// IsPermanent reports whether trying the same again cannot help.
func IsPermanent(err error) bool { return errors.Is(err, errPermanent) }

// permanent formats an error that is not retried.
func permanent(format string, args ...any) error {
	return &permanentError{msg: fmt.Sprintf(format, args...)}
}

// retryPolicy controls attempts and waits between them.
type retryPolicy struct {
	Attempts int
	Backoff  func(attempt int) time.Duration
}

func (p retryPolicy) attempts() int {
	if p.Attempts <= 0 {
		return defaultAttempts
	}
	return p.Attempts
}

func (p retryPolicy) wait(attempt int, err error) time.Duration {
	var se *statusError
	if errors.As(err, &se) && se.RetryAfter > 0 {
		return min(se.RetryAfter, retryAfterCap)
	}
	if p.Backoff != nil {
		return p.Backoff(attempt)
	}
	d := defaultBackoffBase << (attempt - 1)
	return min(d, defaultBackoffMax)
}

// do runs send until it succeeds, fails permanently, or attempts run out.
func (p retryPolicy) do(ctx context.Context, send func(attempt int) error) (int, error) {
	var err error
	n := p.attempts()
	for i := 1; i <= n; i++ {
		err = send(i)
		if err == nil {
			return i, nil
		}
		if i == n || !retryable(err) {
			return i, err
		}
		t := time.NewTimer(p.wait(i, err))
		select {
		case <-ctx.Done():
			t.Stop()
			return i, ctx.Err()
		case <-t.C:
		}
	}
	return n, err
}

func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func userAgent() string { return userAgentPrefix + core.Version }
