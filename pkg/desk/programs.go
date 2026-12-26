// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Answer is what a programme's rules say about something. Unknown is never
// read as yes.
type Answer string

const (
	Yes     Answer = "yes"
	No      Answer = "no"
	Unknown Answer = "unknown"
)

// Text says the answer in words.
func (r Rule) Text() string {
	if r.Answer.orUnknown() == Unknown {
		return "not written down"
	}
	return string(r.Answer)
}

func (a Answer) orUnknown() Answer {
	if a == Yes || a == No {
		return a
	}
	return Unknown
}

// Rule is one answer with the programme's own words behind it.
type Rule struct {
	Answer Answer `json:"answer"`
	// Quote is the sentence of the policy that says so.
	Quote string `json:"quote,omitempty"`
	// By is who read it: a person, or "Kestiro" for a no found in the text.
	By string `json:"by,omitempty"`
}

// Safe harbour states: what the programme promises researchers who follow
// its rules.
const (
	HarbourFull    = "full"
	HarbourPartial = "partial"
	HarbourNone    = "none"
	HarbourUnknown = "unknown"
)

// Rules are a programme's rules.
type Rules struct {
	// Automation: may automated tools be used?
	Automation Rule `json:"automation"`
	// AIReports: does the programme take reports made with AI help?
	AIReports Rule `json:"ai_reports"`
	// SafeHarbour and its clause.
	SafeHarbour      string `json:"safe_harbour"`
	SafeHarbourQuote string `json:"safe_harbour_quote,omitempty"`
	SafeHarbourBy    string `json:"safe_harbour_by,omitempty"`
	// Publish: may the finding be made public after the fix?
	Publish Rule `json:"publish"`
	// RatePerSecond is the most requests a second the programme allows.
	RatePerSecond float64 `json:"rate_per_second,omitempty"`
	// UserAgent and Headers identify Kestiro the way the programme asks.
	UserAgent string            `json:"user_agent,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	// NotAccepted are kinds of issues the programme does not take.
	NotAccepted []string `json:"not_accepted,omitempty"`
	PolicyURL   string   `json:"policy_url,omitempty"`
	// Policy is the text the answers were read from. It is untrusted text:
	// it is shown and searched, never followed.
	Policy string `json:"policy,omitempty"`
}

// ScopeItem is one thing the programme names.
type ScopeItem struct {
	// Kind is url, wildcard, host, cidr, repo, package, app or other.
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	InScope bool   `json:"in_scope"`
	Bounty  bool   `json:"bounty,omitempty"`
	// MaxSeverity is the highest severity the programme accepts here.
	MaxSeverity string `json:"max_severity,omitempty"`
	Note        string `json:"note,omitempty"`
	// Ref is the platform's own id of the entry.
	Ref string `json:"ref,omitempty"`
}

// Contact is a way to reach a vendor.
type Contact struct {
	Kind   string `json:"kind"` // email, url
	Value  string `json:"value"`
	Source string `json:"source,omitempty"`
}

// Authorization is a person's decision that the programme's written
// permission covers testing with Kestiro.
type Authorization struct {
	By        string    `json:"by"`
	At        time.Time `json:"at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Quote is the sentence that allows it, SafeHarbour the clause that
	// protects the tester. Both are the programme's words.
	Quote       string `json:"quote"`
	SafeHarbour string `json:"safe_harbour"`
	// ScopeDigest is the scope and rules that were confirmed.
	ScopeDigest string `json:"scope_digest"`
	ApprovalID  string `json:"approval_id"`
	Device      string `json:"device"`
}

// Change is a difference found when a programme was read again. Until a
// person has looked at it, nothing is tested in that programme.
type Change struct {
	At      time.Time   `json:"at"`
	Added   []ScopeItem `json:"added,omitempty"`
	Removed []ScopeItem `json:"removed,omitempty"`
	Rules   []string    `json:"rules,omitempty"`
}

// Program states.
const (
	ProgramActive = "active"
	ProgramClosed = "closed"
)

// Program is one bug bounty programme, vendor policy or maintainer.
type Program struct {
	ID       string   `json:"id"`
	Platform Platform `json:"platform"`
	Handle   string   `json:"handle"`
	Name     string   `json:"name"`
	URL      string   `json:"url,omitempty"`
	// SubmitURL is the page where the person submits a report.
	SubmitURL string      `json:"submit_url,omitempty"`
	State     string      `json:"state"`
	StateNote string      `json:"state_note,omitempty"`
	Rules     Rules       `json:"rules"`
	Scope     []ScopeItem `json:"scope"`
	Contacts  []Contact   `json:"contacts,omitempty"`
	// Source is how it was read: api, file, page or manual.
	Source        string         `json:"source"`
	SourceRef     string         `json:"source_ref,omitempty"`
	SyncedAt      *time.Time     `json:"synced_at,omitempty"`
	SyncError     string         `json:"sync_error,omitempty"`
	ExpiresAt     *time.Time     `json:"expires_at,omitempty"` // of a security.txt file
	Change        *Change        `json:"change,omitempty"`
	Authorization *Authorization `json:"authorization,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	CreatedBy     string         `json:"created_by"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

// AuthorizationDays is how long a confirmation holds, at most.
const AuthorizationDays = 90

// SyncEvery is how old a programme's scope may be before nothing is tested.
const SyncEvery = 24 * time.Hour

func (p *Program) digest() string {
	type item struct {
		K, V string
		In   bool
	}
	var items []item
	for _, i := range p.Scope {
		items = append(items, item{i.Kind, strings.ToLower(i.Value), i.InScope})
	}
	sort.Slice(items, func(a, b int) bool {
		if items[a].V != items[b].V {
			return items[a].V < items[b].V
		}
		return items[a].K < items[b].K
	})
	r := p.Rules
	return approvals.ActionDigest("programme", p.Platform, p.Handle, items, r.Automation.Answer, r.AIReports.Answer, r.SafeHarbour, r.RatePerSecond, r.UserAgent, r.Headers)
}

func (s *Service) saveProgram(ctx context.Context, p *Program) error {
	p.UpdatedAt = s.now().Truncate(time.Millisecond)
	if p.Scope == nil {
		p.Scope = []ScopeItem{}
	}
	b, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("save the programme: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO desk_programs(id,platform,handle,data,created_at,updated_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at`,
		p.ID, string(p.Platform), strings.ToLower(p.Handle), string(b), fmtTime(p.CreatedAt), fmtTime(p.UpdatedAt)); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return core.Usage("%s on %s is already in the list", p.Handle, PlatformName(p.Platform))
		}
		return fmt.Errorf("save the programme: %w", err)
	}
	return nil
}

func scanProgram(row interface{ Scan(...any) error }) (*Program, error) {
	var data string
	if err := row.Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read the programme: %w", err)
	}
	var p Program
	if err := json.Unmarshal([]byte(data), &p); err != nil {
		return nil, fmt.Errorf("read the programme: %w", err)
	}
	return &p, nil
}

// Program returns one programme by id or by "platform/handle".
func (s *Service) Program(ctx context.Context, ref string) (*Program, error) {
	if pl, h, ok := strings.Cut(ref, "/"); ok {
		p, known := ParsePlatform(pl)
		if !known {
			return nil, ErrNotFound
		}
		return scanProgram(s.db.QueryRowContext(ctx, `SELECT data FROM desk_programs WHERE platform=? AND handle=?`, string(p), strings.ToLower(h)))
	}
	return scanProgram(s.db.QueryRowContext(ctx, `SELECT data FROM desk_programs WHERE id=?`, ref))
}

// Programs lists every programme by name.
func (s *Service) Programs(ctx context.Context) ([]Program, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM desk_programs ORDER BY platform, handle`)
	if err != nil {
		return nil, fmt.Errorf("read the programmes: %w", err)
	}
	defer rows.Close()
	out := []Program{}
	for rows.Next() {
		p, err := scanProgram(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

var handleRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@+/\-]{0,199}$`)

// clean checks and trims what an import or a person gave.
func (p *Program) clean() error {
	if _, ok := platformInfo(p.Platform); !ok {
		return core.Usage("%q is not a platform Kestiro knows", p.Platform)
	}
	p.Handle = strings.TrimSpace(p.Handle)
	if p.Handle == "" {
		return core.Usage("give the programme a short name, in Latin letters and digits")
	}
	if !handleRe.MatchString(p.Handle) {
		return core.Usage("%q is not a programme name", clip(p.Handle, 80))
	}
	if p.Name = oneLine(p.Name, 200); p.Name == "" {
		p.Name = p.Handle
	}
	for _, u := range []*string{&p.URL, &p.SubmitURL, &p.Rules.PolicyURL} {
		*u = strings.TrimSpace(*u)
		if *u == "" {
			continue
		}
		x, err := url.Parse(*u)
		if err != nil || x.Scheme != "https" || x.Host == "" || x.User != nil {
			*u = ""
		}
	}
	if len(p.Scope) > 5000 {
		return core.Usage("the scope has more than 5,000 entries")
	}
	p.Rules.Policy = clip(redact.String(p.Rules.Policy), maxPolicy)
	r := &p.Rules
	r.Automation.Answer, r.AIReports.Answer, r.Publish.Answer = r.Automation.Answer.orUnknown(), r.AIReports.Answer.orUnknown(), r.Publish.Answer.orUnknown()
	for _, q := range []*string{&r.Automation.Quote, &r.AIReports.Quote, &r.Publish.Quote, &r.SafeHarbourQuote} {
		*q = oneLine(*q, 1000)
	}
	// A yes is only one in the programme's own words, wherever it came from.
	for _, a := range []*Rule{&r.Automation, &r.AIReports, &r.Publish} {
		if a.Answer == Yes && len(a.Quote) < 10 {
			*a = Rule{Answer: Unknown}
		}
	}
	switch {
	case r.SafeHarbour == HarbourNone:
	case (r.SafeHarbour == HarbourFull || r.SafeHarbour == HarbourPartial) && len(r.SafeHarbourQuote) >= 10:
	default:
		r.SafeHarbour = HarbourUnknown
	}
	if r.RatePerSecond < 0 || r.RatePerSecond > 50 {
		return core.Usage("the request rate must be between 0 and 50 a second")
	}
	r.UserAgent = oneLine(r.UserAgent, 200)
	for k, v := range r.Headers {
		if !headerRe.MatchString(k) || strings.ContainsAny(v, "\r\n") || len(v) > 300 {
			return core.Usage("%q is not a request header Kestiro can send", clip(k, 60))
		}
		switch strings.ToLower(k) {
		case "host", "authorization", "cookie", "content-length", "transfer-encoding", "connection":
			return core.Usage("the %s header cannot be set here", k)
		}
	}
	for i := range p.Scope {
		it := &p.Scope[i]
		it.Value, it.Note, it.MaxSeverity = strings.TrimSpace(it.Value), oneLine(it.Note, 500), strings.ToLower(strings.TrimSpace(it.MaxSeverity))
		if it.Value == "" || len(it.Value) > 500 {
			return core.Usage("a scope entry is empty or too long")
		}
		if it.Kind == "" {
			it.Kind = scopeKind(it.Value)
		}
	}
	if p.State == "" {
		p.State = ProgramActive
	}
	return nil
}

var headerRe = regexp.MustCompile(`^[A-Za-z0-9\-]{1,60}$`)

var notHandle = regexp.MustCompile(`[^a-z0-9]+`)

// handleOf makes the short name of a programme that was given none.
func handleOf(name string) string {
	return strings.Trim(clip(notHandle.ReplaceAllString(strings.ToLower(name), "-"), 60), "-")
}

// AddProgram stores a programme a person typed in.
func (s *Service) AddProgram(ctx context.Context, p Program, by string) (*Program, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	p.Source = ImportHand
	p.Authorization, p.Change = nil, nil
	if p.Handle = strings.TrimSpace(p.Handle); p.Handle == "" {
		p.Handle = handleOf(p.Name)
	}
	stamp := func(r *Rule) {
		if r.Answer != "" && r.Answer != Unknown {
			r.By = by
		}
	}
	stamp(&p.Rules.Automation)
	stamp(&p.Rules.AIReports)
	stamp(&p.Rules.Publish)
	return s.upsertProgram(ctx, p, by)
}

// upsertProgram stores an imported programme. For one that is already there
// it keeps what a person decided and notes what changed.
func (s *Service) upsertProgram(ctx context.Context, p Program, by string) (*Program, error) {
	if err := s.requireOn(ctx); err != nil {
		return nil, err
	}
	readRules(&p.Rules)
	if err := p.clean(); err != nil {
		return nil, err
	}
	now := timePtr(s.now())
	old, err := s.Program(ctx, string(p.Platform)+"/"+p.Handle)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if old == nil {
		p.ID, p.CreatedAt, p.CreatedBy, p.SyncedAt = core.NewID("prg"), *now, by, now
		if err := s.saveProgram(ctx, &p); err != nil {
			return nil, err
		}
		return &p, s.record(ctx, by, "programme_added", p.ID, map[string]any{"platform": p.Platform, "programme": p.Handle, "scope": len(p.Scope), "source": p.Source})
	}
	// What a person read in the policy stays until the text says no.
	keep := func(cur *Rule, was Rule) {
		if cur.Answer != No && was.By != "" && was.By != readerName {
			*cur = was
		}
	}
	keep(&p.Rules.Automation, old.Rules.Automation)
	keep(&p.Rules.AIReports, old.Rules.AIReports)
	keep(&p.Rules.Publish, old.Rules.Publish)
	if old.Rules.SafeHarbourBy != "" && p.Rules.SafeHarbour != HarbourNone {
		p.Rules.SafeHarbour, p.Rules.SafeHarbourQuote, p.Rules.SafeHarbourBy = old.Rules.SafeHarbour, old.Rules.SafeHarbourQuote, old.Rules.SafeHarbourBy
	}
	if p.Rules.RatePerSecond == 0 {
		p.Rules.RatePerSecond = old.Rules.RatePerSecond
	}
	if p.Rules.UserAgent == "" {
		p.Rules.UserAgent = old.Rules.UserAgent
	}
	if len(p.Rules.Headers) == 0 {
		p.Rules.Headers = old.Rules.Headers
	}
	ch := diffPrograms(old, &p, *now)
	p.ID, p.CreatedAt, p.CreatedBy, p.SyncedAt, p.Authorization = old.ID, old.CreatedAt, old.CreatedBy, now, old.Authorization
	p.Change = mergeChange(old.Change, ch)
	if err := s.saveProgram(ctx, &p); err != nil {
		return nil, err
	}
	if ch != nil {
		if err := s.record(ctx, by, "programme_changed", p.ID, map[string]any{"added": len(ch.Added), "removed": len(ch.Removed), "rules": ch.Rules}); err != nil {
			return nil, err
		}
		s.alert(ctx, Alert{Kind: "programme_changed", Title: p.Name + " changed its rules or scope",
			Body: "Nothing is tested in this programme until you have looked at the change.", Severity: core.SevMedium, Subject: p.ID})
	}
	return &p, nil
}

func diffPrograms(old, cur *Program, at time.Time) *Change {
	key := func(i ScopeItem) string { return fmt.Sprintf("%s|%s|%t", i.Kind, strings.ToLower(i.Value), i.InScope) }
	was, is := map[string]bool{}, map[string]bool{}
	for _, i := range old.Scope {
		was[key(i)] = true
	}
	c := &Change{At: at}
	for _, i := range cur.Scope {
		is[key(i)] = true
		if !was[key(i)] {
			c.Added = append(c.Added, i)
		}
	}
	for _, i := range old.Scope {
		if !is[key(i)] {
			c.Removed = append(c.Removed, i)
		}
	}
	say := func(name string, a, b any) {
		if fmt.Sprint(a) != fmt.Sprint(b) {
			c.Rules = append(c.Rules, fmt.Sprintf("%s: %v, was %v", name, b, a))
		}
	}
	say("Automated tools", old.Rules.Automation.Answer, cur.Rules.Automation.Answer)
	say("Reports made with AI help", old.Rules.AIReports.Answer, cur.Rules.AIReports.Answer)
	say("Safe harbour", old.Rules.SafeHarbour, cur.Rules.SafeHarbour)
	say("Requests a second", old.Rules.RatePerSecond, cur.Rules.RatePerSecond)
	say("Programme", old.State, cur.State)
	if len(c.Added)+len(c.Removed)+len(c.Rules) == 0 {
		return nil
	}
	return c
}

func mergeChange(old, cur *Change) *Change {
	switch {
	case cur == nil:
		return old
	case old == nil:
		return cur
	}
	return &Change{At: cur.At, Added: append(old.Added, cur.Added...), Removed: append(old.Removed, cur.Removed...), Rules: append(old.Rules, cur.Rules...)}
}

// RulesEdit is what a person writes down after reading a policy. Nil fields
// stay as they are.
type RulesEdit struct {
	Automation       *Rule             `json:"automation,omitempty"`
	AIReports        *Rule             `json:"ai_reports,omitempty"`
	Publish          *Rule             `json:"publish,omitempty"`
	SafeHarbour      *string           `json:"safe_harbour,omitempty"`
	SafeHarbourQuote *string           `json:"safe_harbour_quote,omitempty"`
	RatePerSecond    *float64          `json:"rate_per_second,omitempty"`
	UserAgent        *string           `json:"user_agent,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
}

// SetRules writes down what a person read in a programme's policy. A yes
// needs the sentence that says so. Changing a rule ends the confirmation to
// test.
func (s *Service) SetRules(ctx context.Context, id string, e RulesEdit, by string) (*Program, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	p, err := s.Program(ctx, id)
	if err != nil {
		return nil, err
	}
	before := p.digest()
	set := func(dst *Rule, src *Rule, what string) error {
		if src == nil {
			return nil
		}
		r := *src
		r.Answer, r.Quote, r.By = r.Answer.orUnknown(), strings.TrimSpace(r.Quote), by
		if r.Answer == Yes && len(r.Quote) < 10 {
			return core.Usage("copy the sentence of the policy that allows %s", what)
		}
		*dst = r
		return nil
	}
	if err := set(&p.Rules.Automation, e.Automation, "automated tools"); err != nil {
		return nil, err
	}
	if err := set(&p.Rules.AIReports, e.AIReports, "reports made with AI help"); err != nil {
		return nil, err
	}
	if err := set(&p.Rules.Publish, e.Publish, "publishing"); err != nil {
		return nil, err
	}
	if e.SafeHarbourQuote != nil {
		p.Rules.SafeHarbourQuote = strings.TrimSpace(*e.SafeHarbourQuote)
	}
	if e.SafeHarbour != nil {
		p.Rules.SafeHarbour, p.Rules.SafeHarbourBy = *e.SafeHarbour, by
		if (*e.SafeHarbour == HarbourFull || *e.SafeHarbour == HarbourPartial) && len(p.Rules.SafeHarbourQuote) < 10 {
			return nil, core.Usage("copy the safe harbour clause of the policy")
		}
	}
	if e.RatePerSecond != nil {
		p.Rules.RatePerSecond = *e.RatePerSecond
	}
	if e.UserAgent != nil {
		p.Rules.UserAgent = *e.UserAgent
	}
	if e.Headers != nil {
		p.Rules.Headers = e.Headers
	}
	if err := p.clean(); err != nil {
		return nil, err
	}
	if p.digest() != before {
		p.Authorization = nil
	}
	if err := s.saveProgram(ctx, p); err != nil {
		return nil, err
	}
	return p, s.record(ctx, by, "programme_rules", p.ID, map[string]any{"automation": p.Rules.Automation, "ai_reports": p.Rules.AIReports, "safe_harbour": p.Rules.SafeHarbour, "publish": p.Rules.Publish})
}

// AuthorizeRequest is a person's confirmation that the written permission of
// a programme covers testing with Kestiro.
type AuthorizeRequest struct {
	// Quote is the sentence that allows automated testing.
	Quote string `json:"quote"`
	// SafeHarbour is the clause that protects the tester.
	SafeHarbour string `json:"safe_harbour"`
	Days        int    `json:"days"`
}

// Authorize records the confirmation (GAP-048). It needs the person's
// device: the first call returns *approvals.NeedsDevice, the second carries
// the approval id.
func (s *Service) Authorize(ctx context.Context, id string, r AuthorizeRequest, approvalID, by string) (*Program, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	p, err := s.Program(ctx, id)
	if err != nil {
		return nil, err
	}
	r.Quote, r.SafeHarbour = oneLine(r.Quote, 1000), oneLine(r.SafeHarbour, 1000)
	if r.Days == 0 {
		r.Days = 30
	}
	switch {
	case p.State != ProgramActive:
		return nil, core.Refused("%s is %s, so nothing is tested there", p.Name, p.State)
	case p.Rules.Automation.Answer == No:
		return nil, core.Refused("%s does not allow automated tools: %q", p.Name, p.Rules.Automation.Quote)
	case p.Rules.Automation.Answer != Yes:
		return nil, core.Refused("write down first whether %s allows automated tools, with the sentence that says so", p.Name)
	case p.Rules.SafeHarbour != HarbourFull && p.Rules.SafeHarbour != HarbourPartial:
		return nil, core.Refused("%s has no written safe harbour on record, so it cannot be chosen for testing", p.Name)
	case p.Change != nil:
		return nil, core.Refused("look at what changed in %s first", p.Name)
	case len(r.Quote) < 10 || len(r.SafeHarbour) < 10:
		return nil, core.Usage("give the sentence that allows automated testing and the safe harbour clause, in the programme's own words")
	case r.Days < 1 || r.Days > AuthorizationDays:
		return nil, core.Usage("a confirmation holds between 1 and %d days", AuthorizationDays)
	case !p.hasLiveScope():
		return nil, core.Refused("%s names no website, host or address that can be tested", p.Name)
	}
	digest := p.digest()
	rec, err := s.o.Approvals.Confirmed(ctx, approvals.Request{Source: approvals.SourceDisclosure, Kind: "programme", Who: requester,
		What: "Confirm that " + p.Name + " allows testing with Kestiro", Target: fmt.Sprintf("%s, %s in scope, for %d days", PlatformName(p.Platform), countWord(p.inScope(), "entry", "entries"), r.Days),
		Undo:   "Take the permission back at any time",
		Digest: approvals.ActionDigest("programme", p.ID, digest, r.Quote, r.SafeHarbour, r.Days), Data: map[string]any{"program_id": p.ID}}, approvalID)
	if err != nil {
		return nil, err
	}
	if rec.PresenceKey == "" {
		return nil, core.Refused("this needs a confirmation on your own device")
	}
	now := s.now().Truncate(time.Millisecond)
	p.Authorization = &Authorization{By: rec.DecidedBy, At: now, ExpiresAt: now.AddDate(0, 0, r.Days), Quote: r.Quote, SafeHarbour: r.SafeHarbour, ScopeDigest: digest, ApprovalID: rec.ID, Device: rec.PresenceKey}
	if err := s.saveProgram(ctx, p); err != nil {
		return nil, err
	}
	return p, s.record(ctx, by, "programme_authorized", p.ID, map[string]any{"until": p.Authorization.ExpiresAt, "quote": r.Quote, "safe_harbour": r.SafeHarbour, "device": rec.PresenceKey})
}

// Revoke takes the permission to test back at once.
func (s *Service) Revoke(ctx context.Context, id, by string) (*Program, error) {
	return s.editProgram(ctx, id, by, "programme_revoked", func(p *Program) error { p.Authorization = nil; return nil })
}

// AcceptChange is a person saying they have read what changed. The
// permission to test has to be confirmed again when scope or rules differ
// from what was confirmed.
func (s *Service) AcceptChange(ctx context.Context, id, by string) (*Program, error) {
	return s.editProgram(ctx, id, by, "programme_change_seen", func(p *Program) error {
		p.Change = nil
		if p.Authorization != nil && p.Authorization.ScopeDigest != p.digest() {
			p.Authorization = nil
		}
		return nil
	})
}

// RemoveProgram deletes a programme nothing was reported to.
func (s *Service) RemoveProgram(ctx context.Context, id, by string) error {
	by, err := person(by)
	if err != nil {
		return err
	}
	p, err := s.Program(ctx, id)
	if err != nil {
		return err
	}
	rs, err := s.Reports(ctx, ReportFilter{})
	if err != nil {
		return err
	}
	for _, r := range rs {
		if r.ProgramID == p.ID {
			return core.Refused("there are reports for %s, so its record stays", p.Name)
		}
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM desk_programs WHERE id=?`, p.ID); err != nil {
		return fmt.Errorf("remove the programme: %w", err)
	}
	return s.record(ctx, by, "programme_removed", p.ID, map[string]any{"programme": p.Handle, "platform": p.Platform})
}

func (s *Service) editProgram(ctx context.Context, id, by, kind string, f func(*Program) error) (*Program, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	p, err := s.Program(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := f(p); err != nil {
		return nil, err
	}
	if err := s.saveProgram(ctx, p); err != nil {
		return nil, err
	}
	return p, s.record(ctx, by, kind, p.ID, map[string]any{"programme": p.Handle, "note": p.StateNote})
}

func (s *Service) requireOn(ctx context.Context) error {
	on, err := s.On(ctx)
	if err != nil {
		return err
	}
	if !on {
		return core.Refused("disclosure is off. Turn it on first (kestiro disclose on)")
	}
	return nil
}

func (p *Program) inScope() int {
	n := 0
	for _, i := range p.Scope {
		if i.InScope {
			n++
		}
	}
	return n
}

// TestUntil says until when tests are allowed; false when they are not. The
// check of each address looks closer (CheckTarget).
func (p *Program) TestUntil(now time.Time) (time.Time, bool) {
	a := p.Authorization
	if a == nil || p.State != ProgramActive || p.Change != nil || !now.Before(a.ExpiresAt) || a.ScopeDigest != p.digest() {
		return time.Time{}, false
	}
	return a.ExpiresAt, true
}

func (p *Program) hasLiveScope() bool {
	for _, i := range p.Scope {
		if i.InScope && (i.Kind == "url" || i.Kind == "host" || i.Kind == "wildcard" || i.Kind == "cidr") {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Reading a policy text. Kestiro can find a no; only a person can write yes.

// readerName marks a rule that Kestiro found in the text.
const readerName = "Kestiro"

// requester is who asks for a person's confirmation.
const requester = "Kestiro"

// aiWord is how policies name a writing machine.
const aiWord = `(ai|a\.i\.|llms?|genai|chatgpt|gpt|machine[- ](generated|written|made)|artificial intelligence|(large )?language models?)`

var (
	noAutomation = regexp.MustCompile(`(?i)(\bno\b[^.\n]{0,40}\b(automated|automatic|scanners?|scanning tools?)\b|` +
		`\b(automated|automatic|scanners?)\b[^.\n]{0,60}\b(not (be )?(allowed|permitted|accepted|authori[sz]ed|used)|disallowed|prohibited|forbidden|strictly out|out of scope|(blocked|banned))\b|` +
		`\b(do not|don't|never|must not|may not|cannot|refrain|avoid|abstain|without)\b[^.\n]{0,60}\b(automated|automatic|scanners?)\b|\b(only manual|manual (testing|tests|research) only)\b)`)
	noAIReports = regexp.MustCompile(`(?i)(\b` + aiWord + `\b[^.\n]{0,100}\b(not (be )?(allowed|accepted|permitted|welcome|reviewed|considered|read)|reject(ed)?|closed|ban(ned)?|prohibited|ignored?|forbidden|refused?|unacceptable|unwelcome|discarded|deleted)\b|` +
		`\b(do not|don't|never|must not|no|not (accept|want|take)|refrain|avoid|close|reject|refuse|ignore|ban|forbid|prohibit|decline|discard|delete)\b[^.\n]{0,60}\b` + aiWord + `\b[^.\n]{0,30}\b(generated|written|assisted|produced|created|made|reports?|slop|submissions?|findings|content|tools?|models?)\b|` +
		`\b(do not|don't|never|must not|not accept|reject|refuse|close|ignore|ban)\b[^.\n]{0,60}\b(reports?|submissions?|findings|content)\b[^.\n]{0,40}\b` + aiWord + `\b)`)
	noPublish   = regexp.MustCompile(`(?i)(\b(do not|don't|must not|may not|never)\b[^.\n]{0,40}\b(publicly )?(disclos\w+|publish\w*)\b|\bpublic disclosure\b[^.\n]{0,40}\b(not (allowed|permitted)|prohibited|forbidden)\b|\bnon-?disclosure\b)`)
	harbourText = regexp.MustCompile(`(?i)(safe harbou?r|will not (pursue|initiate|take|bring)[^.\n]{0,60}(legal|law|action|claim)|consider[^.\n]{0,60}(authori[sz]ed|good faith))`)
)

// sentenceOf returns the sentence around a match, on one line.
func sentenceOf(text string, loc []int) string {
	start, end := loc[0], loc[1]
	for start > 0 && !strings.ContainsRune(".\n!?", rune(text[start-1])) && loc[0]-start < 300 {
		start--
	}
	for end < len(text) && !strings.ContainsRune(".\n!?", rune(text[end])) && end-loc[1] < 300 {
		end++
	}
	return oneLine(strings.ToValidUTF8(text[start:end], ""), 500)
}

// readRules looks for a no in the policy text, and for the safe harbour
// clause to show to the person.
func readRules(r *Rules) {
	find := func(re *regexp.Regexp) string {
		if loc := re.FindStringIndex(r.Policy); loc != nil {
			return sentenceOf(r.Policy, loc)
		}
		return ""
	}
	if q := find(noAutomation); q != "" && r.Automation.Answer != No {
		r.Automation = Rule{Answer: No, Quote: q, By: readerName}
	}
	if q := find(noAIReports); q != "" && r.AIReports.Answer != No {
		r.AIReports = Rule{Answer: No, Quote: q, By: readerName}
	}
	if q := find(noPublish); q != "" && r.Publish.Answer != No {
		r.Publish = Rule{Answer: No, Quote: q, By: readerName}
	}
	if q := find(harbourText); q != "" && r.SafeHarbourQuote == "" {
		r.SafeHarbourQuote = q
	}
}

// ---------------------------------------------------------------------------
// Text helpers.

func clip(v string, n int) string {
	if len(v) <= n {
		return v
	}
	return strings.ToValidUTF8(v[:n], "")
}

// oneLine folds white space and control characters away.
func oneLine(v string, n int) string {
	v = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, v)
	return clip(strings.Join(strings.Fields(v), " "), n)
}

func countWord(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
