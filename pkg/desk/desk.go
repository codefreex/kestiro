// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package desk runs coordinated disclosure for flaws Kestiro finds in
// open-source code and inside bug bounty programmes.
//
// Three rules hold everywhere in this package:
//
//   - Nothing leaves this computer without a person. A report, a CVE request,
//     an offered fix and a public page are each released by one person, for
//     one reviewed item, with a confirmation on that person's own device
//     (release.go). There is no other way out: no job, no agent, no bulk
//     action and no key can release anything.
//   - Nothing is tested outside a programme's written permission (scope.go).
//   - Findings from your own projects are never here. The package has its own
//     database and its own folder, is given no handle to the main database,
//     and only reads findings of copies it fetched itself (research.go).
package desk

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("desk", 1, `
CREATE TABLE desk_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE desk_programs(
	id TEXT PRIMARY KEY,
	platform TEXT NOT NULL,
	handle TEXT NOT NULL,
	data TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(platform, handle)
);
CREATE TABLE desk_copies(
	id TEXT PRIMARY KEY,
	repo TEXT NOT NULL,
	state TEXT NOT NULL,
	data TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX desk_copies_repo ON desk_copies(repo);
CREATE TABLE desk_reports(
	id TEXT PRIMARY KEY,
	source_key TEXT NOT NULL UNIQUE,
	platform TEXT NOT NULL,
	state TEXT NOT NULL,
	sent_at TEXT,
	outcome TEXT NOT NULL DEFAULT '',
	outcome_at TEXT,
	data TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX desk_reports_state ON desk_reports(state, created_at);
CREATE INDEX desk_reports_sent ON desk_reports(platform, sent_at);
CREATE TABLE desk_pauses(
	id TEXT PRIMARY KEY,
	scope TEXT NOT NULL,
	kind TEXT NOT NULL,
	reason TEXT NOT NULL,
	paused_at TEXT NOT NULL,
	paused_by TEXT NOT NULL,
	lifted_at TEXT,
	lifted_by TEXT,
	lift_reason TEXT
);
CREATE TABLE desk_log(
	seq INTEGER PRIMARY KEY,
	at TEXT NOT NULL,
	actor TEXT NOT NULL,
	kind TEXT NOT NULL,
	subject TEXT NOT NULL,
	detail TEXT NOT NULL,
	prev TEXT NOT NULL,
	hash TEXT NOT NULL
);
CREATE INDEX desk_log_subject ON desk_log(subject, seq);
`)
	store.Register("desk", 2, `
CREATE TABLE desk_tries(
	id TEXT PRIMARY KEY,
	report_id TEXT NOT NULL,
	platform TEXT NOT NULL,
	at TEXT NOT NULL,
	ended INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX desk_tries_at ON desk_tries(platform, at);
CREATE INDEX desk_tries_report ON desk_tries(report_id, ended);
`)
}

// Limits.
const (
	// MinConfidence is the least confidence a finding needs to be drafted.
	MinConfidence = 0.85
	// DeadlineDays is the time a vendor has from the day a report is sent.
	DeadlineDays = 90
	// MaxExtensionDays is the longest a deadline can be moved, in total.
	MaxExtensionDays = 90
	// maxPolicy is how much of a programme's policy text is kept.
	maxPolicy = 64 << 10
	maxImport = 4 << 20
)

// Keys reads the person's own platform tokens. Names start with KeyPrefix.
type Keys interface {
	Lookup(name string, env ...string) (secret, source string, err error)
}

// KeyPrefix starts the key store names used here, e.g. "disclose-hackerone".
const KeyPrefix = "disclose-"

// Completer is the model call used to improve wording (package router).
type Completer interface {
	Complete(ctx context.Context, req router.Request) (*router.Result, error)
}

// Mailer sends one composed message. Without one, mail is prepared as a file
// that the person sends from their own mail program.
type Mailer interface {
	From() string
	// SendMail returns an error made with MaybeSent when the whole message
	// went out and only the server's last answer is missing.
	SendMail(ctx context.Context, to []string, msg []byte) error
}

// Alert is something the person has to hear about.
type Alert struct {
	Kind     string        `json:"kind"`
	Title    string        `json:"title"`
	Body     string        `json:"body"`
	Severity core.Severity `json:"severity"`
	Subject  string        `json:"subject,omitempty"`
}

// Endpoints are the addresses of the platforms' published interfaces. Tests
// point them at local servers.
type Endpoints struct {
	HackerOne string
	Intigriti string
	YesWeHack string
	GitHub    string
}

func (e Endpoints) withDefaults() Endpoints {
	def := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
		*p = strings.TrimRight(*p, "/")
	}
	def(&e.HackerOne, "https://api.hackerone.com")
	def(&e.Intigriti, "https://api.intigriti.com/external/researcher")
	def(&e.YesWeHack, "https://api.yeswehack.com")
	def(&e.GitHub, "https://api.github.com")
	return e
}

// Options configure Open.
type Options struct {
	// Dir is the folder of this package: its database, local copies, proofs
	// and prepared pages. Usually <home>/disclosure.
	Dir string
	// DB replaces the database in Dir (tests).
	DB *store.DB
	// Trusted are the keys a proof may be signed with.
	Trusted []ed25519.PublicKey
	// Approvals asks for and checks the person's confirmation.
	Approvals *approvals.Service
	// Stopped reports whether Stop agents is on.
	Stopped func() (reason string, on bool)
	// OwnRepo reports whether a repository belongs to one of the user's own
	// projects. Those are refused here. It answers yes or no and gives this
	// package nothing else to read.
	OwnRepo func(ctx context.Context, repo string) (bool, error)
	Keys    Keys
	Getenv  func(string) string
	HTTP    *http.Client
	Endpoints
	// Resolver and Dial are used for programme websites (security.txt) and
	// for the address a scope check pins. Tests replace them.
	Resolver assets.Resolver
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	TLS      *tls.Config
	// GitAllow lists the protocols a copy may be fetched with (https).
	GitAllow string
	// CloneFrom maps a repository to the place Git fetches it from (tests).
	CloneFrom  func(repo string) string
	Advisories Advisories
	Model      Completer
	ModelName  string
	Mail       Mailer
	Alert      func(ctx context.Context, a Alert)
	Now        func() time.Time
	Logf       func(format string, a ...any)
}

// Service is the disclosure workspace.
type Service struct {
	o     Options
	db    *store.DB
	fnd   *findings.Store
	ownDB bool

	mu    sync.Mutex // one release or state change at a time
	logMu sync.Mutex
	runMu sync.Mutex // one research run at a time
}

// Open opens the disclosure workspace in o.Dir.
func Open(ctx context.Context, o Options) (*Service, error) {
	if o.Dir == "" {
		return nil, errors.New("desk: a folder is required")
	}
	if o.Approvals == nil {
		return nil, errors.New("desk: the approvals service is required")
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, fmt.Errorf("disclosure folder: %w", err)
	}
	o.Dir = dir
	for _, d := range []string{dir, filepath.Join(dir, "copies"), filepath.Join(dir, "proofs")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create the disclosure folder: %w", err)
		}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if o.CloneFrom == nil {
		o.CloneFrom = func(repo string) string { return repo }
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.GitAllow == "" {
		o.GitAllow = "https"
	}
	if o.Stopped == nil {
		o.Stopped = func() (string, bool) { return "", false }
	}
	o.Endpoints = o.Endpoints.withDefaults()
	s := &Service{o: o, db: o.DB}
	if s.db == nil {
		if s.db, err = store.Open(ctx, filepath.Join(dir, "disclosure.db")); err != nil {
			return nil, err
		}
		s.ownDB = true
	}
	s.fnd = findings.New(s.db, findings.Options{Trusted: o.Trusted, Now: o.Now})
	return s, nil
}

// Close closes the database when Open made it.
func (s *Service) Close() error {
	if s.ownDB {
		return s.db.Close()
	}
	return nil
}

// DB is this package's own database, for the engines that work on a copy.
func (s *Service) DB() *store.DB { return s.db }

// Dir is the folder of this package.
func (s *Service) Dir() string { return s.o.Dir }

// ProofDir is where proofs of copies are kept.
func (s *Service) ProofDir() string { return filepath.Join(s.o.Dir, "proofs") }

func (s *Service) now() time.Time { return s.o.Now().UTC() }

func (s *Service) logf(format string, a ...any) {
	if s.o.Logf != nil {
		s.o.Logf("%s", redact.String(fmt.Sprintf(format, a...)))
	}
}

func (s *Service) alert(ctx context.Context, a Alert) {
	a.Title, a.Body = redact.String(a.Title), redact.String(a.Body)
	if s.o.Alert != nil {
		s.o.Alert(ctx, a)
	}
}

// ErrNotFound means there is no such record.
var ErrNotFound = errors.New("there is no such record")

const ts = "2006-01-02T15:04:05.000Z"

func fmtTime(t time.Time) string { return t.UTC().Format(ts) }

func parseTime(v string) time.Time {
	t, _ := time.Parse(ts, v)
	return t
}

func timePtr(t time.Time) *time.Time { t = t.UTC().Truncate(time.Millisecond); return &t }

// person checks that a named person is behind an action.
func person(by string) (string, error) {
	by = strings.TrimSpace(by)
	if by == "" {
		return "", core.Refused("this needs a person: say who is doing it")
	}
	return by, nil
}

// ---------------------------------------------------------------------------
// Settings

// On reports whether a person turned disclosure on. It is off after
// installation.
func (s *Service) On(ctx context.Context) (bool, error) {
	v, err := s.setting(ctx, "on")
	return v == "yes", err
}

// SetOn turns disclosure on or off. Turning it off keeps everything, but no
// research, sync or draft starts and nothing can be sent.
func (s *Service) SetOn(ctx context.Context, on bool, by string) error {
	by, err := person(by)
	if err != nil {
		return err
	}
	v := "no"
	if on {
		v = "yes"
	}
	if err := s.setSetting(ctx, "on", v); err != nil {
		return err
	}
	kind := "turned_off"
	if on {
		kind = "turned_on"
	}
	return s.record(ctx, by, kind, "disclosure", nil)
}

// needOn refuses while disclosure is off or Stop agents is on.
func (s *Service) needOn(ctx context.Context) error {
	on, err := s.On(ctx)
	if err != nil {
		return err
	}
	if !on {
		return core.Refused("disclosure is off. Turn it on first (kestiro disclose on)")
	}
	if why, stopped := s.o.Stopped(); stopped {
		return core.Refused("Stop agents is on (%s), so nothing starts here. Let agents work again first", why)
	}
	return nil
}

func (s *Service) setting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM desk_settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read disclosure settings: %w", err)
	}
	return v, nil
}

func (s *Service) setSetting(ctx context.Context, key, v string) error {
	if _, err := s.db.ExecContext(ctx, `INSERT INTO desk_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, v); err != nil {
		return fmt.Errorf("save disclosure settings: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// The log: every action, each entry linked to the one before it, so a
// changed or removed entry shows.

// LogEntry is one line of the log.
type LogEntry struct {
	Seq     int64          `json:"seq"`
	At      time.Time      `json:"at"`
	Actor   string         `json:"actor"`
	Kind    string         `json:"kind"`
	Subject string         `json:"subject"`
	Detail  map[string]any `json:"detail,omitempty"`
	Hash    string         `json:"hash"`
}

func entryHash(prev string, seq int64, at, actor, kind, subject, detail string) string {
	h := sha256.New()
	for _, v := range []string{prev, fmt.Sprint(seq), at, actor, kind, subject, detail} {
		fmt.Fprintf(h, "%d:%s", len(v), v)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Service) record(ctx context.Context, actor, kind, subject string, detail map[string]any) error {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if detail == nil {
		detail = map[string]any{}
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("disclosure log: %w", err)
	}
	text := redact.String(string(b))
	// The log must be written even when the caller has just been stopped.
	ctx = context.WithoutCancel(ctx)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("disclosure log: %w", err)
	}
	defer tx.Rollback()
	var seq int64
	var prev string
	if err := tx.QueryRowContext(ctx, `SELECT seq,hash FROM desk_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("disclosure log: %w", err)
	}
	seq++
	at := fmtTime(s.now())
	if _, err := tx.ExecContext(ctx, `INSERT INTO desk_log(seq,at,actor,kind,subject,detail,prev,hash) VALUES(?,?,?,?,?,?,?,?)`,
		seq, at, actor, kind, subject, text, prev, entryHash(prev, seq, at, actor, kind, subject, text)); err != nil {
		return fmt.Errorf("disclosure log: %w", err)
	}
	return tx.Commit()
}

// Log returns the newest entries first; subject "" means all.
func (s *Service) Log(ctx context.Context, subject string, limit int) ([]LogEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq,at,actor,kind,subject,detail,hash FROM desk_log WHERE (?='' OR subject=?) ORDER BY seq DESC LIMIT ?`, subject, subject, limit)
	if err != nil {
		return nil, fmt.Errorf("read the disclosure log: %w", err)
	}
	defer rows.Close()
	out := []LogEntry{}
	for rows.Next() {
		var e LogEntry
		var at, detail string
		if err := rows.Scan(&e.Seq, &at, &e.Actor, &e.Kind, &e.Subject, &detail, &e.Hash); err != nil {
			return nil, fmt.Errorf("read the disclosure log: %w", err)
		}
		e.At = parseTime(at)
		_ = json.Unmarshal([]byte(detail), &e.Detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

// CheckLog re-computes the chain. It returns the first entry that does not
// fit, or 0 when the log is whole.
func (s *Service) CheckLog(ctx context.Context) (entries, broken int64, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq,at,actor,kind,subject,detail,prev,hash FROM desk_log ORDER BY seq`)
	if err != nil {
		return 0, 0, fmt.Errorf("read the disclosure log: %w", err)
	}
	defer rows.Close()
	last := ""
	for rows.Next() {
		var seq int64
		var at, actor, kind, subject, detail, prev, hash string
		if err := rows.Scan(&seq, &at, &actor, &kind, &subject, &detail, &prev, &hash); err != nil {
			return entries, 0, fmt.Errorf("read the disclosure log: %w", err)
		}
		entries++
		if broken == 0 && (seq != entries || prev != last || hash != entryHash(prev, seq, at, actor, kind, subject, detail)) {
			broken = seq
		}
		last = hash
	}
	return entries, broken, rows.Err()
}

// settingMail names the mail channel reports go out through.
const settingMail = "mail_channel"

// MailChannel is the mail channel a person chose for disclosures, or empty.
func (s *Service) MailChannel(ctx context.Context) (string, error) {
	return s.setting(ctx, settingMail)
}

// SetMailChannel chooses it. Without one, a message is written to a file and
// the person sends it from their own mail program.
func (s *Service) SetMailChannel(ctx context.Context, id, by string) error {
	by, err := person(by)
	if err != nil {
		return err
	}
	if err := s.setSetting(ctx, settingMail, oneLine(id, 100)); err != nil {
		return err
	}
	return s.record(ctx, by, "mail_channel_set", "", map[string]any{"channel": oneLine(id, 100)})
}

func (s *Service) canMail() bool { return s.o.Mail != nil && s.o.Mail.From() != "" }

// Refused records an attempt to release or change something that was turned
// away, and tells the person.
func (s *Service) Refused(ctx context.Context, actor, what, why string) {
	if actor == "" {
		actor = "unknown"
	}
	_ = s.record(ctx, actor, "refused", what, map[string]any{"why": why})
	s.alert(ctx, Alert{Kind: "refused", Title: "Kestiro refused an attempt to use Disclosure", Body: what + ": " + why, Severity: core.SevHigh, Subject: what})
}
