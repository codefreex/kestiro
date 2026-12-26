// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package canary plants and watches tripwires (MON-014): decoy cloud keys,
// API tokens, database rows, web routes, AI tools and documents. Nobody has
// a reason to touch a tripwire, so any touch is treated as an intrusion and
// raises the highest-priority alert with the context of who touched it.
//
// Tripwires never grant real access: generated keys and tokens are random
// values that no service accepts. The customer-facing name is "Tripwire";
// "canary" stays in code only.
package canary

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("canary", 1, `
CREATE TABLE canaries(
	id                TEXT PRIMARY KEY,
	kind              TEXT NOT NULL,
	name              TEXT NOT NULL,
	token             TEXT NOT NULL DEFAULT '',
	secret            TEXT NOT NULL DEFAULT '',
	beacon            TEXT NOT NULL UNIQUE,
	route             TEXT NOT NULL DEFAULT '',
	location          TEXT NOT NULL DEFAULT '',
	created_file      INTEGER NOT NULL DEFAULT 0,
	planted_text      TEXT NOT NULL DEFAULT '',
	listener_url      TEXT NOT NULL DEFAULT '',
	details           TEXT NOT NULL DEFAULT '{}',
	created_at        TEXT NOT NULL,
	removed_at        TEXT NOT NULL DEFAULT '',
	last_triggered_at TEXT NOT NULL DEFAULT '',
	triggers          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX canaries_token ON canaries(token);
CREATE TABLE canary_triggers(
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	canary_id  TEXT NOT NULL,
	at         TEXT NOT NULL,
	source     TEXT NOT NULL,
	how        TEXT NOT NULL DEFAULT '',
	client_ip  TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	method     TEXT NOT NULL DEFAULT '',
	path       TEXT NOT NULL DEFAULT '',
	detail     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX canary_triggers_canary ON canary_triggers(canary_id);
`)
}

// Kind is the type of tripwire.
type Kind string

const (
	KindAWSKey   Kind = "aws_key"
	KindAPIToken Kind = "api_token"
	KindDBRow    Kind = "db_row"
	KindURLRoute Kind = "url_route"
	KindMCPTool  Kind = "mcp_tool"
	KindDocument Kind = "document"
)

// Kinds lists every kind in display order.
var Kinds = []Kind{KindAWSKey, KindAPIToken, KindDBRow, KindURLRoute, KindMCPTool, KindDocument}

// Label is the customer-facing name of a kind.
func (k Kind) Label() string {
	switch k {
	case KindAWSKey:
		return "Fake cloud key"
	case KindAPIToken:
		return "Fake API token"
	case KindDBRow:
		return "Fake database row"
	case KindURLRoute:
		return "Decoy web route"
	case KindMCPTool:
		return "Decoy AI tool"
	case KindDocument:
		return "Decoy document"
	}
	return string(k)
}

// ParseKind accepts a kind or a short alias.
func ParseKind(s string) (Kind, error) {
	switch strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "-", "_"))) {
	case "aws_key", "aws", "cloud_key", "key":
		return KindAWSKey, nil
	case "api_token", "token", "api":
		return KindAPIToken, nil
	case "db_row", "row", "database", "db":
		return KindDBRow, nil
	case "url_route", "route", "url":
		return KindURLRoute, nil
	case "mcp_tool", "mcp", "tool":
		return KindMCPTool, nil
	case "document", "doc", "file":
		return KindDocument, nil
	}
	return "", fmt.Errorf("unknown tripwire type %q (use aws-key, api-token, db-row, url-route, mcp-tool or document)", s)
}

// Canary is one planted tripwire.
type Canary struct {
	ID              string            `json:"id"`
	Kind            Kind              `json:"kind"`
	Name            string            `json:"name"`
	Token           string            `json:"-"`
	Secret          string            `json:"-"`
	Beacon          string            `json:"-"`
	Route           string            `json:"route,omitempty"`
	Location        string            `json:"location,omitempty"`
	CreatedFile     bool              `json:"created_file,omitempty"`
	PlantedText     string            `json:"-"`
	ListenerURL     string            `json:"listener_url,omitempty"`
	Details         map[string]string `json:"details,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	RemovedAt       *time.Time        `json:"removed_at,omitempty"`
	LastTriggeredAt *time.Time        `json:"last_triggered_at,omitempty"`
	Triggers        int               `json:"triggers"`
}

// TokenHint shows the end of the decoy value so a person can recognise it.
func (c Canary) TokenHint() string {
	t := c.Token
	if t == "" {
		return ""
	}
	if len(t) <= 8 {
		return "..." + t
	}
	return t[:4] + "..." + t[len(t)-4:]
}

// Active reports whether the tripwire is still planted.
func (c Canary) Active() bool { return c.RemovedAt == nil }

// BeaconURL is the listener address that fires this tripwire.
func (c Canary) BeaconURL(suffix string) string {
	base := strings.TrimRight(c.ListenerURL, "/")
	return base + "/v1/" + c.Beacon + suffix
}

// Trigger is one recorded touch.
type Trigger struct {
	ID        int64          `json:"id"`
	CanaryID  string         `json:"canary_id"`
	At        time.Time      `json:"at"`
	Source    string         `json:"source"` // listener, webhook, mcp, proxy, scan, guard
	How       string         `json:"how,omitempty"`
	ClientIP  string         `json:"client_ip,omitempty"`
	UserAgent string         `json:"user_agent,omitempty"`
	Method    string         `json:"method,omitempty"`
	Path      string         `json:"path,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}

// ErrNotFound is returned when a tripwire does not exist.
var ErrNotFound = errors.New("tripwire not found")

// Store keeps tripwires in the local database.
type Store struct {
	DB  *sql.DB
	Now func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

const cols = `id, kind, name, token, secret, beacon, route, location, created_file, planted_text, listener_url,
	details, created_at, removed_at, last_triggered_at, triggers`

func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	return &t
}

func scanCanary(r interface{ Scan(...any) error }) (Canary, error) {
	var c Canary
	var kind, details, created, removed, last string
	var cf int
	if err := r.Scan(&c.ID, &kind, &c.Name, &c.Token, &c.Secret, &c.Beacon, &c.Route, &c.Location, &cf,
		&c.PlantedText, &c.ListenerURL, &details, &created, &removed, &last, &c.Triggers); err != nil {
		return c, err
	}
	c.Kind, c.CreatedFile = Kind(kind), cf == 1
	if details != "" && details != "{}" {
		_ = json.Unmarshal([]byte(details), &c.Details)
	}
	if t := parseTime(created); t != nil {
		c.CreatedAt = *t
	}
	c.RemovedAt, c.LastTriggeredAt = parseTime(removed), parseTime(last)
	return c, nil
}

func (s *Store) insert(ctx context.Context, c Canary) error {
	d, _ := json.Marshal(c.Details)
	cf := 0
	if c.CreatedFile {
		cf = 1
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO canaries(`+cols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, string(c.Kind), c.Name, c.Token, c.Secret, c.Beacon, c.Route, c.Location, cf, c.PlantedText,
		c.ListenerURL, string(d), c.CreatedAt.UTC().Format(time.RFC3339Nano), "", "", 0)
	if err != nil {
		return fmt.Errorf("save tripwire: %w", err)
	}
	return nil
}

// Get returns one tripwire by ID (a unique prefix of 6 or more characters works).
func (s *Store) Get(ctx context.Context, id string) (Canary, error) {
	id = strings.TrimSpace(id)
	if len(id) < 6 {
		return Canary{}, ErrNotFound
	}
	pattern := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(id) + "%"
	rows, err := s.DB.QueryContext(ctx, `SELECT `+cols+` FROM canaries WHERE id = ? OR id LIKE ? ESCAPE '\' LIMIT 2`, id, pattern)
	if err != nil {
		return Canary{}, fmt.Errorf("read tripwire: %w", err)
	}
	defer rows.Close()
	var out []Canary
	for rows.Next() {
		c, err := scanCanary(rows)
		if err != nil {
			return Canary{}, fmt.Errorf("read tripwire: %w", err)
		}
		if c.ID == id {
			return c, nil
		}
		out = append(out, c)
	}
	if len(out) == 1 {
		return out[0], nil
	}
	if len(out) > 1 {
		return Canary{}, fmt.Errorf("more than one tripwire starts with %q; give more of the ID", id)
	}
	return Canary{}, ErrNotFound
}

// List returns tripwires, newest first. With all, removed ones are included.
func (s *Store) List(ctx context.Context, all bool) ([]Canary, error) {
	q := `SELECT ` + cols + ` FROM canaries`
	if !all {
		q += ` WHERE removed_at = ''`
	}
	q += ` ORDER BY created_at DESC, id`
	rows, err := s.DB.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list tripwires: %w", err)
	}
	defer rows.Close()
	var out []Canary
	for rows.Next() {
		c, err := scanCanary(rows)
		if err != nil {
			return nil, fmt.Errorf("list tripwires: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) markRemoved(ctx context.Context, id string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE canaries SET removed_at=? WHERE id=?`, s.now().Format(time.RFC3339Nano), id)
	if err != nil {
		return fmt.Errorf("remove tripwire: %w", err)
	}
	return nil
}

// Version changes whenever tripwires are planted or removed, so listeners
// know when to reload.
func (s *Store) Version(ctx context.Context) (string, error) {
	var n int
	var a, b sql.NullString
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*), MAX(created_at), MAX(removed_at) FROM canaries`).Scan(&n, &a, &b); err != nil {
		return "", fmt.Errorf("read tripwires: %w", err)
	}
	return fmt.Sprintf("%d|%s|%s", n, a.String, b.String), nil
}

// RecordTrigger stores a touch and updates the tripwire's counters.
func (s *Store) RecordTrigger(ctx context.Context, t Trigger) (Trigger, error) {
	if t.At.IsZero() {
		t.At = s.now()
	}
	t.UserAgent = clip(redact.String(t.UserAgent), 300)
	t.Path = clip(redact.String(t.Path), 500)
	// The address can come from a webhook body, so it is bounded like the
	// other free-text fields.
	t.ClientIP = clip(t.ClientIP, 100)
	t.Source = clip(t.Source, 40)
	t.How = clip(t.How, 40)
	t.Method = clip(t.Method, 20)
	detail := "{}"
	if len(t.Detail) > 0 {
		if b, err := json.Marshal(t.Detail); err == nil {
			detail = redact.String(string(b))
		}
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return t, fmt.Errorf("record tripwire touch: %w", err)
	}
	defer tx.Rollback()
	at := t.At.UTC().Format(time.RFC3339Nano)
	res, err := tx.ExecContext(ctx, `INSERT INTO canary_triggers(canary_id, at, source, how, client_ip, user_agent, method, path, detail)
		VALUES(?,?,?,?,?,?,?,?,?)`, t.CanaryID, at, t.Source, t.How, t.ClientIP, t.UserAgent, t.Method, t.Path, detail)
	if err != nil {
		return t, fmt.Errorf("record tripwire touch: %w", err)
	}
	t.ID, _ = res.LastInsertId()
	if _, err := tx.ExecContext(ctx, `UPDATE canaries SET triggers = triggers + 1, last_triggered_at = ? WHERE id = ?`, at, t.CanaryID); err != nil {
		return t, fmt.Errorf("record tripwire touch: %w", err)
	}
	return t, tx.Commit()
}

// Triggers returns recorded touches, newest first. canaryID "" means all.
func (s *Store) Triggers(ctx context.Context, canaryID string, limit int) ([]Trigger, error) {
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	q := `SELECT id, canary_id, at, source, how, client_ip, user_agent, method, path, detail FROM canary_triggers`
	var args []any
	if canaryID != "" {
		q += ` WHERE canary_id = ?`
		args = append(args, canaryID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list tripwire touches: %w", err)
	}
	defer rows.Close()
	var out []Trigger
	for rows.Next() {
		var t Trigger
		var at, detail string
		if err := rows.Scan(&t.ID, &t.CanaryID, &at, &t.Source, &t.How, &t.ClientIP, &t.UserAgent, &t.Method, &t.Path, &detail); err != nil {
			return nil, err
		}
		if p := parseTime(at); p != nil {
			t.At = *p
		}
		if detail != "" && detail != "{}" {
			_ = json.Unmarshal([]byte(detail), &t.Detail)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// clip shortens s to n bytes plus "..." without cutting a character in half.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
