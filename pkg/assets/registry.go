// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package assets

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("assets", 1, `CREATE TABLE IF NOT EXISTS assets(
		id TEXT PRIMARY KEY,
		kind TEXT NOT NULL,
		value TEXT NOT NULL,
		env TEXT NOT NULL,
		scheme TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		port INTEGER NOT NULL DEFAULT 0,
		path TEXT NOT NULL DEFAULT '',
		token TEXT NOT NULL,
		proof_method TEXT NOT NULL DEFAULT '',
		verified_at TEXT NOT NULL DEFAULT '',
		last_checked_at TEXT NOT NULL DEFAULT '',
		last_error TEXT NOT NULL DEFAULT '',
		machine_id TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		UNIQUE(kind, value))`)
	store.Register("assets", 2, `CREATE INDEX IF NOT EXISTS assets_host ON assets(host)`)
	store.Register("assets", 3, `CREATE TABLE IF NOT EXISTS asset_events(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		at TEXT NOT NULL,
		asset_id TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		target TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '')`)
}

// Resolver looks up addresses and TXT records. *net.Resolver satisfies it.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Registry is the authorized asset registry backed by the local database.
type Registry struct {
	db *store.DB

	// Resolver is used for every DNS lookup (default net.DefaultResolver).
	Resolver Resolver
	// Fetcher downloads the website-file proof from a pinned address.
	Fetcher Fetcher
	// Now is the clock (default time.Now).
	Now func() time.Time
	// MachineID identifies this computer for local lab binding.
	MachineID string
	// CloudWorker refuses every lab-only address when true.
	CloudWorker bool
}

// New returns a registry using the system resolver and clock.
func New(db *store.DB) *Registry {
	mid, _ := MachineID() // empty id means no lab can be bound: fail closed
	return &Registry{
		db:          db,
		Resolver:    net.DefaultResolver,
		Fetcher:     &PinnedFetcher{Timeout: 10 * time.Second},
		Now:         time.Now,
		MachineID:   mid,
		CloudWorker: IsCloudWorker(),
	}
}

func (r *Registry) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// AddRequest describes a new asset.
type AddRequest struct {
	Target string
	Kind   Kind // empty: inferred
	Env    Env  // empty: production (the most restrictive class)
}

// ErrNotFound means no asset matches the reference.
var ErrNotFound = errors.New("asset not found")

// NewToken returns a fresh random proof token (128 bits, hex).
func NewToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return hex.EncodeToString(b)
}

// Add registers an asset. It is not testable until Verify succeeds.
func (r *Registry) Add(ctx context.Context, req AddRequest) (Asset, error) {
	t, err := ParseTarget(req.Target)
	if err != nil {
		return Asset{}, core.Usage("%s", err.Error())
	}
	kind := req.Kind
	if kind == "" {
		kind = InferKind(t)
	}
	env := req.Env
	if env == "" {
		env = EnvProduction
	}
	if req.Kind == "" && env == EnvLab && kind == KindDomain {
		// A local lab is one machine ("localhost", "lab.test"), usually
		// without DNS records of its own; as a host it can be proven with a
		// file, and a domain's sub-domain cover makes no sense for it.
		kind = KindHost
	}
	if err := checkKindTarget(kind, t); err != nil {
		return Asset{}, core.Usage("%s", err.Error())
	}
	if hasDotSegment(t.Path) {
		return Asset{}, core.Usage("%s has ./ or ../ in its path; register the path it really points to", t.String())
	}
	if t.Host != "" && IsMetadataHost(t.Host) {
		return Asset{}, core.Refused("%s is a cloud metadata service. Kestiro never tests it.", t.Host)
	}
	if t.IP != nil {
		if c := ClassifyIP(t.IP); c.Never() {
			return Asset{}, core.Refused("%s is %s. Kestiro never tests it.", t.IP, c.Label())
		} else if c.LabOnly() && env != EnvLab {
			return Asset{}, core.Usage("%s is %s. Register it as a local lab with --env lab.", t.IP, c.Label())
		}
	}
	if env == EnvLab {
		if r.CloudWorker {
			return Asset{}, core.Refused("Local labs can only be registered from your own machine, not from Kestiro Cloud.")
		}
		if r.MachineID == "" {
			return Asset{}, core.Refused("Kestiro could not identify this machine, so it cannot register a local lab here.")
		}
		if t.Host == "" {
			return Asset{}, core.Usage("A lab needs a host name, address or web address.")
		}
	}
	a := Asset{
		ID:        core.NewID("ast"),
		Kind:      kind,
		Value:     canonicalValue(kind, t),
		Env:       env,
		Scheme:    t.Scheme,
		Host:      t.Host,
		Port:      t.Port,
		Path:      t.Path,
		Token:     NewToken(),
		CreatedAt: r.now(),
	}
	if env == EnvLab {
		a.MachineID = r.MachineID
	}
	if existing, err := r.findExact(ctx, a.Kind, a.Value); err == nil {
		return existing, core.Usage("%s is already registered (%s). Use kestiro assets verify %s.", existing.Value, existing.ID, existing.Value)
	} else if !errors.Is(err, ErrNotFound) {
		return Asset{}, err
	}
	_, err = r.db.ExecContext(ctx, `INSERT INTO assets(id, kind, value, env, scheme, host, port, path, token,
		proof_method, verified_at, last_checked_at, last_error, machine_id, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, string(a.Kind), a.Value, string(a.Env), a.Scheme, a.Host, a.Port, a.Path, a.Token,
		"", "", "", "", a.MachineID, fmtTime(a.CreatedAt))
	if err != nil {
		return Asset{}, fmt.Errorf("save asset: %w", err)
	}
	r.event(ctx, a.ID, "added", a.Value, fmt.Sprintf("kind=%s env=%s", a.Kind, a.Env))
	return a, nil
}

func checkKindTarget(k Kind, t Target) error {
	switch k {
	case KindCloudAccount:
		if t.Ident == "" {
			return fmt.Errorf("a cloud account looks like aws:123456789012, gcp:my-project or azure:<subscription id>")
		}
	case KindDomain:
		if t.Host == "" || t.IP != nil || t.Scheme != "" || t.Port != 0 {
			return fmt.Errorf("a domain is a bare name such as example.com (use --kind host or url for addresses)")
		}
	case KindHost:
		if t.Host == "" || t.Path != "" {
			return fmt.Errorf("a host is a name or address, optionally with a port (use --kind url for paths)")
		}
	case KindURL:
		if t.Scheme != "http" && t.Scheme != "https" && t.Scheme != "ws" && t.Scheme != "wss" {
			return fmt.Errorf("a web address starts with https:// or http://")
		}
	case KindDB, KindStore, KindAgent:
		if t.Host == "" && t.Ident == "" {
			return fmt.Errorf("give the host name or address of this %s", strings.ToLower(k.Label()))
		}
		if t.Ident != "" {
			return fmt.Errorf("a %s needs a host name or address", strings.ToLower(k.Label()))
		}
	}
	return nil
}

const selectCols = `id, kind, value, env, scheme, host, port, path, token, proof_method,
	verified_at, last_checked_at, last_error, machine_id, created_at`

func scanAsset(row interface{ Scan(...any) error }) (Asset, error) {
	var a Asset
	var kind, env, proof, verified, checked, created string
	if err := row.Scan(&a.ID, &kind, &a.Value, &env, &a.Scheme, &a.Host, &a.Port, &a.Path, &a.Token,
		&proof, &verified, &checked, &a.LastError, &a.MachineID, &created); err != nil {
		return a, err
	}
	a.Kind, a.Env, a.ProofMethod = Kind(kind), Env(env), ProofMethod(proof)
	a.VerifiedAt, a.LastCheckedAt, a.CreatedAt = parseTime(verified), parseTime(checked), parseTime(created)
	return a, nil
}

func (r *Registry) findExact(ctx context.Context, k Kind, value string) (Asset, error) {
	a, err := scanAsset(r.db.QueryRowContext(ctx, `SELECT `+selectCols+` FROM assets WHERE kind=? AND value=?`, string(k), value))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// List returns every asset, oldest first.
func (r *Registry) List(ctx context.Context) ([]Asset, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+selectCols+` FROM assets ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list assets: %w", err)
	}
	defer rows.Close()
	var out []Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, fmt.Errorf("read asset: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Get finds an asset by id, stored value, host or the user's original input.
// It fails if the reference is ambiguous.
func (r *Registry) Get(ctx context.Context, ref string) (Asset, error) {
	ref = strings.TrimSpace(ref)
	all, err := r.List(ctx)
	if err != nil {
		return Asset{}, err
	}
	for _, a := range all {
		if a.ID == ref {
			return a, nil
		}
	}
	// The stored value is what every message tells the user to type
	// ("kestiro assets verify example.com"), so an exact value match wins
	// over a looser host match: a domain and a web address on the same host
	// must not make the domain's own name ambiguous.
	var exact []Asset
	for _, a := range all {
		if strings.EqualFold(a.Value, ref) {
			exact = append(exact, a)
		}
	}
	if len(exact) == 1 {
		return exact[0], nil
	}
	var match []Asset
	t, perr := ParseTarget(ref)
	for _, a := range all {
		switch {
		case strings.EqualFold(a.Value, ref):
			match = append(match, a)
		case perr == nil && t.Ident != "" && strings.EqualFold(a.Value, t.Ident):
			match = append(match, a)
		case perr == nil && t.Host != "" && a.Host == t.Host && t.Path == "" && (t.Port == 0 || t.Port == a.Port):
			match = append(match, a)
		case perr == nil && t.Host != "" && a.Value == t.String():
			match = append(match, a)
		}
	}
	match = dedupe(match)
	switch len(match) {
	case 0:
		return Asset{}, ErrNotFound
	case 1:
		return match[0], nil
	}
	ids := make([]string, 0, len(match))
	for _, a := range match {
		ids = append(ids, a.ID+" ("+a.Value+")")
	}
	return Asset{}, core.Usage("%q matches more than one asset: %s. Use the asset id.", ref, strings.Join(ids, ", "))
}

func dedupe(in []Asset) []Asset {
	seen := map[string]bool{}
	out := in[:0]
	for _, a := range in {
		if !seen[a.ID] {
			seen[a.ID] = true
			out = append(out, a)
		}
	}
	return out
}

// Remove deletes an asset. Any test against it is refused from then on.
func (r *Registry) Remove(ctx context.Context, ref string) (Asset, error) {
	a, err := r.Get(ctx, ref)
	if err != nil {
		return a, err
	}
	if _, err := r.db.ExecContext(ctx, `DELETE FROM assets WHERE id=?`, a.ID); err != nil {
		return a, fmt.Errorf("remove asset: %w", err)
	}
	r.event(ctx, a.ID, "removed", a.Value, "")
	return a, nil
}

func (r *Registry) saveProof(ctx context.Context, a Asset) error {
	_, err := r.db.ExecContext(ctx, `UPDATE assets SET proof_method=?, verified_at=?, last_checked_at=?, last_error=? WHERE id=?`,
		string(a.ProofMethod), fmtTime(a.VerifiedAt), fmtTime(a.LastCheckedAt), redact.String(a.LastError), a.ID)
	if err != nil {
		return fmt.Errorf("save proof: %w", err)
	}
	return nil
}

// Event is one entry of the registry's history (adds, proofs, refusals).
type Event struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	AssetID string    `json:"asset_id,omitempty"`
	Action  string    `json:"action"`
	Target  string    `json:"target,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

func (r *Registry) event(ctx context.Context, assetID, action, target, detail string) {
	// History is best effort: a failed write must never turn a refusal into an allow.
	_, _ = r.db.ExecContext(ctx, `INSERT INTO asset_events(at, asset_id, action, target, detail) VALUES(?,?,?,?,?)`,
		fmtTime(r.now()), assetID, action, redact.String(target), redact.String(detail))
}

// refusedToday reports whether the history has a refusal of target for the
// same reason from the last 24 hours.
func (r *Registry) refusedToday(ctx context.Context, target string, reason Reason) bool {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM asset_events WHERE action='refused' AND target=? AND at>? AND substr(detail,1,?)=?)`,
		redact.String(target), fmtTime(r.now().Add(-24*time.Hour)), len(reason)+1, string(reason)+":").Scan(&n)
	return err == nil && n > 0
}

// Events returns the newest history entries first.
func (r *Registry) Events(ctx context.Context, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id, at, asset_id, action, target, detail FROM asset_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("read asset history: %w", err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at string
		if err := rows.Scan(&e.ID, &at, &e.AssetID, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		e.At = parseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// timeLayout is RFC 3339 with a fixed-width fraction, so stored times sort
// correctly as text (ORDER BY created_at).
const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
