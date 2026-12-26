// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// tsFormat matches the other Guard tables: fixed-width UTC text.
const tsFormat = "2006-01-02T15:04:05.000000000Z"

func init() {
	store.Register("guard_gateway", 1, `
CREATE TABLE guard_gateway_tokens(
	id           TEXT PRIMARY KEY,
	hash         TEXT NOT NULL UNIQUE,
	agent        TEXT NOT NULL,
	team         TEXT NOT NULL DEFAULT '',
	env          TEXT NOT NULL DEFAULT '',
	label        TEXT NOT NULL DEFAULT '',
	created_by   TEXT NOT NULL,
	created_at   TEXT NOT NULL,
	last_used_at TEXT NOT NULL DEFAULT '',
	revoked_at   TEXT NOT NULL DEFAULT ''
);`)
}

// TokenPrefix starts every agent access token, so the gateway can tell its
// own credential from an upstream one in an Authorization header.
const TokenPrefix = "kgt_"

// ErrTokenNotFound is returned for unknown or revoked tokens.
var ErrTokenNotFound = errors.New("no such access token")

// Token is an agent access token (the secret itself is never stored).
type Token struct {
	ID         string     `json:"id"`
	Agent      string     `json:"agent"`
	Team       string     `json:"team,omitempty"`
	Env        string     `json:"env,omitempty"`
	Label      string     `json:"label,omitempty"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// Identity is who the token speaks for.
func (t Token) Identity() Identity {
	return Identity{Agent: t.Agent, Team: t.Team, Env: t.Env, Source: "gateway"}
}

// NewSecret makes a random access token.
func NewSecret() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b[:])
}

func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// TokenStore keeps agent access tokens in the local database.
type TokenStore struct {
	db  *store.DB
	now func() time.Time
}

// NewTokenStore opens the token table.
func NewTokenStore(db *store.DB) *TokenStore { return &TokenStore{db: db, now: time.Now} }

// Create makes a token for an agent and returns it with the secret, which
// is shown once.
func (s *TokenStore) Create(ctx context.Context, agent, team, env, label, by string) (Token, string, error) {
	agent = strings.TrimSpace(agent)
	if agent == "" {
		return Token{}, "", errors.New("say which agent the token is for")
	}
	secret := NewSecret()
	h := hashSecret(secret)
	t := Token{ID: "tok_" + h[:12], Agent: agent, Team: strings.TrimSpace(team), Env: strings.TrimSpace(env),
		Label: strings.TrimSpace(label), CreatedBy: by, CreatedAt: s.now().UTC()}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO guard_gateway_tokens(id,hash,agent,team,env,label,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		t.ID, h, t.Agent, t.Team, t.Env, t.Label, t.CreatedBy, t.CreatedAt.Format(tsFormat)); err != nil {
		return Token{}, "", fmt.Errorf("save the token: %w", err)
	}
	return t, secret, nil
}

func parseTS(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(tsFormat, s)
	if err != nil {
		return nil
	}
	return &t
}

func scanToken(sc interface{ Scan(...any) error }) (Token, error) {
	var t Token
	var created, used, revoked string
	if err := sc.Scan(&t.ID, &t.Agent, &t.Team, &t.Env, &t.Label, &t.CreatedBy, &created, &used, &revoked); err != nil {
		return Token{}, err
	}
	if c := parseTS(created); c != nil {
		t.CreatedAt = *c
	}
	t.LastUsedAt, t.RevokedAt = parseTS(used), parseTS(revoked)
	return t, nil
}

const tokenCols = `id,agent,team,env,label,created_by,created_at,last_used_at,revoked_at`

// List returns every token, newest first.
func (s *TokenStore) List(ctx context.Context) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+tokenCols+` FROM guard_gateway_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, fmt.Errorf("list tokens: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Revoke stops a token from working. Revoking twice is not an error.
func (s *TokenStore) Revoke(ctx context.Context, id string) (Token, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE guard_gateway_tokens SET revoked_at=? WHERE id=? AND revoked_at=''`, s.now().UTC().Format(tsFormat), id)
	if err != nil {
		return Token{}, fmt.Errorf("revoke the token: %w", err)
	}
	_ = res
	t, err := scanToken(s.db.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM guard_gateway_tokens WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrTokenNotFound
	}
	return t, err
}

// Lookup returns the live token for a secret.
func (s *TokenStore) Lookup(ctx context.Context, secret string) (Token, error) {
	if !strings.HasPrefix(secret, TokenPrefix) {
		return Token{}, ErrTokenNotFound
	}
	t, err := scanToken(s.db.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM guard_gateway_tokens WHERE hash=? AND revoked_at=''`, hashSecret(secret)))
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrTokenNotFound
	}
	if err != nil {
		return Token{}, fmt.Errorf("check the token: %w", err)
	}
	if t.LastUsedAt == nil || s.now().Sub(*t.LastUsedAt) > time.Minute {
		_, _ = s.db.ExecContext(ctx, `UPDATE guard_gateway_tokens SET last_used_at=? WHERE id=?`, s.now().UTC().Format(tsFormat), t.ID)
	}
	return t, nil
}

// ---------------------------------------------------------------------------
// Authentication

// Authenticator identifies the agent behind an HTTP request.
type Authenticator interface {
	// Authenticate returns the identity for a presented secret.
	Authenticate(ctx context.Context, secret string) (Identity, bool)
}

// credential extracts the Kestiro access token from a request: the
// Kestiro-Agent-Token header, or an Authorization bearer token that starts
// with kgt_ (then the upstream credential, if any, travels in
// Kestiro-Upstream-Authorization). viaAuth reports the second case.
func credential(r *http.Request) (secret string, viaAuth bool) {
	if v := strings.TrimSpace(r.Header.Get(HeaderAgentToken)); v != "" {
		return v, false
	}
	if v := r.Header.Get("Authorization"); len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		tok := strings.TrimSpace(v[7:])
		if strings.HasPrefix(tok, TokenPrefix) {
			return tok, true
		}
	}
	return "", false
}

// StaticAuth accepts one secret (guard run's token for its own agent).
type StaticAuth struct {
	Secret   string
	Identity Identity
}

// Authenticate implements Authenticator in constant time.
func (a StaticAuth) Authenticate(_ context.Context, secret string) (Identity, bool) {
	if a.Secret == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(a.Secret)) != 1 {
		return Identity{}, false
	}
	return a.Identity, true
}

// StoreAuth accepts tokens from a TokenStore, caching answers for a few
// seconds (a revoked token stops working within CacheFor).
type StoreAuth struct {
	Tokens   *TokenStore
	CacheFor time.Duration

	mu    sync.Mutex
	cache map[string]cachedID
}

type cachedID struct {
	id  Identity
	ok  bool
	exp time.Time
}

// Authenticate implements Authenticator.
func (a *StoreAuth) Authenticate(ctx context.Context, secret string) (Identity, bool) {
	ttl := a.CacheFor
	if ttl <= 0 {
		ttl = 5 * time.Second
	}
	h := hashSecret(secret)
	a.mu.Lock()
	if c, ok := a.cache[h]; ok && time.Now().Before(c.exp) {
		a.mu.Unlock()
		return c.id, c.ok
	}
	a.mu.Unlock()
	t, err := a.Tokens.Lookup(ctx, secret)
	var id Identity
	ok := err == nil
	if ok {
		id = t.Identity()
	} else if !errors.Is(err, ErrTokenNotFound) {
		return Identity{}, false // database trouble: refuse, do not cache
	}
	a.mu.Lock()
	if a.cache == nil {
		a.cache = map[string]cachedID{}
	}
	if len(a.cache) >= maxAuthCache {
		// Callers can present any number of made-up secrets; keep the cache
		// bounded by dropping expired answers, or all of them if none expired.
		now := time.Now()
		for k, c := range a.cache {
			if !now.Before(c.exp) {
				delete(a.cache, k)
			}
		}
		if len(a.cache) >= maxAuthCache {
			clear(a.cache)
		}
	}
	a.cache[h] = cachedID{id: id, ok: ok, exp: time.Now().Add(ttl)}
	a.mu.Unlock()
	return id, ok
}

// maxAuthCache bounds the answers StoreAuth remembers.
const maxAuthCache = 4096

// MultiAuth tries each authenticator in turn.
type MultiAuth []Authenticator

// Authenticate implements Authenticator.
func (m MultiAuth) Authenticate(ctx context.Context, secret string) (Identity, bool) {
	for _, a := range m {
		if a == nil {
			continue
		}
		if id, ok := a.Authenticate(ctx, secret); ok {
			return id, true
		}
	}
	return Identity{}, false
}
