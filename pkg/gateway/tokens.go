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
	// expires_at is empty for tokens made before tokens had an end; those
	// keep working.
	store.Register("guard_gateway", 2, `
ALTER TABLE guard_gateway_tokens ADD COLUMN expires_at TEXT NOT NULL DEFAULT '';`)
}

const (
	// TokenLife is how long a token works when nobody says otherwise.
	TokenLife = 30 * 24 * time.Hour
	// tokenEndsSoon is how long before its end Kestiro warns about a token.
	tokenEndsSoon = 7 * 24 * time.Hour
)

// TokenPrefix starts every agent access token, so the gateway can tell its
// own credential from an upstream one in an Authorization header.
const TokenPrefix = "kgt_"

// ErrTokenNotFound is returned for unknown or revoked tokens.
var ErrTokenNotFound = errors.New("no such access token")

// ErrTokenEnded is returned for tokens whose time is over.
var ErrTokenEnded = errors.New("the access token has ended")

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
	ExpiresAt  *time.Time `json:"expires_at,omitempty"` // nil: no end
}

// Ended reports whether the token's time is over.
func (t Token) Ended(now time.Time) bool { return t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) }

// EndsSoon reports whether the token still works but ends within a week.
func (t Token) EndsSoon(now time.Time) bool {
	return t.ExpiresAt != nil && !t.Ended(now) && t.ExpiresAt.Sub(now) <= tokenEndsSoon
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

// Create makes a token for an agent that works for TokenLife and returns it
// with the secret, which is shown once.
func (s *TokenStore) Create(ctx context.Context, agent, team, env, label, by string) (Token, string, error) {
	return s.CreateUntil(ctx, agent, team, env, label, by, s.now().Add(TokenLife))
}

// CreateUntil is Create with an end of the caller's choice.
func (s *TokenStore) CreateUntil(ctx context.Context, agent, team, env, label, by string, ends time.Time) (Token, string, error) {
	agent = strings.TrimSpace(agent)
	if agent == "" {
		return Token{}, "", errors.New("say which agent the token is for")
	}
	ends = ends.UTC()
	if !ends.After(s.now()) {
		return Token{}, "", errors.New("the token's end must be later than now")
	}
	secret := NewSecret()
	h := hashSecret(secret)
	t := Token{ID: "tok_" + h[:12], Agent: agent, Team: strings.TrimSpace(team), Env: strings.TrimSpace(env),
		Label: strings.TrimSpace(label), CreatedBy: by, CreatedAt: s.now().UTC(), ExpiresAt: &ends}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO guard_gateway_tokens(id,hash,agent,team,env,label,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		t.ID, h, t.Agent, t.Team, t.Env, t.Label, t.CreatedBy, t.CreatedAt.Format(tsFormat), ends.Format(tsFormat)); err != nil {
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
	var created, used, revoked, expires string
	if err := sc.Scan(&t.ID, &t.Agent, &t.Team, &t.Env, &t.Label, &t.CreatedBy, &created, &used, &revoked, &expires); err != nil {
		return Token{}, err
	}
	if c := parseTS(created); c != nil {
		t.CreatedAt = *c
	}
	t.LastUsedAt, t.RevokedAt, t.ExpiresAt = parseTS(used), parseTS(revoked), parseTS(expires)
	if t.ExpiresAt == nil && expires != "" {
		t.ExpiresAt = &time.Time{} // an end nobody can read counts as passed
	}
	return t, nil
}

const tokenCols = `id,agent,team,env,label,created_by,created_at,last_used_at,revoked_at,expires_at`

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

// Lookup returns the live token for a secret. For a token whose time is over
// it returns the token with ErrTokenEnded.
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
	if t.Ended(s.now()) {
		return t, ErrTokenEnded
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
	// Logf, when set, is told once a day about a token in use that ends soon
	// or has ended.
	Logf func(format string, args ...any)

	mu    sync.Mutex
	cache map[string]cachedID
	told  map[string]time.Time // by token id
}

// tell warns the person who runs the gateway about the end of a token.
func (a *StoreAuth) tell(t Token) {
	now := a.Tokens.now()
	ended := t.Ended(now)
	if a.Logf == nil || !ended && !t.EndsSoon(now) {
		return
	}
	key := t.ID
	if ended {
		key += " ended"
	}
	a.mu.Lock()
	if last, ok := a.told[key]; ok && now.Sub(last) < 24*time.Hour {
		a.mu.Unlock()
		return
	}
	if a.told == nil {
		a.told = map[string]time.Time{}
	}
	a.told[key] = now
	a.mu.Unlock()
	what := "ends on " + t.ExpiresAt.Local().Format("2006-01-02 15:04")
	if ended {
		what = "has ended, so its calls are refused"
	}
	a.Logf("the access token %s of %s %s. Create a new one with: kestiro guard tokens create --agent <name>", t.ID, t.Agent, what)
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
	if c, ok := a.cache[h]; ok && a.Tokens.now().Before(c.exp) {
		a.mu.Unlock()
		return c.id, c.ok
	}
	a.mu.Unlock()
	t, err := a.Tokens.Lookup(ctx, secret)
	var id Identity
	ok := err == nil
	if ok {
		id = t.Identity()
	} else if !errors.Is(err, ErrTokenNotFound) && !errors.Is(err, ErrTokenEnded) {
		return Identity{}, false // database trouble: refuse, do not cache
	}
	a.tell(t)
	exp := a.Tokens.now().Add(ttl)
	if ok && t.ExpiresAt != nil && t.ExpiresAt.Before(exp) {
		exp = *t.ExpiresAt // the answer does not outlive the token
	}
	a.mu.Lock()
	if a.cache == nil {
		a.cache = map[string]cachedID{}
	}
	if len(a.cache) >= maxAuthCache {
		// Callers can present any number of made-up secrets; keep the cache
		// bounded by dropping expired answers, or all of them if none expired.
		now := a.Tokens.now()
		for k, c := range a.cache {
			if !now.Before(c.exp) {
				delete(a.cache, k)
			}
		}
		if len(a.cache) >= maxAuthCache {
			clear(a.cache)
		}
	}
	a.cache[h] = cachedID{id: id, ok: ok, exp: exp}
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
