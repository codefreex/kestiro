// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// clockTokens is a token store whose clock the test moves.
func clockTokens(t *testing.T) (*TokenStore, *time.Time) {
	t.Helper()
	env := newEnv(t, basePolicy, true, Options{})
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	s := NewTokenStore(env.db)
	s.now = func() time.Time { return now }
	return s, &now
}

func TestREQ_GRD018_AccessTokensEnd(t *testing.T) {
	ctx := context.Background()
	s, now := clockTokens(t)
	start := *now
	tok, secret, err := s.Create(ctx, "bot", "", "", "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if tok.ExpiresAt == nil || !tok.ExpiresAt.Equal(start.Add(30*24*time.Hour)) {
		t.Fatalf("a new token ends at %v, want 30 days after %v", tok.ExpiresAt, start)
	}
	if ts, err := s.List(ctx); err != nil || len(ts) != 1 || ts[0].ExpiresAt == nil || !ts[0].ExpiresAt.Equal(*tok.ExpiresAt) {
		t.Fatalf("list: %+v %v", ts, err)
	}
	a := &StoreAuth{Tokens: s}
	*now = tok.ExpiresAt.Add(-time.Second)
	if _, ok := a.Authenticate(ctx, secret); !ok {
		t.Fatal("refused one second before the end")
	}
	*now = *tok.ExpiresAt
	if _, ok := a.Authenticate(ctx, secret); ok {
		t.Fatal("an ended token was accepted")
	}
	if _, err := s.Lookup(ctx, secret); !errors.Is(err, ErrTokenEnded) {
		t.Fatalf("lookup of an ended token: %v", err)
	}
	if _, _, err := s.CreateUntil(ctx, "bot", "", "", "", "alice", *now); err == nil {
		t.Fatal("made a token that has ended already")
	}
}

// Tokens made before tokens had an end keep working and have no end.
func TestREQ_GRD018_OldAccessTokensKeepWorking(t *testing.T) {
	ctx := context.Background()
	s, now := clockTokens(t)
	secret := NewSecret()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO guard_gateway_tokens(id,hash,agent,created_by,created_at) VALUES('tok_old',?,'bot','alice',?)`,
		hashSecret(secret), now.Format(tsFormat)); err != nil {
		t.Fatal(err)
	}
	*now = now.AddDate(20, 0, 0)
	tok, err := s.Lookup(ctx, secret)
	if err != nil || tok.ExpiresAt != nil || tok.EndsSoon(*now) || tok.Ended(*now) {
		t.Fatalf("old token: %+v %v", tok, err)
	}
	// An end that cannot be read counts as passed.
	if _, err := s.db.ExecContext(ctx, `UPDATE guard_gateway_tokens SET expires_at='soon'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup(ctx, secret); !errors.Is(err, ErrTokenEnded) {
		t.Fatalf("unreadable end: %v", err)
	}
}

// A remembered answer does not outlive the token.
func TestREQ_GRD018_RememberedAnswerEndsWithTheToken(t *testing.T) {
	ctx := context.Background()
	s, now := clockTokens(t)
	_, secret, err := s.CreateUntil(ctx, "bot", "", "", "", "alice", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	a := &StoreAuth{Tokens: s, CacheFor: time.Hour}
	if _, ok := a.Authenticate(ctx, secret); !ok {
		t.Fatal("refused before the end")
	}
	*now = now.Add(time.Minute)
	if _, ok := a.Authenticate(ctx, secret); ok {
		t.Fatal("accepted after the end")
	}
}

func TestREQ_GRD018_WarnsBeforeATokenEnds(t *testing.T) {
	ctx := context.Background()
	s, now := clockTokens(t)
	tok, secret, err := s.Create(ctx, "bot", "", "", "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	a := &StoreAuth{Tokens: s, Logf: func(f string, v ...any) { said = append(said, fmt.Sprintf(f, v...)) }}
	use := func(want int, what string) {
		t.Helper()
		said = nil
		a.Authenticate(ctx, secret)
		*now = now.Add(time.Minute) // past the remembered answer
		a.Authenticate(ctx, secret)
		if len(said) != want {
			t.Fatalf("%s: %q", what, said)
		}
	}
	use(0, "30 days before the end")
	*now = tok.ExpiresAt.Add(-6 * 24 * time.Hour)
	use(1, "6 days before the end")
	if !strings.Contains(said[0], tok.ID) || !strings.Contains(said[0], "2027-01-31") || strings.Contains(said[0], secret) {
		t.Fatalf("warning: %q", said[0])
	}
	*now = now.Add(25 * time.Hour)
	use(1, "a day later")
	*now = *tok.ExpiresAt
	use(1, "after the end")
	if !strings.Contains(said[0], "has ended") {
		t.Fatalf("after the end: %q", said[0])
	}
}
