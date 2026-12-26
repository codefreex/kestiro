// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/store"
)

const token = "ghp_TESTTOKEN0123456789abcdefABCDEF0123"

func newStore(t *testing.T, hc *http.Client) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(dir, "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ks, err := keys.Open(ctx, keys.Options{Home: dir, Mode: keys.BackendFile, Getenv: func(k string) string {
		if k == keys.PassphraseEnv {
			return "a long test passphrase"
		}
		return ""
	}})
	if err != nil || ks.Unavailable() != nil {
		t.Fatalf("keys: %v %v", err, ks.Unavailable())
	}
	return &Store{DB: db, Keys: ks, HTTP: hc}, dir
}

func TestREQ_WP2_6_ConnectorTokensOnlyInTheKeyStore(t *testing.T) {
	var gotAuth string
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/user" {
			http.NotFound(w, r)
			return
		}
		if gotAuth != "Bearer "+token {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"message":"Bad credentials for ` + strings.TrimPrefix(gotAuth, "Bearer ") + `"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"login": "octo"})
	}))
	defer gh.Close()
	st, dir := newStore(t, gh.Client())
	ctx := context.Background()

	list, err := st.List(ctx)
	if err != nil || len(list) != len(Services) {
		t.Fatalf("list %d %v", len(list), err)
	}
	for _, c := range list {
		if c.Connected {
			t.Fatalf("%s connected before anything was stored", c.ID)
		}
	}
	if _, err := st.Connect(ctx, "github", "wrong_token_value_123456", gh.URL, "pat"); !errors.Is(err, ErrRejected) {
		t.Fatalf("bad token: %v", err)
	} else if strings.Contains(err.Error(), "wrong_token_value_123456") {
		t.Fatalf("token in the error: %v", err)
	}
	c, err := st.Connect(ctx, "github", token, gh.URL, "pat")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Connected || c.Account != "octo" || c.BaseURL != gh.URL {
		t.Fatalf("status %+v", c)
	}
	b, _ := json.Marshal(c)
	if bytes.Contains(b, []byte(token)) {
		t.Fatal("the status carries the token")
	}
	// The token is in the key store and nowhere in the database or in
	// plain text on disk.
	if v, err := st.Secret(ctx, "github"); err != nil || v != token {
		t.Fatalf("secret %v", err)
	}
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			raw, _ := os.ReadFile(p)
			if bytes.Contains(raw, []byte(token)) {
				t.Errorf("%s holds the token in plain text", filepath.Base(p))
			}
		}
		return nil
	})
	c, err = st.Disconnect(ctx, "github")
	if err != nil || c.Connected || c.Account != "" {
		t.Fatalf("after disconnect %+v %v", c, err)
	}
	if _, err := st.Secret(ctx, "github"); err == nil {
		t.Fatal("token still stored after disconnect")
	}
}

func TestConnectorRules(t *testing.T) {
	slack := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := r.Header.Get("Authorization") == "Bearer xoxb-good-1234567890"
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": ok, "error": "invalid_auth", "user": "kestiro", "team": "Acme"})
	}))
	defer slack.Close()
	st, _ := newStore(t, slack.Client())
	ctx := context.Background()
	if _, err := st.Connect(ctx, "nope", "x", "", "pat"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := st.Connect(ctx, "jira", "a@b.c:tok", "", "pat"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("jira without a site: %v", err)
	}
	for _, bad := range []string{"http://jira.example.com", "ftp://x", "https://u:p@x.example.com", "notaurl"} {
		if _, err := CheckBaseURL(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if _, err := st.Connect(ctx, "slack", "xoxb-bad", slack.URL, "pat"); !errors.Is(err, ErrRejected) {
		t.Fatalf("bad slack token: %v", err)
	}
	c, err := st.Connect(ctx, "slack", "xoxb-good-1234567890", slack.URL, "pat")
	if err != nil || c.Account != "kestiro in Acme" {
		t.Fatalf("%+v %v", c, err)
	}
}
