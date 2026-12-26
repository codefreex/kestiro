// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package connectors links Kestiro to outside services: code hosts, issue
// trackers and chat. A connector's token goes to the key store (package
// keys: the system keychain or the encrypted key file) and nowhere else. It
// is never returned, logged or put in a prompt; the database keeps only
// whether one is set, the account it belongs to and when it was checked.
package connectors

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("connectors", 1, `
CREATE TABLE connectors(
	id         TEXT PRIMARY KEY,
	account    TEXT NOT NULL DEFAULT '',
	base_url   TEXT NOT NULL DEFAULT '',
	checked_at TEXT NOT NULL DEFAULT '',
	changed_by TEXT NOT NULL DEFAULT ''
);`)
}

// Errors, for errors.Is.
var (
	ErrUnknown  = errors.New("no such connector")
	ErrInvalid  = errors.New("invalid connector settings")
	ErrRejected = errors.New("the service did not accept the token")
)

// ByID returns one service.
func ByID(id string) (Service, bool) {
	for _, s := range Services {
		if s.ID == id {
			return s, true
		}
	}
	return Service{}, false
}

// Keys is what the store needs of package keys.
type Keys interface {
	Set(name, secret string) error
	Delete(name string) error
	Lookup(name string, envNames ...string) (secret, source string, err error)
}

// Status is a connector as people see it.
type Status struct {
	Service
	Connected bool      `json:"connected"`
	Account   string    `json:"account,omitempty"`
	BaseURL   string    `json:"base_url,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitempty"`
}

// Store keeps connector state.
type Store struct {
	DB   *store.DB
	Keys Keys
	HTTP *http.Client
	Now  func() time.Time
}

func (st *Store) now() time.Time {
	if st.Now != nil {
		return st.Now().UTC()
	}
	return time.Now().UTC()
}

func (st *Store) client() *http.Client {
	if st.HTTP != nil {
		return st.HTTP
	}
	return &http.Client{Timeout: 20 * time.Second}
}

// List returns every connector with its state.
func (st *Store) List(ctx context.Context) ([]Status, error) {
	out := make([]Status, 0, len(Services))
	for _, s := range Services {
		v, err := st.Get(ctx, s.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// Get returns one connector.
func (st *Store) Get(ctx context.Context, id string) (Status, error) {
	s, ok := ByID(id)
	if !ok {
		return Status{}, ErrUnknown
	}
	v := Status{Service: s}
	var at string
	err := st.DB.QueryRowContext(ctx, `SELECT account, base_url, checked_at FROM connectors WHERE id=?`, id).Scan(&v.Account, &v.BaseURL, &at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return v, err
	}
	v.CheckedAt, _ = time.Parse(time.RFC3339Nano, at)
	if st.Keys != nil {
		if sec, _, err := st.Keys.Lookup(id); err == nil && sec != "" {
			v.Connected = true
		}
	}
	if !v.Connected {
		v.Account, v.CheckedAt = "", time.Time{}
	}
	return v, nil
}

// CheckBaseURL accepts https addresses, and http only on this machine
// (self-hosted instances and tests).
func CheckBaseURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return "", fmt.Errorf("%w: the address must look like https://host.example.com", ErrInvalid)
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("%w: use an https address (http is allowed only on this machine)", ErrInvalid)
		}
	default:
		return "", fmt.Errorf("%w: use an https address", ErrInvalid)
	}
	return raw, nil
}

// Connect checks the token with the service, then stores it. The token is
// never returned or logged.
func (st *Store) Connect(ctx context.Context, id, token, baseURL, by string) (Status, error) {
	s, ok := ByID(id)
	if !ok {
		return Status{}, ErrUnknown
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return Status{}, fmt.Errorf("%w: paste the token", ErrInvalid)
	}
	base, err := CheckBaseURL(baseURL)
	if err != nil {
		return Status{}, err
	}
	if base == "" {
		if s.NeedsURL {
			return Status{}, fmt.Errorf("%w: give your %s address", ErrInvalid, s.Name)
		}
		base = s.DefaultURL
	}
	if st.Keys == nil {
		return Status{}, errors.New("no key store is available on this machine")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	account, err := s.check(ctx, st.client(), base, token)
	if err != nil {
		return Status{}, scrub(err, token)
	}
	if err := st.Keys.Set(id, token); err != nil {
		return Status{}, scrub(err, token)
	}
	saved := base
	if base == s.DefaultURL {
		saved = ""
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO connectors(id, account, base_url, checked_at, changed_by) VALUES(?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET account=excluded.account, base_url=excluded.base_url, checked_at=excluded.checked_at, changed_by=excluded.changed_by`,
		id, account, saved, st.now().Format(time.RFC3339Nano), by); err != nil {
		return Status{}, fmt.Errorf("record the connection: %w", err)
	}
	return st.Get(ctx, id)
}

// Disconnect deletes the token.
func (st *Store) Disconnect(ctx context.Context, id string) (Status, error) {
	if _, ok := ByID(id); !ok {
		return Status{}, ErrUnknown
	}
	if st.Keys != nil {
		if err := st.Keys.Delete(id); err != nil {
			return Status{}, err
		}
	}
	if _, err := st.DB.ExecContext(ctx, `DELETE FROM connectors WHERE id=?`, id); err != nil {
		return Status{}, err
	}
	return st.Get(ctx, id)
}

// Secret returns a stored token for an extension's credential. It is
// meant for the process that runs the extension, never for display.
func (st *Store) Secret(_ context.Context, name string) (string, error) {
	if st.Keys == nil {
		return "", errors.New("no key store")
	}
	v, _, err := st.Keys.Lookup(name)
	if err != nil || v == "" {
		return "", fmt.Errorf("%s is not connected", name)
	}
	return v, nil
}

// BaseURL is the address in use for a connector.
func (st *Store) BaseURL(ctx context.Context, id string) string {
	v, err := st.Get(ctx, id)
	if err == nil && v.BaseURL != "" {
		return v.BaseURL
	}
	if s, ok := ByID(id); ok {
		return s.DefaultURL
	}
	return ""
}

func scrub(err error, token string) error {
	msg := strings.ReplaceAll(err.Error(), token, "[token]")
	msg = redact.String(msg)
	if errors.Is(err, ErrRejected) {
		return fmt.Errorf("%w: %s", ErrRejected, strings.TrimPrefix(msg, ErrRejected.Error()+": "))
	}
	if errors.Is(err, ErrInvalid) {
		return fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(msg, ErrInvalid.Error()+": "))
	}
	return errors.New(msg)
}

func call(ctx context.Context, hc *http.Client, method, u string, body []byte, hdr map[string]string, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kestiro")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the service: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return fmt.Errorf("%w (HTTP %d); check the token and its permissions", ErrRejected, resp.StatusCode)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the service answered HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func checkGitHub(ctx context.Context, hc *http.Client, base, token string) (string, error) {
	var u struct {
		Login string `json:"login"`
	}
	if err := call(ctx, hc, "GET", base+"/user", nil, map[string]string{"Authorization": "Bearer " + token}, &u); err != nil {
		return "", err
	}
	return u.Login, nil
}

func checkGitLab(ctx context.Context, hc *http.Client, base, token string) (string, error) {
	var u struct {
		Username string `json:"username"`
	}
	if err := call(ctx, hc, "GET", base+"/api/v4/user", nil, map[string]string{"PRIVATE-TOKEN": token}, &u); err != nil {
		return "", err
	}
	return u.Username, nil
}

func checkJira(ctx context.Context, hc *http.Client, base, token string) (string, error) {
	email, tok, ok := strings.Cut(token, ":")
	if !ok || !strings.Contains(email, "@") || tok == "" {
		return "", fmt.Errorf("%w: write the Jira token as email:token", ErrInvalid)
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(email+":"+tok))
	var u struct {
		DisplayName string `json:"displayName"`
	}
	if err := call(ctx, hc, "GET", base+"/rest/api/3/myself", nil, map[string]string{"Authorization": auth}, &u); err != nil {
		return "", err
	}
	return u.DisplayName, nil
}

func checkLinear(ctx context.Context, hc *http.Client, base, token string) (string, error) {
	var r struct {
		Data struct {
			Viewer struct {
				Name string `json:"name"`
			} `json:"viewer"`
		} `json:"data"`
		Errors []any `json:"errors"`
	}
	if err := call(ctx, hc, "POST", base+"/graphql", []byte(`{"query":"{ viewer { name } }"}`), map[string]string{"Authorization": token}, &r); err != nil {
		return "", err
	}
	if len(r.Errors) > 0 {
		return "", fmt.Errorf("%w; check the key", ErrRejected)
	}
	return r.Data.Viewer.Name, nil
}

func checkSlack(ctx context.Context, hc *http.Client, base, token string) (string, error) {
	var r struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Team  string `json:"team"`
		User  string `json:"user"`
	}
	if err := call(ctx, hc, "POST", base+"/api/auth.test", []byte(`{}`), map[string]string{"Authorization": "Bearer " + token}, &r); err != nil {
		return "", err
	}
	if !r.OK {
		return "", fmt.Errorf("%w (%s)", ErrRejected, r.Error)
	}
	if r.Team != "" {
		return r.User + " in " + r.Team, nil
	}
	return r.User, nil
}
