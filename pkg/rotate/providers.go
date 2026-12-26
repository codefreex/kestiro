// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// httpJSON sends a request and returns the status and body. The credential
// is only ever placed in headers or form bodies, never in URLs.
func httpJSON(ctx context.Context, hc *http.Client, method, u string, hdr map[string]string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "kestiro-rotate")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("could not reach %s", req.URL.Host)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, nil
}

func base(v, def string) string {
	if v == "" {
		return def
	}
	return strings.TrimRight(v, "/")
}

// ---------------------------------------------------------------------------
// GitHub

// GitHub rotates GitHub tokens. GitHub has no API for creating personal
// access tokens, so a person makes the replacement; Kestiro checks it,
// updates the stores, revokes the old token through GitHub's credential
// revocation API and confirms GitHub rejects it.
type GitHub struct{ opts Options }

func (g *GitHub) Name() string    { return "github" }
func (g *GitHub) Label() string   { return "GitHub" }
func (g *GitHub) CanCreate() bool { return false }
func (g *GitHub) APIRevoke() bool { return true }

func (g *GitHub) api() string { return base(g.opts.Endpoints.GitHub, "https://api.github.com") }

// Check calls GET /user with the token.
func (g *GitHub) Check(ctx context.Context, c Credential) (Status, error) {
	code, body, err := httpJSON(ctx, g.opts.client(), http.MethodGet, g.api()+"/user", map[string]string{
		"Authorization": "Bearer " + c.Value, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}, nil)
	if err != nil {
		return Status{}, err
	}
	switch {
	case code == http.StatusOK:
		var u struct {
			Login string `json:"login"`
		}
		_ = json.Unmarshal(body, &u)
		return Status{Live: true, Account: u.Login, Detail: "GitHub accepted the token", HTTPStatus: code}, nil
	case code == http.StatusUnauthorized:
		return Status{Live: false, Detail: "GitHub rejected the token (401)", HTTPStatus: code}, nil
	case code == http.StatusForbidden:
		// Valid but blocked (for example by an organization policy).
		return Status{Live: true, Detail: "GitHub knows the token but refused this request (403)", HTTPStatus: code}, nil
	}
	return Status{}, fmt.Errorf("GitHub answered %d", code)
}

func (g *GitHub) Create(context.Context, Credential) (Credential, error) {
	return Credential{}, fmt.Errorf("GitHub does not allow tokens to be created through its API")
}

func (g *GitHub) CreateHelp(old Credential) string {
	where := "https://github.com/settings/personal-access-tokens/new"
	if strings.Contains(old.Kind, "classic") {
		where = "https://github.com/settings/tokens/new"
	}
	return "GitHub does not let other apps create tokens. Create a replacement with the same access at " + where +
		", then pass it with --new-from-env <VARIABLE> or --new-stdin"
}

// Revoke sends the token to POST /credentials/revoke, GitHub's endpoint for
// revoking leaked credentials.
func (g *GitHub) Revoke(ctx context.Context, old Credential) error {
	b, _ := json.Marshal(map[string][]string{"credentials": {old.Value}})
	code, body, err := httpJSON(ctx, g.opts.client(), http.MethodPost, g.api()+"/credentials/revoke", map[string]string{
		"Accept": "application/vnd.github+json", "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28"}, b)
	if err != nil {
		return err
	}
	if code == http.StatusAccepted || code == http.StatusOK || code == http.StatusNoContent {
		return nil
	}
	return fmt.Errorf("GitHub answered %d: %s", code, clipBody(body))
}

func (g *GitHub) RevokeHelp(Credential) string {
	return "Delete the old token at https://github.com/settings/tokens (or ask an organization owner to revoke it)."
}

func (g *GitHub) Undo(context.Context, Credential) error { return nil }

// ---------------------------------------------------------------------------
// Stripe

// Stripe rotates Stripe secret and restricted keys. Stripe has no public API
// for creating or rolling keys, so a person makes the replacement and rolls
// the old key in the dashboard; Kestiro checks the replacement, updates the
// stores and waits until Stripe rejects the old key.
type Stripe struct{ opts Options }

func (s *Stripe) Name() string    { return "stripe" }
func (s *Stripe) Label() string   { return "Stripe" }
func (s *Stripe) CanCreate() bool { return false }
func (s *Stripe) APIRevoke() bool { return false }

func (s *Stripe) api() string { return base(s.opts.Endpoints.Stripe, "https://api.stripe.com") }

// Check calls GET /v1/balance. 401 means the key is invalid or rolled; 403
// means the key works but this restricted key may not read the balance.
func (s *Stripe) Check(ctx context.Context, c Credential) (Status, error) {
	code, body, err := httpJSON(ctx, s.opts.client(), http.MethodGet, s.api()+"/v1/balance", map[string]string{"Authorization": "Bearer " + c.Value}, nil)
	if err != nil {
		return Status{}, err
	}
	switch code {
	case http.StatusOK:
		return Status{Live: true, Detail: "Stripe accepted the key", HTTPStatus: code}, nil
	case http.StatusForbidden:
		return Status{Live: true, Detail: "Stripe accepted the key (it may not read the balance)", HTTPStatus: code}, nil
	case http.StatusUnauthorized:
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		d := "Stripe rejected the key (401)"
		if e.Error.Code == "api_key_expired" {
			d = "Stripe says the key has expired"
		}
		return Status{Live: false, Detail: d, HTTPStatus: code}, nil
	}
	return Status{}, fmt.Errorf("Stripe answered %d", code)
}

func (s *Stripe) Create(context.Context, Credential) (Credential, error) {
	return Credential{}, fmt.Errorf("Stripe does not allow keys to be created through its API")
}

func (s *Stripe) CreateHelp(old Credential) string {
	return "Stripe does not let other apps create keys. Create a replacement " + strings.ToLower(old.Kind) +
		" with the same permissions at https://dashboard.stripe.com/apikeys, then pass it with --new-from-env <VARIABLE> or --new-stdin"
}

func (s *Stripe) Revoke(context.Context, Credential) error { return ErrManualRevoke }

func (s *Stripe) RevokeHelp(old Credential) string {
	return "Roll or delete the old key " + old.Masked() + " now at https://dashboard.stripe.com/apikeys (choose \"Roll key\" and expire it now)."
}

func (s *Stripe) Undo(context.Context, Credential) error { return nil }

// ---------------------------------------------------------------------------
// Slack

// Slack rotates Slack tokens. A person makes the replacement (reinstall the
// app or rotate its token); Kestiro checks it with auth.test, updates the
// stores, revokes the old token with auth.revoke and confirms Slack rejects it.
type Slack struct{ opts Options }

func (s *Slack) Name() string    { return "slack" }
func (s *Slack) Label() string   { return "Slack" }
func (s *Slack) CanCreate() bool { return false }
func (s *Slack) APIRevoke() bool { return true }

func (s *Slack) api() string { return base(s.opts.Endpoints.Slack, "https://slack.com/api") }

type slackAnswer struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error"`
	Team    string `json:"team"`
	User    string `json:"user"`
	Revoked bool   `json:"revoked"`
}

func (s *Slack) call(ctx context.Context, method, token string) (slackAnswer, error) {
	code, body, err := httpJSON(ctx, s.opts.client(), http.MethodPost, s.api()+"/"+method, map[string]string{
		"Authorization": "Bearer " + token, "Content-Type": "application/x-www-form-urlencoded"}, []byte(url.Values{}.Encode()))
	if err != nil {
		return slackAnswer{}, err
	}
	if code == http.StatusTooManyRequests || code >= 500 {
		return slackAnswer{}, fmt.Errorf("Slack answered %d", code)
	}
	var a slackAnswer
	if err := json.Unmarshal(body, &a); err != nil {
		return slackAnswer{}, fmt.Errorf("Slack sent an answer Kestiro could not read")
	}
	return a, nil
}

// Check calls auth.test.
func (s *Slack) Check(ctx context.Context, c Credential) (Status, error) {
	a, err := s.call(ctx, "auth.test", c.Value)
	if err != nil {
		return Status{}, err
	}
	if a.OK {
		acct := strings.Trim(a.Team+" / "+a.User, " /")
		return Status{Live: true, Account: acct, Detail: "Slack accepted the token", HTTPStatus: 200}, nil
	}
	switch a.Error {
	case "invalid_auth", "token_revoked", "account_inactive", "token_expired", "not_authed":
		return Status{Live: false, Detail: "Slack rejected the token (" + a.Error + ")", HTTPStatus: 200}, nil
	}
	return Status{}, fmt.Errorf("Slack answered %q", a.Error)
}

func (s *Slack) Create(context.Context, Credential) (Credential, error) {
	return Credential{}, fmt.Errorf("Slack does not allow tokens to be created this way")
}

func (s *Slack) CreateHelp(Credential) string {
	return "Make a replacement token by reinstalling the Slack app (or rotating its token) at https://api.slack.com/apps, " +
		"then pass it with --new-from-env <VARIABLE> or --new-stdin"
}

// Revoke calls auth.revoke with the old token itself.
func (s *Slack) Revoke(ctx context.Context, old Credential) error {
	a, err := s.call(ctx, "auth.revoke", old.Value)
	if err != nil {
		return err
	}
	if a.OK || a.Error == "invalid_auth" || a.Error == "token_revoked" {
		return nil
	}
	return fmt.Errorf("Slack answered %q", a.Error)
}

func (s *Slack) RevokeHelp(Credential) string {
	return "Revoke the old token at https://api.slack.com/apps (OAuth & Permissions, Revoke tokens)."
}

func (s *Slack) Undo(context.Context, Credential) error { return nil }

func clipBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
