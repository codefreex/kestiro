// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package cloudclient connects the Kestiro command-line tool to Kestiro
// Cloud: sign-in with the OAuth 2.0 device flow (RFC 8628), the person's
// organizations, linking this machine's Guard (enrollment token to machine
// credential), the machine's control state and uploading scan findings.
//
// Secrets (the command-line session and the machine credential) are kept in
// the system keychain or the encrypted key file (pkg/keys), never in plain
// text. The non-secret profile (server address, organization, machine id)
// is ~/.kestiro/cloud.json with mode 0600.
//
// Environment variables:
//
//	KESTIRO_SERVER  Cloud API address (default https://api.kestiro.io)
//	KESTIRO_TOKEN   an API token or command-line session to use instead of
//	                the stored one (never written to disk)
//	KESTIRO_ORG     organization (short name or id) to use instead of the profile's
package cloudclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// DefaultServer is the Kestiro Cloud API.
const DefaultServer = "https://api.kestiro.io"

// Header names used by machines and phones.
const (
	HeaderComponentToken = "Kestiro-Component-Token"
)

// Client calls the Kestiro Cloud API.
type Client struct {
	// BaseURL is the API origin, e.g. https://api.kestiro.io.
	BaseURL string
	// Token is a command-line session (kss_...) or API token (kst_...).
	Token string
	// MachineToken is this machine's credential (kcc_...).
	MachineToken string
	HTTP         *http.Client
	UserAgent    string
}

// CheckServer validates a server address: https, or plain http only for
// this machine (local development).
func CheckServer(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("the Kestiro Cloud address %q is not a valid URL", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("the Kestiro Cloud address must use https (plain http is allowed only for this machine)")
		}
	default:
		return "", fmt.Errorf("the Kestiro Cloud address must use https")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+strings.TrimRight(u.Path, "/"), "/"), nil
}

// New returns a client for base (validated with CheckServer).
func New(base string) (*Client, error) {
	b, err := CheckServer(base)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	return &Client{
		BaseURL:   b,
		HTTP:      &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		UserAgent: "kestiro-cli/" + core.Version,
	}, nil
}

// APIError is a problem document returned by the server.
type APIError struct {
	Status     int
	Code       string
	Detail     string
	RequestID  string
	UpgradeURL string
	// Methods lists the step-up methods the server accepts (step_up_required).
	Methods []string
}

func (e *APIError) Error() string {
	msg := e.Detail
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	if e.UpgradeURL != "" {
		msg += " (upgrade: " + e.UpgradeURL + ")"
	}
	if e.RequestID != "" && e.Status >= 500 {
		msg += " [request " + e.RequestID + "]"
	}
	return msg
}

// IsCode reports whether err is an APIError with code.
func IsCode(err error, code string) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == code
}

// StatusOf returns the HTTP status of an APIError (0 otherwise).
func StatusOf(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

func decodeProblem(res *http.Response, body []byte) error {
	var p struct {
		core.Problem
		RequestID  string   `json:"request_id"`
		UpgradeURL string   `json:"upgrade_url"`
		Methods    []string `json:"methods"`
		// OAuth error format (device token endpoint).
		OAuthError string `json:"error"`
		OAuthDesc  string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &p)
	e := &APIError{Status: res.StatusCode, Code: p.Code, Detail: p.Detail, RequestID: p.RequestID, UpgradeURL: p.UpgradeURL, Methods: p.Methods}
	if e.Code == "" && p.OAuthError != "" {
		e.Code, e.Detail = p.OAuthError, p.OAuthDesc
	}
	if e.Detail == "" {
		e.Detail = fmt.Sprintf("Kestiro Cloud answered %d", res.StatusCode)
	}
	return e
}

type reqOpt func(*http.Request)

func withMachine(tok string) reqOpt {
	return func(r *http.Request) { r.Header.Set(HeaderComponentToken, tok) }
}

func noAuth() reqOpt { return func(r *http.Request) { r.Header.Del("Authorization") } }

// do sends a JSON request and decodes a JSON answer into out (when non-nil).
func (c *Client) do(ctx context.Context, method, path string, in, out any, opts ...reqOpt) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	for _, o := range opts {
		o(req)
	}
	return c.send(req, out)
}

func (c *Client) send(req *http.Request, out any) error {
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	res, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach Kestiro Cloud at %s: %w", c.BaseURL, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("read answer from Kestiro Cloud: %w", err)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return decodeProblem(res, b)
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("Kestiro Cloud sent an answer this version cannot read: %w", err)
	}
	return nil
}
