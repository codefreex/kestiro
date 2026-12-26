// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- Cloudflare

const defaultCloudflareURL = "https://api.cloudflare.com/client/v4"

// Cloudflare blocks IP addresses, ranges and networks with zone IP Access
// Rules. It needs an API token with "Zone Firewall Services: Edit".
type Cloudflare struct {
	BaseURL string
	ZoneID  string
	Token   string // never logged
	HTTP    *http.Client
}

// NewCloudflare builds the adapter from explicit credentials.
func NewCloudflare(token, zoneID string) (*Cloudflare, error) {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(zoneID) == "" {
		return nil, errors.New("the Cloudflare connector needs an API token and a zone ID")
	}
	return &Cloudflare{BaseURL: defaultCloudflareURL, ZoneID: zoneID, Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (c *Cloudflare) Name() string              { return "cloudflare" }
func (c *Cloudflare) Supports(kind string) bool { return kind == "block_ip" }

var asnRe = regexp.MustCompile(`^(?i:as)?(\d{1,10})$`)

// cfTarget classifies a block target as Cloudflare expects it.
func cfTarget(t string) (string, string, error) {
	t = strings.TrimSpace(t)
	if ip := net.ParseIP(t); ip != nil {
		if ip.To4() != nil {
			return "ip", ip.String(), nil
		}
		return "ip6", ip.String(), nil
	}
	if _, n, err := net.ParseCIDR(t); err == nil {
		return "ip_range", n.String(), nil
	}
	if m := asnRe.FindStringSubmatch(t); m != nil && strings.HasPrefix(strings.ToUpper(t), "AS") {
		return "asn", "AS" + m[1], nil
	}
	return "", "", fmt.Errorf("%q is not an IP address, IP range or network number (AS...)", t)
}

func (c *Cloudflare) rulesURL() string {
	return strings.TrimRight(c.BaseURL, "/") + "/zones/" + url.PathEscape(c.ZoneID) + "/firewall/access_rules/rules"
}

func (c *Cloudflare) note(a Action) string {
	n := "Kestiro response"
	if a.Reason != "" {
		n += ": " + a.Reason
	}
	if a.TTL > 0 {
		n += fmt.Sprintf(" (time limit %s)", a.TTL)
	}
	if len(n) > 300 {
		n = n[:300]
	}
	return n
}

// Plan describes the call without sending it.
func (c *Cloudflare) Plan(a Action) (string, error) {
	if !c.Supports(a.Kind) {
		return "", fmt.Errorf("the Cloudflare connector cannot run %s", a.Kind)
	}
	kind, val, err := cfTarget(a.Target)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("POST %s with mode=block, %s=%s; removed after %s", c.rulesURL(), kind, val, a.TTL), nil
}

func (c *Cloudflare) req(ctx context.Context, method, u string, body any) (map[string]any, error) {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	status, b, err := httpDo(ctx, c.HTTP, req)
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, vendorError("Cloudflare", status, b)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("Cloudflare sent an unreadable answer: %w", err)
	}
	if ok, _ := out["success"].(bool); !ok {
		return nil, fmt.Errorf("Cloudflare reported a failure: %s", cfErrors(out))
	}
	return out, nil
}

func cfErrors(m map[string]any) string {
	var msgs []string
	if es, ok := m["errors"].([]any); ok {
		for _, e := range es {
			if em, ok := e.(map[string]any); ok {
				msgs = append(msgs, fmt.Sprint(em["message"]))
			}
		}
	}
	if len(msgs) == 0 {
		return "no details"
	}
	return strings.Join(msgs, "; ")
}

// Act creates the block rule.
func (c *Cloudflare) Act(ctx context.Context, a Action) (*Receipt, error) {
	kind, val, err := cfTarget(a.Target)
	if err != nil {
		return nil, err
	}
	out, err := c.req(ctx, http.MethodPost, c.rulesURL(), map[string]any{
		"mode": "block", "configuration": map[string]string{"target": kind, "value": val}, "notes": c.note(a)})
	if err != nil {
		return nil, err
	}
	res, _ := out["result"].(map[string]any)
	id, _ := res["id"].(string)
	if id == "" {
		return nil, errors.New("Cloudflare did not return a rule ID")
	}
	now := time.Now().UTC()
	r := &Receipt{Adapter: c.Name(), Kind: a.Kind, Target: val, VendorRef: id, CreatedAt: now}
	if a.TTL > 0 {
		r.ExpiresAt = now.Add(a.TTL)
	}
	return r, nil
}

// Check reads the rule back.
func (c *Cloudflare) Check(ctx context.Context, r *Receipt) (Check, error) {
	req, err := http.NewRequest(http.MethodGet, c.rulesURL()+"/"+url.PathEscape(r.VendorRef), nil)
	if err != nil {
		return Check{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	status, b, err := httpDo(ctx, c.HTTP, req)
	if err != nil {
		return Check{}, err
	}
	if status == 404 {
		return Check{Known: true, Present: false, Detail: "The block rule does not exist"}, nil
	}
	if status/100 != 2 {
		return Check{}, vendorError("Cloudflare", status, b)
	}
	var out struct {
		Success bool `json:"success"`
		Result  struct {
			Mode          string `json:"mode"`
			Configuration struct {
				Value string `json:"value"`
			} `json:"configuration"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return Check{}, err
	}
	if out.Result.Mode == "block" && out.Result.Configuration.Value == r.Target {
		return Check{Known: true, Present: true, Detail: "Block rule is live for " + r.Target}, nil
	}
	return Check{Known: true, Present: false, Detail: "Rule found but not blocking " + r.Target}, nil
}

// Undo deletes the rule.
func (c *Cloudflare) Undo(ctx context.Context, r *Receipt) error {
	_, err := c.req(ctx, http.MethodDelete, c.rulesURL()+"/"+url.PathEscape(r.VendorRef), nil)
	return err
}

// ---------------------------------------------------------------- Okta

// Okta signs users out everywhere and suspends accounts through the Okta
// Users API. It needs an API token of an administrator allowed to manage
// the users concerned.
type Okta struct {
	BaseURL string // https://<org>.okta.com
	Token   string // never logged
	HTTP    *http.Client
}

// NewOkta builds the adapter from explicit credentials.
func NewOkta(orgURL, token string) (*Okta, error) {
	u, err := url.Parse(strings.TrimSpace(orgURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("the Okta connector needs your organization address, like https://example.okta.com")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("the Okta connector needs an API token")
	}
	return &Okta{BaseURL: "https://" + u.Host, Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (o *Okta) Name() string { return "okta" }
func (o *Okta) Supports(kind string) bool {
	return kind == "revoke_sessions" || kind == "disable_account"
}

var oktaIDRe = regexp.MustCompile(`^[A-Za-z0-9@._+-]{3,200}$`)

func (o *Okta) userURL(id string) string {
	return strings.TrimRight(o.BaseURL, "/") + "/api/v1/users/" + url.PathEscape(id)
}

// Plan describes the call.
func (o *Okta) Plan(a Action) (string, error) {
	if !oktaIDRe.MatchString(a.Target) {
		return "", fmt.Errorf("%q is not an Okta user ID or login", a.Target)
	}
	switch a.Kind {
	case "revoke_sessions":
		return fmt.Sprintf("DELETE %s/sessions (signs the user out everywhere)", o.userURL(a.Target)), nil
	case "disable_account":
		return fmt.Sprintf("POST %s/lifecycle/suspend (undo: unsuspend)", o.userURL(a.Target)), nil
	}
	return "", fmt.Errorf("the Okta connector cannot run %s", a.Kind)
}

func (o *Okta) send(ctx context.Context, method, u string) (int, []byte, error) {
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "SSWS "+o.Token)
	return httpDo(ctx, o.HTTP, req)
}

// Act carries out the action.
func (o *Okta) Act(ctx context.Context, a Action) (*Receipt, error) {
	if _, err := o.Plan(a); err != nil {
		return nil, err
	}
	var status int
	var b []byte
	var err error
	switch a.Kind {
	case "revoke_sessions":
		status, b, err = o.send(ctx, http.MethodDelete, o.userURL(a.Target)+"/sessions")
	case "disable_account":
		status, b, err = o.send(ctx, http.MethodPost, o.userURL(a.Target)+"/lifecycle/suspend")
	}
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, vendorError("Okta", status, b)
	}
	return &Receipt{Adapter: o.Name(), Kind: a.Kind, Target: a.Target, VendorRef: a.Target, CreatedAt: time.Now().UTC()}, nil
}

// Check reads the user's status. Okta's API does not list a user's
// sessions, so a session sign-out cannot be confirmed and is reported as
// such.
func (o *Okta) Check(ctx context.Context, r *Receipt) (Check, error) {
	if r.Kind == "revoke_sessions" {
		return Check{Known: false, Detail: "Okta accepted the sign-out. Its API cannot list a user's sessions, so confirm in the Okta admin console."}, nil
	}
	status, b, err := o.send(ctx, http.MethodGet, o.userURL(r.Target))
	if err != nil {
		return Check{}, err
	}
	if status/100 != 2 {
		return Check{}, vendorError("Okta", status, b)
	}
	var u struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(b, &u); err != nil {
		return Check{}, err
	}
	return Check{Known: true, Present: u.Status == "SUSPENDED", Detail: "Account status: " + strings.ToLower(u.Status)}, nil
}

// Undo unsuspends the account. A sign-out needs no undo.
func (o *Okta) Undo(ctx context.Context, r *Receipt) error {
	if r.Kind == "revoke_sessions" {
		return nil
	}
	status, b, err := o.send(ctx, http.MethodPost, o.userURL(r.Target)+"/lifecycle/unsuspend")
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return vendorError("Okta", status, b)
	}
	return nil
}

// ---------------------------------------------------------------- CrowdStrike

const defaultCrowdStrikeURL = "https://api.crowdstrike.com"

// CrowdStrike isolates hosts ("network containment") through the Falcon
// Hosts API. It needs an API client with Hosts: Read and Write.
type CrowdStrike struct {
	BaseURL      string
	ClientID     string
	ClientSecret string // never logged
	HTTP         *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewCrowdStrike builds the adapter from explicit credentials. baseURL may
// be empty (US-1) or the cloud's API address (for example
// https://api.eu-1.crowdstrike.com).
func NewCrowdStrike(baseURL, clientID, secret string) (*CrowdStrike, error) {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(secret) == "" {
		return nil, errors.New("the CrowdStrike connector needs an API client ID and secret")
	}
	if baseURL == "" {
		baseURL = defaultCrowdStrikeURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.User != nil || !crowdStrikeHost(u.Hostname()) {
		return nil, errors.New("the CrowdStrike API address must be an https://api...crowdstrike.com address")
	}
	return &CrowdStrike{BaseURL: strings.TrimRight(baseURL, "/"), ClientID: clientID, ClientSecret: secret, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

// crowdStrikeHost accepts crowdstrike.com and its subdomains only. A plain
// suffix check would also accept look-alike domains such as
// evilcrowdstrike.com, which would then receive the client secret.
func crowdStrikeHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	return h == "crowdstrike.com" || strings.HasSuffix(h, ".crowdstrike.com")
}

func (c *CrowdStrike) Name() string              { return "crowdstrike" }
func (c *CrowdStrike) Supports(kind string) bool { return kind == "isolate_host" }

var csIDRe = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)

// Plan describes the call.
func (c *CrowdStrike) Plan(a Action) (string, error) {
	if !c.Supports(a.Kind) {
		return "", fmt.Errorf("the CrowdStrike connector cannot run %s", a.Kind)
	}
	if !csIDRe.MatchString(a.Target) {
		return "", fmt.Errorf("%q is not a CrowdStrike device ID (32 hexadecimal characters)", a.Target)
	}
	return fmt.Sprintf("POST %s/devices/entities/devices-actions/v2?action_name=contain for device %s (undo: lift_containment)", c.BaseURL, a.Target), nil
}

func (c *CrowdStrike) bearer(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiry) {
		return c.token, nil
	}
	form := url.Values{"client_id": {c.ClientID}, "client_secret": {c.ClientSecret}}
	req, err := http.NewRequest(http.MethodPost, c.BaseURL+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, b, err := httpDo(ctx, c.HTTP, req)
	if err != nil {
		return "", err
	}
	if status/100 != 2 {
		return "", vendorError("CrowdStrike", status, b)
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &t); err != nil || t.AccessToken == "" {
		return "", errors.New("CrowdStrike did not return an access token")
	}
	c.token = t.AccessToken
	c.expiry = time.Now().Add(time.Duration(max(t.ExpiresIn-60, 30)) * time.Second)
	return c.token, nil
}

func (c *CrowdStrike) call(ctx context.Context, method, path string, body any) ([]byte, error) {
	tok, err := c.bearer(ctx)
	if err != nil {
		return nil, err
	}
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	status, b, err := httpDo(ctx, c.HTTP, req)
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, vendorError("CrowdStrike", status, b)
	}
	return b, nil
}

func (c *CrowdStrike) deviceAction(ctx context.Context, action, id string) error {
	b, err := c.call(ctx, http.MethodPost, "/devices/entities/devices-actions/v2?action_name="+url.QueryEscape(action), map[string]any{"ids": []string{id}})
	if err != nil {
		return err
	}
	var out struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(b, &out) == nil && len(out.Errors) > 0 {
		return fmt.Errorf("CrowdStrike reported: %s", out.Errors[0].Message)
	}
	return nil
}

// Act requests network containment.
func (c *CrowdStrike) Act(ctx context.Context, a Action) (*Receipt, error) {
	if _, err := c.Plan(a); err != nil {
		return nil, err
	}
	if err := c.deviceAction(ctx, "contain", a.Target); err != nil {
		return nil, err
	}
	return &Receipt{Adapter: c.Name(), Kind: a.Kind, Target: a.Target, VendorRef: a.Target, CreatedAt: time.Now().UTC()}, nil
}

// Check reads the device's containment status.
func (c *CrowdStrike) Check(ctx context.Context, r *Receipt) (Check, error) {
	b, err := c.call(ctx, http.MethodGet, "/devices/entities/devices/v2?ids="+url.QueryEscape(r.Target), nil)
	if err != nil {
		return Check{}, err
	}
	var out struct {
		Resources []struct {
			Status string `json:"status"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return Check{}, err
	}
	if len(out.Resources) == 0 {
		return Check{}, errors.New("CrowdStrike does not know this device")
	}
	st := out.Resources[0].Status
	switch st {
	case "contained":
		return Check{Known: true, Present: true, Detail: "Host is isolated"}, nil
	case "containment_pending":
		return Check{Known: false, Detail: "Isolation is pending: the host has not checked in yet"}, nil
	case "lift_containment_pending":
		return Check{Known: false, Detail: "Release is pending: the host has not checked in yet"}, nil
	}
	return Check{Known: true, Present: false, Detail: "Host status: " + st}, nil
}

// Undo lifts containment.
func (c *CrowdStrike) Undo(ctx context.Context, r *Receipt) error {
	return c.deviceAction(ctx, "lift_containment", r.Target)
}

// ---------------------------------------------------------------- health

// Pinger is implemented by connectors that can check, read-only, that
// their credentials work and the vendor answers (control health, EID-008).
type Pinger interface {
	Ping(ctx context.Context) error
}

// Ping reads the zone.
func (c *Cloudflare) Ping(ctx context.Context) error {
	_, err := c.req(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+"/zones/"+url.PathEscape(c.ZoneID), nil)
	return err
}

// Ping reads the token owner's own user record.
func (o *Okta) Ping(ctx context.Context) error {
	status, b, err := o.send(ctx, http.MethodGet, strings.TrimRight(o.BaseURL, "/")+"/api/v1/users/me")
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return vendorError("Okta", status, b)
	}
	return nil
}

// Ping gets a token and lists one device ID.
func (c *CrowdStrike) Ping(ctx context.Context) error {
	_, err := c.call(ctx, http.MethodGet, "/devices/queries/devices/v1?limit=1", nil)
	return err
}
