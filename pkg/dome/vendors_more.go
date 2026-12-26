// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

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
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/rotate"
)

func httpsURL(raw, what string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("%s needs an https address", what)
	}
	if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("%s needs an https address", what)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func jsonCall(ctx context.Context, hc *http.Client, method, u, auth string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return 0, nil, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return httpDo(ctx, hc, req)
}

// ---------------------------------------------------------------- Entra ID

// Entra signs users out and disables accounts through Microsoft Graph.
type Entra struct {
	BaseURL      string
	TokenURL     string
	Tenant       string
	ClientID     string
	ClientSecret string
	HTTP         *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewEntra builds the adapter from explicit credentials.
func NewEntra(tenant, clientID, secret string) (*Entra, error) {
	if strings.TrimSpace(tenant) == "" || strings.TrimSpace(clientID) == "" || strings.TrimSpace(secret) == "" {
		return nil, errors.New("the Entra ID connector needs a tenant, a client ID and a client secret")
	}
	return &Entra{
		BaseURL: "https://graph.microsoft.com/v1.0", TokenURL: "https://login.microsoftonline.com/" + url.PathEscape(tenant) + "/oauth2/v2.0/token",
		Tenant: tenant, ClientID: clientID, ClientSecret: secret, HTTP: &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (e *Entra) Name() string { return "entra" }
func (e *Entra) Supports(kind string) bool {
	return kind == "revoke_sessions" || kind == "disable_account"
}

var entraIDRe = regexp.MustCompile(`^[A-Za-z0-9@._+-]{3,200}$`)

func (e *Entra) Plan(a Action) (string, error) {
	if !entraIDRe.MatchString(a.Target) {
		return "", fmt.Errorf("%q is not an Entra ID user ID or user principal name", a.Target)
	}
	switch a.Kind {
	case "revoke_sessions":
		return fmt.Sprintf("POST %s/users/%s/revokeSignInSessions", e.BaseURL, a.Target), nil
	case "disable_account":
		return fmt.Sprintf("PATCH %s/users/%s accountEnabled=false (undo: enable)", e.BaseURL, a.Target), nil
	}
	return "", fmt.Errorf("the Entra ID connector cannot run %s", a.Kind)
}

func (e *Entra) bearer(ctx context.Context) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.token != "" && time.Now().Before(e.expiry) {
		return e.token, nil
	}
	form := url.Values{"client_id": {e.ClientID}, "client_secret": {e.ClientSecret}, "grant_type": {"client_credentials"}, "scope": {"https://graph.microsoft.com/.default"}}
	req, err := http.NewRequest(http.MethodPost, e.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, b, err := httpDo(ctx, e.HTTP, req)
	if err != nil {
		return "", err
	}
	if status/100 != 2 {
		return "", vendorError("Entra ID", status, b)
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if json.Unmarshal(b, &t) != nil || t.AccessToken == "" {
		return "", errors.New("Entra ID did not return an access token")
	}
	e.token = t.AccessToken
	e.expiry = time.Now().Add(time.Duration(max(t.ExpiresIn-60, 30)) * time.Second)
	return e.token, nil
}

func (e *Entra) graph(ctx context.Context, method, path string, body any) (int, []byte, error) {
	tok, err := e.bearer(ctx)
	if err != nil {
		return 0, nil, err
	}
	return jsonCall(ctx, e.HTTP, method, strings.TrimRight(e.BaseURL, "/")+path, "Bearer "+tok, body)
}

func (e *Entra) Act(ctx context.Context, a Action) (*Receipt, error) {
	if _, err := e.Plan(a); err != nil {
		return nil, err
	}
	var status int
	var b []byte
	var err error
	switch a.Kind {
	case "revoke_sessions":
		status, b, err = e.graph(ctx, http.MethodPost, "/users/"+url.PathEscape(a.Target)+"/revokeSignInSessions", map[string]any{})
	case "disable_account":
		status, b, err = e.graph(ctx, http.MethodPatch, "/users/"+url.PathEscape(a.Target), map[string]any{"accountEnabled": false})
	}
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, vendorError("Entra ID", status, b)
	}
	return &Receipt{Adapter: e.Name(), Kind: a.Kind, Target: a.Target, VendorRef: a.Target, CreatedAt: time.Now().UTC()}, nil
}

func (e *Entra) Check(ctx context.Context, r *Receipt) (Check, error) {
	status, b, err := e.graph(ctx, http.MethodGet, "/users/"+url.PathEscape(r.Target)+"?$select=accountEnabled,id", nil)
	if err != nil {
		return Check{}, err
	}
	if status/100 != 2 {
		return Check{}, vendorError("Entra ID", status, b)
	}
	var u struct {
		AccountEnabled *bool `json:"accountEnabled"`
	}
	_ = json.Unmarshal(b, &u)
	if r.Kind == "revoke_sessions" {
		return Check{Present: true, Known: false, Detail: "Entra ID does not list a user's sessions; the sign-out was accepted"}, nil
	}
	if u.AccountEnabled != nil && !*u.AccountEnabled {
		return Check{Present: true, Known: true, Detail: "the account is disabled"}, nil
	}
	return Check{Present: false, Known: true, Detail: "the account is still enabled"}, nil
}

func (e *Entra) Undo(ctx context.Context, r *Receipt) error {
	if r.Kind != "disable_account" {
		return nil
	}
	status, b, err := e.graph(ctx, http.MethodPatch, "/users/"+url.PathEscape(r.Target), map[string]any{"accountEnabled": true})
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return vendorError("Entra ID", status, b)
	}
	return nil
}

// ---------------------------------------------------------------- SentinelOne

// SentinelOne isolates a host through the SentinelOne agents API.
type SentinelOne struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewSentinelOne builds the adapter from explicit credentials.
func NewSentinelOne(apiURL, token string) (*SentinelOne, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("the SentinelOne connector needs an API token")
	}
	base := strings.TrimSpace(apiURL)
	if base == "" {
		return nil, errors.New("the SentinelOne connector needs your console address")
	}
	u, err := httpsURL(base, "the SentinelOne connector")
	if err != nil {
		return nil, err
	}
	return &SentinelOne{BaseURL: u, Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (s *SentinelOne) Name() string              { return "sentinelone" }
func (s *SentinelOne) Supports(kind string) bool { return kind == "isolate_host" }

var s1IDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (s *SentinelOne) Plan(a Action) (string, error) {
	if !s1IDRe.MatchString(a.Target) {
		return "", fmt.Errorf("%q is not a SentinelOne agent ID", a.Target)
	}
	return fmt.Sprintf("POST %s/web/api/v2.1/agents/actions/disconnect for agent %s (undo: connect)", s.BaseURL, a.Target), nil
}

func (s *SentinelOne) call(ctx context.Context, method, path string, body any) (int, []byte, error) {
	return jsonCall(ctx, s.HTTP, method, s.BaseURL+path, "ApiToken "+s.Token, body)
}

func (s *SentinelOne) Act(ctx context.Context, a Action) (*Receipt, error) {
	if _, err := s.Plan(a); err != nil {
		return nil, err
	}
	status, b, err := s.call(ctx, http.MethodPost, "/web/api/v2.1/agents/actions/disconnect", map[string]any{"filter": map[string]any{"ids": []string{a.Target}}})
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, vendorError("SentinelOne", status, b)
	}
	return &Receipt{Adapter: s.Name(), Kind: a.Kind, Target: a.Target, VendorRef: a.Target, CreatedAt: time.Now().UTC()}, nil
}

func (s *SentinelOne) Check(ctx context.Context, r *Receipt) (Check, error) {
	status, b, err := s.call(ctx, http.MethodGet, "/web/api/v2.1/agents?ids="+url.QueryEscape(r.Target), nil)
	if err != nil {
		return Check{}, err
	}
	if status/100 != 2 {
		return Check{}, vendorError("SentinelOne", status, b)
	}
	var out struct {
		Data []struct {
			NetworkStatus string `json:"networkStatus"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &out)
	if len(out.Data) == 0 {
		return Check{Known: true, Detail: "SentinelOne did not return the agent"}, nil
	}
	if strings.EqualFold(out.Data[0].NetworkStatus, "disconnected") {
		return Check{Present: true, Known: true, Detail: "the agent is disconnected"}, nil
	}
	return Check{Known: true, Detail: "the agent is still connected"}, nil
}

func (s *SentinelOne) Undo(ctx context.Context, r *Receipt) error {
	status, b, err := s.call(ctx, http.MethodPost, "/web/api/v2.1/agents/actions/connect", map[string]any{"filter": map[string]any{"ids": []string{r.Target}}})
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return vendorError("SentinelOne", status, b)
	}
	return nil
}

// ---------------------------------------------------------------- Defender

// Defender isolates a machine through Microsoft Defender for Endpoint.
type Defender struct {
	BaseURL      string
	TokenURL     string
	Tenant       string
	ClientID     string
	ClientSecret string
	HTTP         *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewDefender builds the adapter from explicit credentials.
func NewDefender(tenant, clientID, secret string) (*Defender, error) {
	if strings.TrimSpace(tenant) == "" || strings.TrimSpace(clientID) == "" || strings.TrimSpace(secret) == "" {
		return nil, errors.New("the Defender connector needs a tenant, a client ID and a client secret")
	}
	return &Defender{
		BaseURL: "https://api.securitycenter.microsoft.com", TokenURL: "https://login.microsoftonline.com/" + url.PathEscape(tenant) + "/oauth2/v2.0/token",
		Tenant: tenant, ClientID: clientID, ClientSecret: secret, HTTP: &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (d *Defender) Name() string              { return "defender" }
func (d *Defender) Supports(kind string) bool { return kind == "isolate_host" }

var defenderIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

func (d *Defender) Plan(a Action) (string, error) {
	if !defenderIDRe.MatchString(a.Target) {
		return "", fmt.Errorf("%q is not a Defender machine ID", a.Target)
	}
	return fmt.Sprintf("POST %s/api/machines/%s/isolate (undo: unisolate)", d.BaseURL, a.Target), nil
}

func (d *Defender) bearer(ctx context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.token != "" && time.Now().Before(d.expiry) {
		return d.token, nil
	}
	form := url.Values{"client_id": {d.ClientID}, "client_secret": {d.ClientSecret}, "grant_type": {"client_credentials"}, "scope": {"https://api.securitycenter.microsoft.com/.default"}}
	req, err := http.NewRequest(http.MethodPost, d.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, b, err := httpDo(ctx, d.HTTP, req)
	if err != nil {
		return "", err
	}
	if status/100 != 2 {
		return "", vendorError("Defender", status, b)
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if json.Unmarshal(b, &t) != nil || t.AccessToken == "" {
		return "", errors.New("Defender did not return an access token")
	}
	d.token = t.AccessToken
	d.expiry = time.Now().Add(time.Duration(max(t.ExpiresIn-60, 30)) * time.Second)
	return d.token, nil
}

func (d *Defender) call(ctx context.Context, method, path string, body any) (int, []byte, error) {
	tok, err := d.bearer(ctx)
	if err != nil {
		return 0, nil, err
	}
	return jsonCall(ctx, d.HTTP, method, strings.TrimRight(d.BaseURL, "/")+path, "Bearer "+tok, body)
}

func (d *Defender) Act(ctx context.Context, a Action) (*Receipt, error) {
	if _, err := d.Plan(a); err != nil {
		return nil, err
	}
	status, b, err := d.call(ctx, http.MethodPost, "/api/machines/"+url.PathEscape(a.Target)+"/isolate", map[string]any{"Comment": a.Reason, "IsolationType": "Full"})
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, vendorError("Defender", status, b)
	}
	return &Receipt{Adapter: d.Name(), Kind: a.Kind, Target: a.Target, VendorRef: a.Target, CreatedAt: time.Now().UTC()}, nil
}

func (d *Defender) Check(ctx context.Context, r *Receipt) (Check, error) {
	status, b, err := d.call(ctx, http.MethodGet, "/api/machines/"+url.PathEscape(r.Target), nil)
	if err != nil {
		return Check{}, err
	}
	if status/100 != 2 {
		return Check{}, vendorError("Defender", status, b)
	}
	var m struct {
		Isolation string `json:"isolationState"`
	}
	_ = json.Unmarshal(b, &m)
	if strings.EqualFold(m.Isolation, "Isolated") {
		return Check{Present: true, Known: true, Detail: "the machine is isolated"}, nil
	}
	return Check{Known: true, Detail: "the machine is not isolated"}, nil
}

func (d *Defender) Undo(ctx context.Context, r *Receipt) error {
	status, b, err := d.call(ctx, http.MethodPost, "/api/machines/"+url.PathEscape(r.Target)+"/unisolate", map[string]any{"Comment": "Kestiro undo"})
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return vendorError("Defender", status, b)
	}
	return nil
}

// ---------------------------------------------------------------- Kubernetes

// Kubernetes quarantines a workload by scaling it to zero.
type Kubernetes struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewKubernetes builds the adapter from explicit credentials.
func NewKubernetes(apiURL, token string) (*Kubernetes, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("the Kubernetes connector needs a bearer token")
	}
	u, err := httpsURL(apiURL, "the Kubernetes connector")
	if err != nil {
		return nil, err
	}
	return &Kubernetes{BaseURL: u, Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (k *Kubernetes) Name() string              { return "kubernetes" }
func (k *Kubernetes) Supports(kind string) bool { return kind == "quarantine_workload" }

var kubeTargetRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?/[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

func (k *Kubernetes) Plan(a Action) (string, error) {
	if !kubeTargetRe.MatchString(a.Target) {
		return "", fmt.Errorf("%q is not a Kubernetes workload as namespace/name", a.Target)
	}
	ns, name, _ := strings.Cut(a.Target, "/")
	return fmt.Sprintf("PATCH %s/apis/apps/v1/namespaces/%s/deployments/%s replicas=0 (undo: restore replicas)", k.BaseURL, ns, name), nil
}

func (k *Kubernetes) deployURL(target string) string {
	ns, name, _ := strings.Cut(target, "/")
	return k.BaseURL + "/apis/apps/v1/namespaces/" + url.PathEscape(ns) + "/deployments/" + url.PathEscape(name)
}

func (k *Kubernetes) replicas(ctx context.Context, target string) (int, error) {
	status, b, err := jsonCall(ctx, k.HTTP, http.MethodGet, k.deployURL(target), "Bearer "+k.Token, nil)
	if err != nil {
		return 0, err
	}
	if status/100 != 2 {
		return 0, vendorError("Kubernetes", status, b)
	}
	var d struct {
		Spec struct {
			Replicas *int `json:"replicas"`
		} `json:"spec"`
	}
	if json.Unmarshal(b, &d) != nil {
		return 0, errors.New("Kubernetes did not return the workload")
	}
	if d.Spec.Replicas == nil {
		return 1, nil
	}
	return *d.Spec.Replicas, nil
}

func (k *Kubernetes) scale(ctx context.Context, target string, n int) error {
	status, b, err := jsonCall(ctx, k.HTTP, http.MethodPatch, k.deployURL(target), "Bearer "+k.Token, map[string]any{"spec": map[string]any{"replicas": n}})
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return vendorError("Kubernetes", status, b)
	}
	return nil
}

func (k *Kubernetes) Act(ctx context.Context, a Action) (*Receipt, error) {
	if _, err := k.Plan(a); err != nil {
		return nil, err
	}
	prev, err := k.replicas(ctx, a.Target)
	if err != nil {
		return nil, err
	}
	if err := k.scale(ctx, a.Target, 0); err != nil {
		return nil, err
	}
	return &Receipt{Adapter: k.Name(), Kind: a.Kind, Target: a.Target, VendorRef: fmt.Sprintf("%s:%d", a.Target, prev), CreatedAt: time.Now().UTC()}, nil
}

func (k *Kubernetes) Check(ctx context.Context, r *Receipt) (Check, error) {
	n, err := k.replicas(ctx, r.Target)
	if err != nil {
		return Check{}, err
	}
	if n == 0 {
		return Check{Present: true, Known: true, Detail: "the workload is scaled to zero"}, nil
	}
	return Check{Known: true, Detail: fmt.Sprintf("the workload still has %d replicas", n)}, nil
}

func (k *Kubernetes) Undo(ctx context.Context, r *Receipt) error {
	n := 1
	if _, rest, ok := strings.Cut(r.VendorRef, ":"); ok {
		fmt.Sscanf(rest, "%d", &n)
		if n < 1 {
			n = 1
		}
	}
	return k.scale(ctx, r.Target, n)
}

// ---------------------------------------------------------------- AWS WAF

// AWSWAF adds an IP address to a WAFv2 IP set.
type AWSWAF struct {
	BaseURL   string
	Region    string
	Scope     string
	IPSetName string
	IPSetID   string
	KeyID     string
	Secret    string
	Token     string
	HTTP      *http.Client
}

// NewAWSWAF builds the adapter from explicit credentials.
func NewAWSWAF(region, scope, name, id, keyID, secret string) (*AWSWAF, error) {
	if strings.TrimSpace(keyID) == "" || strings.TrimSpace(secret) == "" {
		return nil, errors.New("the AWS WAF connector needs an access key ID and secret")
	}
	if strings.TrimSpace(name) == "" || strings.TrimSpace(id) == "" {
		return nil, errors.New("the AWS WAF connector needs the IP set name and ID")
	}
	if region == "" {
		region = "us-east-1"
	}
	if scope == "" {
		scope = "REGIONAL"
	}
	return &AWSWAF{
		BaseURL: "https://wafv2." + region + ".amazonaws.com", Region: region, Scope: strings.ToUpper(scope),
		IPSetName: name, IPSetID: id, KeyID: keyID, Secret: secret, HTTP: &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (w *AWSWAF) Name() string              { return "aws-waf" }
func (w *AWSWAF) Supports(kind string) bool { return kind == "block_ip" }

func wafCIDR(t string) (string, error) {
	t = strings.TrimSpace(t)
	if ip := net.ParseIP(t); ip != nil {
		if ip.To4() != nil {
			return t + "/32", nil
		}
		return t + "/128", nil
	}
	if _, _, err := net.ParseCIDR(t); err == nil {
		return t, nil
	}
	return "", fmt.Errorf("%q is not an IP address or network", t)
}

func (w *AWSWAF) Plan(a Action) (string, error) {
	cidr, err := wafCIDR(a.Target)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("UpdateIPSet %s (%s) add %s", w.IPSetName, w.IPSetID, cidr), nil
}

func (w *AWSWAF) call(ctx context.Context, target string, body any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(w.BaseURL, "/")+"/", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	rotate.SignV4(req, b, w.KeyID, w.Secret, w.Token, w.Region, "wafv2", time.Now().UTC())
	status, out, err := httpDo(ctx, w.HTTP, req)
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, vendorError("AWS WAF", status, out)
	}
	return out, nil
}

type wafIPSet struct {
	IPSet struct {
		Addresses []string `json:"Addresses"`
	} `json:"IPSet"`
	LockToken string `json:"LockToken"`
}

func (w *AWSWAF) get(ctx context.Context) (wafIPSet, error) {
	b, err := w.call(ctx, "AWSWAF_20190729.GetIPSet", map[string]any{"Name": w.IPSetName, "Scope": w.Scope, "Id": w.IPSetID})
	if err != nil {
		return wafIPSet{}, err
	}
	var out wafIPSet
	if json.Unmarshal(b, &out) != nil {
		return wafIPSet{}, errors.New("AWS WAF did not return the IP set")
	}
	return out, nil
}

func (w *AWSWAF) put(ctx context.Context, addrs []string, lock string) error {
	_, err := w.call(ctx, "AWSWAF_20190729.UpdateIPSet", map[string]any{
		"Name": w.IPSetName, "Scope": w.Scope, "Id": w.IPSetID, "Addresses": addrs, "LockToken": lock,
	})
	return err
}

func (w *AWSWAF) Act(ctx context.Context, a Action) (*Receipt, error) {
	cidr, err := wafCIDR(a.Target)
	if err != nil {
		return nil, err
	}
	cur, err := w.get(ctx)
	if err != nil {
		return nil, err
	}
	for _, x := range cur.IPSet.Addresses {
		if x == cidr {
			return &Receipt{Adapter: w.Name(), Kind: a.Kind, Target: a.Target, VendorRef: cidr, CreatedAt: time.Now().UTC()}, nil
		}
	}
	if err := w.put(ctx, append(append([]string{}, cur.IPSet.Addresses...), cidr), cur.LockToken); err != nil {
		return nil, err
	}
	return &Receipt{Adapter: w.Name(), Kind: a.Kind, Target: a.Target, VendorRef: cidr, CreatedAt: time.Now().UTC()}, nil
}

func (w *AWSWAF) Check(ctx context.Context, r *Receipt) (Check, error) {
	cur, err := w.get(ctx)
	if err != nil {
		return Check{}, err
	}
	for _, x := range cur.IPSet.Addresses {
		if x == r.VendorRef {
			return Check{Present: true, Known: true, Detail: "the address is in the IP set"}, nil
		}
	}
	return Check{Known: true, Detail: "the address is not in the IP set"}, nil
}

func (w *AWSWAF) Undo(ctx context.Context, r *Receipt) error {
	cur, err := w.get(ctx)
	if err != nil {
		return err
	}
	var keep []string
	for _, x := range cur.IPSet.Addresses {
		if x != r.VendorRef {
			keep = append(keep, x)
		}
	}
	return w.put(ctx, keep, cur.LockToken)
}

// ---------------------------------------------------------------- AWS IAM

// AWSIAM deactivates an access key.
type AWSIAM struct {
	BaseURL string
	KeyID   string
	Secret  string
	Token   string
	HTTP    *http.Client
}

// NewAWSIAM builds the adapter from explicit credentials.
func NewAWSIAM(keyID, secret string) (*AWSIAM, error) {
	if strings.TrimSpace(keyID) == "" || strings.TrimSpace(secret) == "" {
		return nil, errors.New("the AWS IAM connector needs an access key ID and secret")
	}
	return &AWSIAM{BaseURL: "https://iam.amazonaws.com", KeyID: keyID, Secret: secret, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (a *AWSIAM) Name() string              { return "aws-iam" }
func (a *AWSIAM) Supports(kind string) bool { return kind == "disable_account" }

var awsKeyRe = regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`)

func (a *AWSIAM) Plan(act Action) (string, error) {
	if !awsKeyRe.MatchString(act.Target) {
		return "", fmt.Errorf("%q is not an AWS access key ID", act.Target)
	}
	return fmt.Sprintf("UpdateAccessKey %s Status=Inactive (undo: Active)", act.Target), nil
}

func (a *AWSIAM) query(ctx context.Context, params url.Values) (int, []byte, error) {
	body := params.Encode()
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(a.BaseURL, "/")+"/", strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	rotate.SignV4(req, []byte(body), a.KeyID, a.Secret, a.Token, "us-east-1", "iam", time.Now().UTC())
	return httpDo(ctx, a.HTTP, req)
}

func (a *AWSIAM) setStatus(ctx context.Context, key, status string) error {
	code, b, err := a.query(ctx, url.Values{"Action": {"UpdateAccessKey"}, "Version": {"2010-05-08"}, "AccessKeyId": {key}, "Status": {status}})
	if err != nil {
		return err
	}
	if code/100 != 2 {
		return vendorError("AWS IAM", code, b)
	}
	return nil
}

func (a *AWSIAM) Act(ctx context.Context, act Action) (*Receipt, error) {
	if _, err := a.Plan(act); err != nil {
		return nil, err
	}
	if err := a.setStatus(ctx, act.Target, "Inactive"); err != nil {
		return nil, err
	}
	return &Receipt{Adapter: a.Name(), Kind: act.Kind, Target: act.Target, VendorRef: act.Target, CreatedAt: time.Now().UTC()}, nil
}

func (a *AWSIAM) Check(ctx context.Context, r *Receipt) (Check, error) {
	code, b, err := a.query(ctx, url.Values{"Action": {"ListAccessKeys"}, "Version": {"2010-05-08"}})
	if err != nil {
		return Check{}, err
	}
	if code/100 != 2 {
		return Check{}, vendorError("AWS IAM", code, b)
	}
	text := string(b)
	if strings.Contains(text, r.Target) && strings.Contains(text, "Inactive") {
		return Check{Present: true, Known: true, Detail: "the access key is inactive"}, nil
	}
	if strings.Contains(text, r.Target) {
		return Check{Known: true, Detail: "the access key is still active"}, nil
	}
	return Check{Known: false, Detail: "AWS IAM did not list the access key"}, nil
}

func (a *AWSIAM) Undo(ctx context.Context, r *Receipt) error {
	return a.setStatus(ctx, r.Target, "Active")
}
