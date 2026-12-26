// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

// Kestiro AI credits as a provider. "kestiro models connect kestiro-cloud"
// adds the provider "kestiro": an OpenAI-compatible endpoint of the user's
// Kestiro Cloud organization (<server>/api/v1/orgs/<org>/ai/v1), paid with
// the organization's AI credits. Its key is the existing Kestiro Cloud
// sign-in (or KESTIRO_TOKEN); no extra secret is stored.
//
// With model.routing: kestiro, a task the user has not set a model for goes
// to "kestiro:task:<task>": Kestiro Cloud picks the model from the routes
// the organization and Kestiro staff set (and keeps verify and judge on a
// model independent of the one that did the work). The user's own task
// models still win, and the user's fallbacks are tried when Cloud cannot
// answer (offline, out of credits).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// KestiroProvider is the provider name of Kestiro AI credits.
const KestiroProvider = "kestiro"

// RoutingKestiro is the model.routing value that sends tasks to Kestiro Cloud.
const RoutingKestiro = "kestiro"

// TaskModel is the model name that asks Kestiro Cloud to route a task.
func TaskModel(task string) string { return "task:" + task }

// CloudKeys answers the key of the kestiro provider with the Kestiro Cloud
// sign-in and every other provider from Base.
type CloudKeys struct {
	Base  KeySource
	Token func() (string, error)
}

// Lookup implements KeySource.
func (c CloudKeys) Lookup(provider string, envNames ...string) (string, string, error) {
	if provider == KestiroProvider {
		if c.Token == nil {
			return "", "", &Error{Kind: KindNoKey, Provider: provider, Message: "sign in with kestiro cloud login"}
		}
		tok, err := c.Token()
		if err != nil || strings.TrimSpace(tok) == "" {
			return "", "", &Error{Kind: KindNoKey, Provider: provider, Message: "sign in with kestiro cloud login (or set KESTIRO_TOKEN)"}
		}
		return tok, "Kestiro Cloud sign-in", nil
	}
	if c.Base == nil {
		return "", "", errors.New("no key store")
	}
	return c.Base.Lookup(provider, envNames...)
}

// CloudRoute is one task's chain as Kestiro Cloud reports it.
type CloudRoute struct {
	Task    string   `json:"task"`
	Chain   []string `json:"chain"`
	Source  string   `json:"source"`
	Problem string   `json:"problem,omitempty"`
}

// CloudRoutes is the organization's routing as last fetched.
type CloudRoutes struct {
	FetchedAt time.Time    `json:"fetched_at"`
	Currency  string       `json:"currency"`
	Tasks     []CloudRoute `json:"tasks"`
}

// Has reports whether Cloud has a model chain for task.
func (c *CloudRoutes) Has(task string) bool {
	if c == nil {
		return false
	}
	for _, t := range c.Tasks {
		if t.Task == task {
			return len(t.Chain) > 0
		}
	}
	return false
}

// CloudBaseURL is the provider address for an organization.
func CloudBaseURL(server, orgID string) string {
	return strings.TrimRight(server, "/") + "/api/v1/orgs/" + orgID + "/ai/v1"
}

// FetchCloudRoutes reads GET /api/v1/orgs/<org>/ai/routes.
func FetchCloudRoutes(ctx context.Context, hc *http.Client, server, orgID, token string) (*CloudRoutes, error) {
	hc = safeClient(hc)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(server, "/")+"/api/v1/orgs/"+orgID+"/ai/routes", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	res, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Kestiro Cloud could not be reached: %s", scrubKey(err, token).Error())
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode != http.StatusOK {
		_, code, msg := genericError(body)
		if msg == "" {
			msg = http.StatusText(res.StatusCode)
		}
		return nil, &Error{Kind: classify(KestiroProvider, "", res.StatusCode, "", code, msg, res.Header).Kind, Provider: KestiroProvider, Status: res.StatusCode, Message: cleanMessage(msg)}
	}
	var out CloudRoutes
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &Error{Kind: KindBadResponse, Provider: KestiroProvider, Message: "the routes answer was not understood"}
	}
	out.FetchedAt = time.Now().UTC()
	return &out, nil
}

// RoutesCacheFile is where the last fetched routes are kept (no secrets).
func RoutesCacheFile(home string) string { return filepath.Join(home, "cloud-ai-routes.json") }

// SaveCloudRoutes writes the cache (mode 0600).
func SaveCloudRoutes(path string, r *CloudRoutes) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// LoadCloudRoutes reads the cache (nil when missing or unreadable).
func LoadCloudRoutes(path string) *CloudRoutes {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var r CloudRoutes
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	return &r
}
