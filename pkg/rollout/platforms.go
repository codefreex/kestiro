// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// api talks to the published interface of a hosting platform.
type api struct {
	platform string
	base     string // changed in tests only
	header   http.Header
	client   *http.Client
	sign     func(req *http.Request, body []byte) error
	explain  func(b []byte) string // finds the message in an error answer
}

// APIError is an error answer of a platform.
type APIError struct {
	Platform string
	Status   int
	Message  string
}

func (e *APIError) Error() string {
	switch {
	case e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden:
		return fmt.Sprintf("%s does not accept the token for this (status %d)%s", e.Platform, e.Status, e.message())
	case e.Status == http.StatusNotFound:
		return fmt.Sprintf("%s does not know this project or version (status 404)%s", e.Platform, e.message())
	}
	return fmt.Sprintf("%s answers with status %d%s", e.Platform, e.Status, e.message())
}

func (e *APIError) message() string {
	if e.Message == "" {
		return ""
	}
	return ": " + e.Message
}

func newAPI(platform, base, token string) (*api, error) {
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return nil, fmt.Errorf("a token for %s is needed", platform)
	}
	return &api{platform: platform, base: base, header: http.Header{"Authorization": {"Bearer " + token}}, client: &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// do sends a request and reads the answer into out. Answers that ask for
// patience are repeated.
func (a *api) do(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, a.base+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		for k, v := range a.header {
			req.Header[k] = v
		}
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if a.sign != nil {
			if err := a.sign(req, body); err != nil {
				return err
			}
		}
		resp, err := a.client.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err // without the address
			}
			if try < 2 && method == http.MethodGet && ctx.Err() == nil {
				if sleep(ctx, time.Second) == nil {
					continue
				}
			}
			return fmt.Errorf("%s cannot be reached: %w", a.platform, err)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			if wait, _ := strconv.Atoi(resp.Header.Get("Retry-After")); try < 3 && wait <= 20 && sleep(ctx, time.Duration(max(wait, 1))*time.Second) == nil {
				continue
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return &APIError{a.platform, resp.StatusCode, clip(a.message(b), 300)}
		}
		if out == nil || len(bytes.TrimSpace(b)) == 0 {
			return nil
		}
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("%s gave an answer that Kestiro does not understand", a.platform)
		}
		return nil
	}
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// message finds the text in the usual shapes of error answers.
func (a *api) message(b []byte) string {
	var d struct {
		Message string          `json:"message"`
		Upper   string          `json:"Message"`
		Error   json.RawMessage `json:"error"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(b, &d)
	var inner struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(d.Error, &inner)
	for _, s := range []string{inner.Message, d.Message, d.Upper} {
		if s != "" {
			return s
		}
	}
	if len(d.Errors) > 0 {
		return d.Errors[0].Message
	}
	return ""
}

// allOrNothing is for platforms that switch all traffic at once. Partial
// shares that were asked for are left out, and people are told.
func allOrNothing([]int) []int { return []int{100} }

func steps(want []int) []int {
	out := slices.Clone(want)
	slices.Sort(out)
	return slices.Compact(out)
}

// ---------------------------------------------------------------- Cloudflare

// Cloudflare moves traffic between two versions of a Worker.
// https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/deployments/
type Cloudflare struct {
	Account, Script, Version string
	Public                   string // address of the Worker, to send requests to each version
	API                      *api

	old string
}

// NewCloudflare needs a token with the permission Workers Scripts: Edit.
func NewCloudflare(token, account, script, version, public string) (*Cloudflare, error) {
	a, err := newAPI("Cloudflare", "https://api.cloudflare.com/client/v4", token)
	return &Cloudflare{Account: account, Script: script, Version: version, Public: public, API: a}, err
}

type cfVersion struct {
	ID      string  `json:"version_id"`
	Percent float64 `json:"percentage"`
}

func (c *Cloudflare) path() string {
	return "/accounts/" + url.PathEscape(c.Account) + "/workers/scripts/" + url.PathEscape(c.Script) + "/deployments"
}

// Name implements Target.
func (c *Cloudflare) Name() string { return "Cloudflare Worker " + c.Script }

// Versions implements Target.
func (c *Cloudflare) Versions(ctx context.Context) (string, string, error) {
	var d struct {
		Result struct {
			Deployments []struct {
				Versions []cfVersion `json:"versions"`
			} `json:"deployments"`
		} `json:"result"`
	}
	if err := c.API.do(ctx, http.MethodGet, c.path(), nil, &d); err != nil {
		return "", "", err
	}
	if len(d.Result.Deployments) == 0 {
		return "", "", errors.New("the Worker has never been deployed")
	}
	live := d.Result.Deployments[0].Versions // the newest is the active one
	if len(live) != 1 {
		return "", "", errors.New("traffic is already split between two versions; finish or end that first")
	}
	c.old = live[0].ID
	return c.old, c.Version, nil
}

// Shares implements Target.
func (c *Cloudflare) Shares(want []int) []int { return steps(want) }

// Start implements Target.
func (c *Cloudflare) Start(context.Context) error { return nil }

func (c *Cloudflare) deploy(ctx context.Context, query string, v ...cfVersion) error {
	return c.API.do(ctx, http.MethodPost, c.path()+query, map[string]any{"strategy": "percentage", "versions": v,
		"annotations": map[string]string{"workers/message": "Kestiro rollout"}}, nil)
}

// Shift implements Target.
func (c *Cloudflare) Shift(ctx context.Context, percent int) error {
	if percent >= 100 {
		return c.deploy(ctx, "", cfVersion{c.Version, 100})
	}
	return c.deploy(ctx, "", cfVersion{c.old, float64(100 - percent)}, cfVersion{c.Version, float64(percent)})
}

// Healthy implements Target. Cloudflare has no state for a version.
func (c *Cloudflare) Healthy(context.Context) error { return nil }

// Reach implements Target with the version override header.
func (c *Cloudflare) Reach(ctx context.Context) (old, new *Address, err error) {
	if c.Public == "" {
		return nil, nil, nil
	}
	var d struct {
		Result struct {
			Deployments []struct {
				Versions []cfVersion `json:"versions"`
			} `json:"deployments"`
		} `json:"result"`
	}
	if err := c.API.do(ctx, http.MethodGet, c.path(), nil, &d); err != nil || len(d.Result.Deployments) == 0 {
		return nil, nil, err
	}
	at := func(id string) *Address {
		for _, v := range d.Result.Deployments[0].Versions {
			if v.ID == id {
				return &Address{URL: strings.TrimRight(c.Public, "/"), Header: http.Header{"Cloudflare-Workers-Version-Overrides": {c.Script + `="` + id + `"`}}}
			}
		}
		return nil // an override works only for versions that get traffic
	}
	return at(c.old), at(c.Version), nil
}

// Back implements Target.
func (c *Cloudflare) Back(ctx context.Context) error {
	return c.deploy(ctx, "?force=true", cfVersion{c.old, 100})
}

// Remember implements Target.
func (c *Cloudflare) Remember() map[string]string { return map[string]string{"old": c.old} }

// Recall implements Target.
func (c *Cloudflare) Recall(m map[string]string) { c.old = m["old"] }

// ---------------------------------------------------------------- Cloud Run

// CloudRun moves traffic between two revisions of a Google Cloud Run service.
// https://cloud.google.com/run/docs/reference/rest/v2/projects.locations.services
type CloudRun struct {
	Project, Region, Service string
	Revision                 string // an existing revision, or
	Image                    string // an image to make one from
	API                      *api

	old    string
	before []crTraffic
}

const crTag = "kestiro-new"

type crTraffic struct {
	Type     string `json:"type"`
	Revision string `json:"revision,omitempty"`
	Percent  int    `json:"percent,omitempty"`
	Tag      string `json:"tag,omitempty"`
}

const (
	crLatest   = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
	crRevision = "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION"
)

type crCondition struct {
	State   string `json:"state"`
	Message string `json:"message"`
}

type crService struct {
	Etag     string         `json:"etag"`
	URI      string         `json:"uri"`
	Ready    string         `json:"latestReadyRevision"`
	Created  string         `json:"latestCreatedRevision"`
	Busy     bool           `json:"reconciling"`
	Terminal crCondition    `json:"terminalCondition"`
	Traffic  []crTraffic    `json:"traffic"`
	Template map[string]any `json:"template"`
	Statuses []struct {
		Revision string `json:"revision"`
		Percent  int    `json:"percent"`
		Tag      string `json:"tag"`
		URI      string `json:"uri"`
	} `json:"trafficStatuses"`
}

// NewCloudRun needs an access token of an account that may change the service.
func NewCloudRun(token, project, region, service, revision, image string) (*CloudRun, error) {
	a, err := newAPI("Google Cloud Run", "https://run.googleapis.com", token)
	return &CloudRun{Project: project, Region: region, Service: service, Revision: revision, Image: image, API: a}, err
}

func (c *CloudRun) path() string {
	return "/v2/projects/" + url.PathEscape(c.Project) + "/locations/" + url.PathEscape(c.Region) + "/services/" + url.PathEscape(c.Service)
}

func short(revision string) string { return revision[strings.LastIndex(revision, "/")+1:] }

// Name implements Target.
func (c *CloudRun) Name() string { return "Cloud Run service " + c.Service }

func (c *CloudRun) get(ctx context.Context) (s crService, err error) {
	return s, c.API.do(ctx, http.MethodGet, c.path(), nil, &s)
}

// Versions implements Target.
func (c *CloudRun) Versions(ctx context.Context) (string, string, error) {
	if (c.Revision == "") == (c.Image == "") {
		return "", "", errors.New("name a revision or an image")
	}
	s, err := c.get(ctx)
	if err != nil {
		return "", "", err
	}
	c.before = s.Traffic
	for _, t := range s.Statuses {
		if t.Percent == 100 {
			c.old = t.Revision
		}
		if t.Tag == crTag {
			return "", "", errors.New("another rollout of this service has not ended")
		}
	}
	if c.old == "" {
		return "", "", errors.New("traffic is already split between revisions; finish or end that first")
	}
	if c.Image != "" {
		return c.old, c.Image, nil
	}
	return c.old, c.Revision, nil
}

// Shares implements Target.
func (c *CloudRun) Shares(want []int) []int { return steps(want) }

// patch changes the traffic and, when given, the template.
func (c *CloudRun) patch(ctx context.Context, traffic []crTraffic, template map[string]any) error {
	in, mask := map[string]any{"traffic": traffic}, "traffic"
	if template != nil {
		in["template"], mask = template, "traffic,template"
	}
	return c.API.do(ctx, http.MethodPatch, c.path()+"?updateMask="+url.QueryEscape(mask), in, nil)
}

// Start implements Target: the traffic is held at the old revision, and the
// new one gets an address of its own.
func (c *CloudRun) Start(ctx context.Context) error {
	if c.Image == "" {
		return c.patch(ctx, c.split(0), nil)
	}
	s, err := c.get(ctx)
	if err != nil {
		return err
	}
	cs, _ := s.Template["containers"].([]any)
	main := -1
	for i, x := range cs {
		m, _ := x.(map[string]any)
		if _, serves := m["ports"]; serves || len(cs) == 1 {
			main = i
		}
	}
	if main < 0 {
		return errors.New("the service has no container that serves requests")
	}
	cs[main].(map[string]any)["image"] = c.Image
	delete(s.Template, "revision") // so that Cloud Run names the new one
	if err := c.patch(ctx, []crTraffic{{Type: crRevision, Revision: c.old, Percent: 100}}, s.Template); err != nil {
		return err
	}
	for {
		n, err := c.get(ctx)
		if err == nil && !n.Busy && short(n.Created) != short(s.Created) {
			if short(n.Ready) != short(n.Created) {
				return fmt.Errorf("the new revision does not start: %s", clip(n.Terminal.Message, 300))
			}
			c.Revision = short(n.Created)
			return c.patch(ctx, c.split(0), nil)
		}
		if err := sleep(ctx, 2*time.Second); err != nil {
			return err
		}
	}
}

func (c *CloudRun) split(percent int) []crTraffic {
	out := []crTraffic{{Type: crRevision, Revision: c.Revision, Percent: percent, Tag: crTag}}
	if percent < 100 {
		out = append([]crTraffic{{Type: crRevision, Revision: c.old, Percent: 100 - percent}}, out...)
	}
	return out
}

// Shift implements Target.
func (c *CloudRun) Shift(ctx context.Context, percent int) error {
	return c.patch(ctx, c.split(percent), nil)
}

// Healthy implements Target.
func (c *CloudRun) Healthy(ctx context.Context) error {
	s, err := c.get(ctx)
	if err != nil {
		return ErrNotReady
	}
	if s.Terminal.State == "CONDITION_FAILED" {
		return fmt.Errorf("Cloud Run reports: %s", clip(s.Terminal.Message, 300)) //nolint:staticcheck // a name
	}
	if s.Busy {
		return ErrNotReady
	}
	return nil
}

// Reach implements Target.
func (c *CloudRun) Reach(ctx context.Context) (old, new *Address, err error) {
	s, err := c.get(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range s.Statuses {
		if t.Tag == crTag && t.URI != "" {
			new = &Address{URL: strings.TrimRight(t.URI, "/")}
		}
	}
	return nil, new, nil
}

// Back implements Target.
func (c *CloudRun) Back(ctx context.Context) error {
	traffic := []crTraffic{{Type: crRevision, Revision: c.old, Percent: 100}}
	for _, t := range c.before { // addresses that were there before
		if t.Tag != "" && t.Tag != crTag {
			t.Percent = 0
			if t.Type == crLatest {
				t = crTraffic{Type: crRevision, Revision: c.old, Tag: t.Tag}
			}
			traffic = append(traffic, t)
		}
	}
	return c.patch(ctx, traffic, nil)
}

// Remember implements Target.
func (c *CloudRun) Remember() map[string]string {
	return map[string]string{"old": c.old, "new": c.Revision}
}

// Recall implements Target.
func (c *CloudRun) Recall(m map[string]string) { c.old, c.Revision = m["old"], m["new"] }
