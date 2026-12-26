// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// waitFor asks until it is so, or until the time of ctx is over.
func waitFor(ctx context.Context, what string, ask func() (bool, error)) error {
	var last error
	for {
		ok, err := ask()
		if ok {
			return nil
		}
		last = err
		if sleep(ctx, time.Second) != nil {
			if last != nil {
				return last
			}
			return errors.New(what + " is not there yet")
		}
	}
}

// ------------------------------------------------------------------- Vercel

// Vercel puts a deployment live. When the project has rolling releases on,
// it goes through the stages that are set there; otherwise all traffic moves
// at once, after the new deployment was tried on its own address.
// https://vercel.com/docs/rest-api
type Vercel struct {
	Project, Team string
	Deployment    string // id or address
	Public        string // address of the site, to try both versions during the stages
	Bypass        string // secret for protected deployments
	API           *api

	id      string // of the project
	old, to vercelDeployment
	stages  []int // empty: rolling releases are off
	started bool
}

type vercelDeployment struct {
	ID    string `json:"id"`
	URL   string `json:"url"`
	State string `json:"readyState"`
}

type vercelRolling struct {
	Rolling *struct {
		State  string `json:"state"`
		Canary *struct {
			ID string `json:"id"`
		} `json:"canaryDeployment"`
		Active *struct {
			Index  int     `json:"index"`
			Target float64 `json:"targetPercentage"`
		} `json:"activeStage"`
		Stages []struct {
			Target float64 `json:"targetPercentage"`
		} `json:"stages"`
	} `json:"rollingRelease"`
}

// NewVercel needs an access token of a person or team that owns the project.
func NewVercel(token, project, team, deployment, public, bypass string) (*Vercel, error) {
	a, err := newAPI("Vercel", "https://api.vercel.com", token)
	return &Vercel{Project: project, Team: team, Deployment: deployment, Public: public, Bypass: bypass, API: a}, err
}

func (v *Vercel) do(ctx context.Context, method, path string, in, out any) error {
	if v.Team != "" {
		path += "?teamId=" + url.QueryEscape(v.Team)
	}
	return v.API.do(ctx, method, path, in, out)
}

// Name implements Target.
func (v *Vercel) Name() string { return "Vercel project " + v.Project }

func (v *Vercel) live(ctx context.Context) (vercelDeployment, error) {
	var p struct {
		ID      string `json:"id"`
		Targets struct {
			Production *vercelDeployment `json:"production"`
		} `json:"targets"`
	}
	if err := v.do(ctx, http.MethodGet, "/v9/projects/"+url.PathEscape(v.Project), nil, &p); err != nil {
		return vercelDeployment{}, err
	}
	v.id = p.ID
	if p.Targets.Production == nil {
		return vercelDeployment{}, errors.New("the project has no live deployment to go back to")
	}
	return *p.Targets.Production, nil
}

func (v *Vercel) deployment(ctx context.Context, id string) (d vercelDeployment, err error) {
	id = strings.TrimSuffix(strings.TrimPrefix(id, "https://"), "/")
	return d, v.do(ctx, http.MethodGet, "/v13/deployments/"+url.PathEscape(id), nil, &d)
}

// Versions implements Target.
func (v *Vercel) Versions(ctx context.Context) (string, string, error) {
	var err error
	if v.old, err = v.live(ctx); err != nil {
		return "", "", err
	}
	if v.to, err = v.deployment(ctx, v.Deployment); err != nil {
		return "", "", err
	}
	var c vercelRolling
	if err := v.do(ctx, http.MethodGet, "/v1/projects/"+url.PathEscape(v.id)+"/rolling-release/config", nil, &c); err != nil {
		var ae *APIError
		if !errors.As(err, &ae) || ae.Status != http.StatusNotFound && ae.Status != http.StatusForbidden && ae.Status != http.StatusGone {
			return "", "", err
		}
	}
	v.stages = nil
	if c.Rolling != nil {
		for _, s := range c.Rolling.Stages {
			v.stages = append(v.stages, int(s.Target))
		}
		if n := len(v.stages); n > 0 && v.stages[n-1] < 100 {
			v.stages = append(v.stages, 100)
		}
		now, err := v.rolling(ctx)
		if err != nil {
			return "", "", err
		}
		if now.Rolling != nil && now.Rolling.State == "ACTIVE" {
			return "", "", errors.New("another rolling release of this project has not ended")
		}
	}
	return v.old.ID, v.to.ID, nil
}

func (v *Vercel) rolling(ctx context.Context) (r vercelRolling, err error) {
	return r, v.do(ctx, http.MethodGet, "/v1/projects/"+url.PathEscape(v.id)+"/rolling-release", nil, &r)
}

// Shares implements Target: the stages that the project has.
func (v *Vercel) Shares([]int) []int {
	if len(v.stages) == 0 {
		return []int{100}
	}
	return v.stages
}

// Start implements Target.
func (v *Vercel) Start(context.Context) error { return nil }

// Shift implements Target.
func (v *Vercel) Shift(ctx context.Context, percent int) error {
	base := "/v1/projects/" + url.PathEscape(v.id) + "/rolling-release/"
	body := map[string]any{"canaryDeploymentId": v.to.ID}
	first := !v.started
	v.started = true
	switch {
	case len(v.stages) < 2:
		return v.do(ctx, http.MethodPost, "/v10/projects/"+url.PathEscape(v.id)+"/promote/"+url.PathEscape(v.to.ID), map[string]any{}, nil)
	case first:
		return v.do(ctx, http.MethodPost, base+"start", body, nil)
	case percent >= 100:
		if r, err := v.rolling(ctx); err == nil && r.Rolling != nil && r.Rolling.State == "COMPLETE" {
			return nil // Vercel went on by itself
		}
		return v.do(ctx, http.MethodPost, base+"complete", body, nil)
	}
	want := 0
	for i, s := range v.stages {
		if s == percent {
			want = i
		}
	}
	r, err := v.rolling(ctx)
	if err != nil {
		return err
	}
	if r.Rolling == nil || r.Rolling.State == "ABORTED" || r.Rolling.Canary == nil || r.Rolling.Canary.ID != v.to.ID {
		return errors.New("the rolling release was ended on Vercel")
	}
	if r.Rolling.State == "COMPLETE" || r.Rolling.Active != nil && r.Rolling.Active.Index >= want {
		return nil
	}
	body["nextStageIndex"] = want
	return v.do(ctx, http.MethodPost, base+"approve-stage", body, nil)
}

// Healthy implements Target.
func (v *Vercel) Healthy(ctx context.Context) error {
	d, err := v.deployment(ctx, v.to.ID)
	if err != nil {
		return ErrNotReady
	}
	switch d.State {
	case "READY":
	case "ERROR", "CANCELED", "BLOCKED":
		return fmt.Errorf("Vercel reports the deployment as %s", strings.ToLower(d.State)) //nolint:staticcheck // a name
	default:
		return ErrNotReady
	}
	if len(v.stages) < 2 && v.started {
		if now, err := v.live(ctx); err != nil || now.ID != v.to.ID {
			return ErrNotReady
		}
	}
	return nil
}

// Reach implements Target.
func (v *Vercel) Reach(context.Context) (old, new *Address, err error) {
	var h http.Header
	if v.Bypass != "" {
		h = http.Header{"X-Vercel-Protection-Bypass": {v.Bypass}}
	}
	if v.started && len(v.stages) > 1 && v.Public != "" {
		u := strings.TrimRight(v.Public, "/")
		return &Address{URL: u, Header: h, Query: "vcrrForceStable=true"}, &Address{URL: u, Header: h, Query: "vcrrForceCanary=true"}, nil
	}
	return &Address{URL: "https://" + v.old.URL, Header: h}, &Address{URL: "https://" + v.to.URL, Header: h}, nil
}

// Back implements Target with Vercel's instant rollback, which also ends a
// rolling release.
func (v *Vercel) Back(ctx context.Context) error {
	now, err := v.live(ctx)
	if err != nil {
		return err
	}
	if now.ID == v.old.ID {
		r, err := v.rolling(ctx)
		if err != nil || r.Rolling == nil || r.Rolling.State != "ACTIVE" {
			return nil // the old version is live
		}
	}
	if err := v.do(ctx, http.MethodPost, "/v1/projects/"+url.PathEscape(v.id)+"/rollback/"+url.PathEscape(v.old.ID), map[string]any{}, nil); err != nil {
		return err
	}
	return waitFor(ctx, "the old version", func() (bool, error) {
		now, err := v.live(ctx)
		if err != nil || now.ID != v.old.ID {
			return false, err
		}
		r, err := v.rolling(ctx)
		return err != nil || r.Rolling == nil || r.Rolling.State != "ACTIVE", nil
	})
}

// Remember implements Target.
func (v *Vercel) Remember() map[string]string {
	return map[string]string{"old": v.old.ID, "old_url": v.old.URL, "new": v.to.ID, "new_url": v.to.URL}
}

// Recall implements Target.
func (v *Vercel) Recall(m map[string]string) {
	v.old, v.to = vercelDeployment{ID: m["old"], URL: m["old_url"]}, vercelDeployment{ID: m["new"], URL: m["new_url"]}
}

// ------------------------------------------------------------------ Netlify

// Netlify publishes a deploy. All traffic moves at once, after the deploy was
// tried on its own address.
// https://open-api.netlify.com
type Netlify struct {
	Site, Deploy string
	API          *api

	old, to netlifyDeploy
	moved   bool
}

type netlifyDeploy struct {
	ID    string `json:"id"`
	State string `json:"state"`
	URL   string `json:"deploy_ssl_url"`
	Error string `json:"error_message"`
}

// NewNetlify needs a personal access token.
func NewNetlify(token, site, deploy string) (*Netlify, error) {
	a, err := newAPI("Netlify", "https://api.netlify.com/api/v1", token)
	return &Netlify{Site: site, Deploy: deploy, API: a}, err
}

// Name implements Target.
func (n *Netlify) Name() string { return "Netlify site " + n.Site }

func (n *Netlify) path(deploy string) string {
	return "/sites/" + url.PathEscape(n.Site) + "/deploys/" + url.PathEscape(deploy)
}

func (n *Netlify) live(ctx context.Context) (netlifyDeploy, error) {
	var s struct {
		Published *netlifyDeploy `json:"published_deploy"`
	}
	if err := n.API.do(ctx, http.MethodGet, "/sites/"+url.PathEscape(n.Site), nil, &s); err != nil {
		return netlifyDeploy{}, err
	}
	if s.Published == nil || s.Published.ID == "" {
		return netlifyDeploy{}, errors.New("the site has no published deploy to go back to")
	}
	return *s.Published, nil
}

// Versions implements Target.
func (n *Netlify) Versions(ctx context.Context) (string, string, error) {
	var err error
	if n.old, err = n.live(ctx); err != nil {
		return "", "", err
	}
	if err := n.API.do(ctx, http.MethodGet, n.path(n.Deploy), nil, &n.to); err != nil {
		return "", "", err
	}
	return n.old.ID, n.to.ID, nil
}

// Shares implements Target.
func (n *Netlify) Shares(want []int) []int { return allOrNothing(want) }

// Start implements Target.
func (n *Netlify) Start(context.Context) error { return nil }

func (n *Netlify) publish(ctx context.Context, id string) error {
	return n.API.do(ctx, http.MethodPost, n.path(id)+"/restore", nil, nil)
}

// Shift implements Target.
func (n *Netlify) Shift(ctx context.Context, _ int) error {
	n.moved = true
	return n.publish(ctx, n.to.ID)
}

// Healthy implements Target.
func (n *Netlify) Healthy(ctx context.Context) error {
	var d netlifyDeploy
	if err := n.API.do(ctx, http.MethodGet, n.path(n.to.ID), nil, &d); err != nil {
		return ErrNotReady
	}
	switch d.State {
	case "ready":
	case "error", "rejected":
		return fmt.Errorf("Netlify reports the deploy as failed: %s", clip(d.Error, 200)) //nolint:staticcheck // a name
	default:
		return ErrNotReady
	}
	if n.moved {
		if now, err := n.live(ctx); err != nil || now.ID != n.to.ID {
			return ErrNotReady
		}
	}
	return nil
}

// Reach implements Target: each deploy keeps an address of its own.
func (n *Netlify) Reach(context.Context) (old, new *Address, err error) {
	at := func(d netlifyDeploy) *Address {
		if d.URL == "" {
			return nil
		}
		return &Address{URL: strings.TrimRight(d.URL, "/")}
	}
	return at(n.old), at(n.to), nil
}

// Back implements Target.
func (n *Netlify) Back(ctx context.Context) error {
	if now, err := n.live(ctx); err == nil && now.ID == n.old.ID {
		return nil
	}
	if err := n.publish(ctx, n.old.ID); err != nil {
		return err
	}
	return waitFor(ctx, "the old version", func() (bool, error) {
		now, err := n.live(ctx)
		return err == nil && now.ID == n.old.ID, err
	})
}

// Remember implements Target.
func (n *Netlify) Remember() map[string]string {
	return map[string]string{"old": n.old.ID, "old_url": n.old.URL, "new": n.to.ID, "new_url": n.to.URL}
}

// Recall implements Target.
func (n *Netlify) Recall(m map[string]string) {
	n.old, n.to = netlifyDeploy{ID: m["old"], URL: m["old_url"]}, netlifyDeploy{ID: m["new"], URL: m["new_url"]}
}

// ------------------------------------------------------------------- Render

// Render deploys a commit or an image. Render itself sends traffic to it only
// after its own health check.
// https://api-docs.render.com/reference
type Render struct {
	Service, Commit, Image string
	Public                 string
	API                    *api

	old, id string // deploys
}

type renderDeploy struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Commit *struct {
		ID string `json:"id"`
	} `json:"commit"`
	Image *struct {
		Ref string `json:"ref"`
	} `json:"image"`
}

func (d renderDeploy) version() string {
	switch {
	case d.Commit != nil && d.Commit.ID != "":
		return d.Commit.ID
	case d.Image != nil && d.Image.Ref != "":
		return d.Image.Ref
	}
	return d.ID
}

// NewRender needs an API key of the account.
func NewRender(token, service, commit, image, public string) (*Render, error) {
	a, err := newAPI("Render", "https://api.render.com/v1", token)
	return &Render{Service: service, Commit: commit, Image: image, Public: public, API: a}, err
}

// Name implements Target.
func (r *Render) Name() string { return "Render service " + r.Service }

func (r *Render) path() string { return "/services/" + url.PathEscape(r.Service) }

func (r *Render) live(ctx context.Context) (renderDeploy, error) {
	var list []struct {
		Deploy renderDeploy `json:"deploy"`
	}
	if err := r.API.do(ctx, http.MethodGet, r.path()+"/deploys?limit=50", nil, &list); err != nil {
		return renderDeploy{}, err
	}
	for _, d := range list {
		if d.Deploy.Status == "live" {
			return d.Deploy, nil
		}
	}
	return renderDeploy{}, errors.New("the service has no live deploy to go back to")
}

// Versions implements Target.
func (r *Render) Versions(ctx context.Context) (string, string, error) {
	if (r.Commit == "") == (r.Image == "") {
		return "", "", errors.New("name a commit or an image")
	}
	d, err := r.live(ctx)
	if err != nil {
		return "", "", err
	}
	r.old = d.ID
	return d.version(), r.Commit + r.Image, nil
}

// Shares implements Target.
func (r *Render) Shares(want []int) []int { return allOrNothing(want) }

// Start implements Target.
func (r *Render) Start(context.Context) error { return nil }

// Shift implements Target.
func (r *Render) Shift(ctx context.Context, _ int) error {
	in := map[string]string{"commitId": r.Commit}
	if r.Image != "" {
		in = map[string]string{"imageUrl": r.Image}
	}
	var d renderDeploy
	if err := r.API.do(ctx, http.MethodPost, r.path()+"/deploys", in, &d); err != nil {
		return err
	}
	if d.ID == "" {
		return errors.New("Render queued the deploy without a name for it") //nolint:staticcheck // a name
	}
	r.id = d.ID
	return nil
}

func (r *Render) status(ctx context.Context, id string) (string, error) {
	var d renderDeploy
	err := r.API.do(ctx, http.MethodGet, r.path()+"/deploys/"+url.PathEscape(id), nil, &d)
	return d.Status, err
}

// Healthy implements Target.
func (r *Render) Healthy(ctx context.Context) error {
	if r.id == "" {
		return nil
	}
	s, err := r.status(ctx, r.id)
	switch {
	case err != nil:
		return ErrNotReady
	case s == "live":
		return nil
	case strings.HasSuffix(s, "_failed"), s == "canceled", s == "deactivated":
		return fmt.Errorf("Render reports the deploy as %s", strings.ReplaceAll(s, "_", " ")) //nolint:staticcheck // a name
	}
	return fmt.Errorf("%w: %s", ErrNotReady, strings.ReplaceAll(s, "_", " "))
}

// Reach implements Target.
func (r *Render) Reach(context.Context) (old, new *Address, err error) {
	if r.id == "" || r.Public == "" {
		return nil, nil, nil
	}
	return nil, &Address{URL: strings.TrimRight(r.Public, "/")}, nil
}

// Back implements Target.
func (r *Render) Back(ctx context.Context) error {
	if r.id != "" {
		s, err := r.status(ctx, r.id)
		if err != nil {
			return err
		}
		if strings.HasSuffix(s, "_in_progress") || s == "created" || s == "queued" {
			if err := r.API.do(ctx, http.MethodPost, r.path()+"/deploys/"+url.PathEscape(r.id)+"/cancel", nil, nil); err != nil {
				return err
			}
		}
	}
	if now, err := r.live(ctx); err == nil && now.ID == r.old {
		return nil
	}
	var d renderDeploy
	if err := r.API.do(ctx, http.MethodPost, r.path()+"/rollback", map[string]string{"deployId": r.old}, &d); err != nil {
		return err
	}
	if d.ID == "" {
		return nil
	}
	return waitFor(ctx, "the old version", func() (bool, error) {
		s, err := r.status(ctx, d.ID)
		return s == "live", err
	})
}

// Remember implements Target.
func (r *Render) Remember() map[string]string { return map[string]string{"old": r.old, "new": r.id} }

// Recall implements Target.
func (r *Render) Recall(m map[string]string) { r.old, r.id = m["old"], m["new"] }

// ------------------------------------------------------------------- Heroku

// Heroku releases a slug or an image. All traffic moves at once.
// https://devcenter.heroku.com/articles/platform-api-reference#release
type Heroku struct {
	App, Slug, Image string
	Public           string
	API              *api

	old, id string
	num     int
}

type herokuRelease struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Current bool   `json:"current"`
	Status  string `json:"status"`
}

// NewHeroku needs an API key or an authorization with the write scope.
func NewHeroku(token, app, slug, image, public string) (*Heroku, error) {
	a, err := newAPI("Heroku", "https://api.heroku.com", token)
	if err == nil {
		a.header.Set("Accept", "application/vnd.heroku+json; version=3")
	}
	return &Heroku{App: app, Slug: slug, Image: image, Public: public, API: a}, err
}

// Name implements Target.
func (h *Heroku) Name() string { return "Heroku app " + h.App }

func (h *Heroku) path() string { return "/apps/" + url.PathEscape(h.App) }

func (h *Heroku) live(ctx context.Context) (herokuRelease, error) {
	api := *h.API
	api.header = h.API.header.Clone()
	api.header.Set("Range", "version ..; order=desc,max=50")
	var list []herokuRelease
	if err := api.do(ctx, http.MethodGet, h.path()+"/releases", nil, &list); err != nil {
		return herokuRelease{}, err
	}
	for _, r := range list {
		if r.Current {
			return r, nil
		}
	}
	return herokuRelease{}, errors.New("the app has no release to go back to")
}

// Versions implements Target.
func (h *Heroku) Versions(ctx context.Context) (string, string, error) {
	if (h.Slug == "") == (h.Image == "") {
		return "", "", errors.New("name a slug or an image")
	}
	r, err := h.live(ctx)
	if err != nil {
		return "", "", err
	}
	if h.Public == "" {
		var a struct {
			URL string `json:"web_url"`
		}
		if err := h.API.do(ctx, http.MethodGet, h.path(), nil, &a); err != nil {
			return "", "", err
		}
		h.Public = a.URL
	}
	h.old = r.ID
	return fmt.Sprintf("v%d", r.Version), h.Slug + h.Image, nil
}

// Shares implements Target.
func (h *Heroku) Shares(want []int) []int { return allOrNothing(want) }

// Start implements Target.
func (h *Heroku) Start(context.Context) error { return nil }

// Shift implements Target.
func (h *Heroku) Shift(ctx context.Context, _ int) error {
	in := map[string]string{"slug": h.Slug, "description": "Kestiro rollout"}
	if h.Image != "" {
		in = map[string]string{"oci_image": h.Image, "description": "Kestiro rollout"}
	}
	var r herokuRelease
	if err := h.API.do(ctx, http.MethodPost, h.path()+"/releases", in, &r); err != nil {
		return err
	}
	h.id, h.num = r.ID, r.Version
	return nil
}

// Healthy implements Target.
func (h *Heroku) Healthy(ctx context.Context) error {
	if h.id == "" {
		return nil
	}
	return h.runs(ctx, h.id, h.num)
}

// runs says whether a release is done and its processes are up.
func (h *Heroku) runs(ctx context.Context, id string, version int) error {
	var r herokuRelease
	if err := h.API.do(ctx, http.MethodGet, h.path()+"/releases/"+url.PathEscape(id), nil, &r); err != nil {
		return ErrNotReady
	}
	switch r.Status {
	case "succeeded":
	case "failed", "expired":
		return fmt.Errorf("Heroku reports the release as %s", r.Status) //nolint:staticcheck // a name
	default:
		return ErrNotReady
	}
	var dynos []struct {
		Name    string `json:"name"`
		State   string `json:"state"`
		Type    string `json:"type"`
		Release struct {
			Version int `json:"version"`
		} `json:"release"`
	}
	if err := h.API.do(ctx, http.MethodGet, h.path()+"/dynos", nil, &dynos); err != nil {
		return ErrNotReady
	}
	for _, d := range dynos {
		switch {
		case d.Type == "run" || d.Type == "release":
		case d.Release.Version == version && d.State == "crashed":
			return fmt.Errorf("the process %s crashed", d.Name)
		case d.Release.Version != version || d.State != "up" && d.State != "idle":
			return ErrNotReady
		}
	}
	return nil
}

// Reach implements Target.
func (h *Heroku) Reach(context.Context) (old, new *Address, err error) {
	if h.id == "" || h.Public == "" {
		return nil, nil, nil
	}
	return nil, &Address{URL: strings.TrimRight(h.Public, "/")}, nil
}

// Back implements Target.
func (h *Heroku) Back(ctx context.Context) error {
	if now, err := h.live(ctx); err == nil && now.ID == h.old {
		return nil
	}
	var r herokuRelease
	if err := h.API.do(ctx, http.MethodPost, h.path()+"/releases", map[string]string{"release": h.old}, &r); err != nil {
		return err
	}
	return waitFor(ctx, "the old version", func() (bool, error) {
		err := h.runs(ctx, r.ID, r.Version)
		return err == nil, err
	})
}

// Remember implements Target.
func (h *Heroku) Remember() map[string]string {
	return map[string]string{"old": h.old, "new": h.id, "live_as": fmt.Sprintf("v%d", h.num)}
}

// Recall implements Target.
func (h *Heroku) Recall(m map[string]string) { h.old, h.id = m["old"], m["new"] }
