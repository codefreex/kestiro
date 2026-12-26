// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type githubCollector struct {
	*Client
	base string
	org  string
	s    *Snapshot
	acc  Account
	o    Options
}

const (
	maxRepos        = 1000
	maxAdminLookups = 30
)

func (o Options) collectGitHub(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	if secret == "" {
		if t := o.GitHubToken; t != nil {
			secret, _ = t(ctx)
		}
	}
	if secret == "" {
		return nil, errors.New("GitHub needs a token of an owner of the organization")
	}
	base := "https://api.github.com"
	if a.Config.BaseURL != "" {
		b, err := checkBase(a.Config.BaseURL)
		if err != nil {
			return nil, err
		}
		base = b
	}
	c := &githubCollector{Client: &Client{HTTP: o.http(), Allow: getOnly, Every: o.every(50), Sign: func(_ context.Context, r *http.Request, _ []byte) error {
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("Accept", "application/vnd.github+json")
		r.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		return nil
	}}, base: base, org: a.Ref, acc: a, o: o}
	v, err := c.Get(ctx, base+"/orgs/"+url.PathEscape(a.Ref))
	if err != nil {
		return nil, err
	}
	c.s = newSnapshot(a, o.now()())
	s := c.s
	r := Resource{ID: s.AccountNode(), Kind: ResAccount, Name: "GitHub organization " + orElse(v.s("name"), a.Ref)}
	if x, ok := v.known("two_factor_requirement_enabled"); ok {
		r.flag("mfa_required", x)
	} else {
		s.gap("Whether the organization asks for a second step", errors.New("only an owner's token may read this"))
	}
	if p := v.s("default_repository_permission"); p != "" {
		r.attr("base_permission", p)
		r.flag("base_write", p == "write" || p == "admin")
	}
	s.Resources = append(s.Resources, r)
	c.repos(ctx)
	c.members(ctx)
	c.guests(ctx)
	c.suppliers(ctx)
	c.events(ctx)
	c.activity(ctx)
	for i := range s.Identities {
		if id := &s.Identities[i]; id.Admin && id.Kind != IDGuest {
			s.access(id.ID, s.AccountNode(), LevelAdmin, "owner of the organization")
		}
	}
	for i := range s.Resources {
		if r := &s.Resources[i]; r.Kind == ResRepo {
			s.access(s.AccountNode(), r.ID, LevelAdmin, "everything in the organization")
		}
	}
	openEdges(s)
	s.Calls = c.Calls()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return s, nil
}

func (c *githubCollector) list(ctx context.Context, path string, f func(jv)) error {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return linkPages(ctx, c.Client, c.base, c.base+path+sep+"per_page=100", nil, f)
}

func (c *githubCollector) repos(ctx context.Context) {
	n := 0
	c.s.done("repositories", "The list of repositories", c.list(ctx, "/orgs/"+url.PathEscape(c.org)+"/repos?type=all", func(v jv) {
		if v.b("archived") {
			return
		}
		if n++; n > maxRepos {
			return
		}
		r := Resource{ID: "github://" + v.s("full_name"), Kind: ResRepo, Name: v.s("full_name")}
		vis := orElse(v.s("visibility"), map[bool]string{true: "private", false: "public"}[v.b("private")])
		r.attr("visibility", vis)
		for _, t := range v.strs("topics") {
			if t == "critical" || t == "crown-jewel" {
				r.Critical = true
			}
		}
		c.s.Resources = append(c.s.Resources, r)
	}))
	if n > maxRepos {
		c.s.gap("Repositories", fmt.Errorf("the first %d of %d were read", maxRepos, n))
		c.s.Read["repositories"] = false
	}
}

func (c *githubCollector) members(ctx context.Context) {
	s := c.s
	org := "/orgs/" + url.PathEscape(c.org)
	get := func(q string) (map[string]bool, error) {
		m := map[string]bool{}
		err := c.list(ctx, org+"/members?"+q, func(v jv) { m[v.s("login")] = true })
		return m, err
	}
	admins, err := get("role=admin")
	if !s.done("rights", "Who owns the organization", err) {
		return
	}
	all, err := get("role=all")
	if !s.done("users", "The members", err) {
		return
	}
	none, errNone := get("filter=2fa_disabled")
	weak, errWeak := map[string]bool{}, error(nil)
	if errNone == nil {
		weak, errWeak = get("filter=2fa_insecure")
	}
	s.done("mfa", "Which members have no second step", errNone)
	for l := range all {
		id := Identity{ID: "github:" + l, Kind: IDHuman, Name: l, Active: true, Admin: admins[l], Standing: admins[l]}
		if admins[l] {
			id.AdminVia = []string{"organization owner"}
		}
		if errNone == nil {
			switch {
			case none[l]:
				id.MFA = MFANone
			case errWeak == nil && weak[l]:
				id.MFA = MFAWeak
				id.setAttr("sms", "yes")
			default:
				id.MFA = MFASome
			}
		}
		s.Identities = append(s.Identities, id)
	}
}

func (c *githubCollector) guests(ctx context.Context) {
	s := c.s
	var guests []string
	if !s.done("guests", "People from outside", c.list(ctx, "/orgs/"+url.PathEscape(c.org)+"/outside_collaborators", func(v jv) { guests = append(guests, v.s("login")) })) || len(guests) == 0 {
		return
	}
	none := map[string]bool{}
	errNone := c.list(ctx, "/orgs/"+url.PathEscape(c.org)+"/outside_collaborators?filter=2fa_disabled", func(v jv) { none[v.s("login")] = true })
	for _, g := range guests {
		id := Identity{ID: "github:" + g, Kind: IDGuest, Name: g, Active: true}
		if errNone == nil {
			id.MFA = MFASome
			if none[g] {
				id.MFA = MFANone
			}
		}
		s.Identities = append(s.Identities, id)
	}
	n := 0
	for _, r := range s.Resources {
		if r.Kind != ResRepo {
			continue
		}
		if n++; n > 500 {
			s.gap("What people from outside can do in each repository", errors.New("the first 500 repositories were read"))
			s.Read["guests"] = false
			break
		}
		err := c.list(ctx, "/repos/"+r.Name+"/collaborators?affiliation=outside", func(v jv) {
			id := s.identity("github:" + v.s("login"))
			if id == nil {
				return
			}
			l := LevelRead
			switch {
			case v.b("permissions/admin"):
				l = LevelAdmin
				id.Admin = true
				id.AdminVia = append(id.AdminVia, "administrator of "+r.Name)
			case v.b("permissions/push"):
				l = LevelWrite
			}
			s.access(id.ID, r.ID, l, "invited from outside the organization")
		})
		if !s.done("guests", "What people from outside can do in each repository", err) {
			break
		}
	}
}

func (c *githubCollector) suppliers(ctx context.Context) {
	s := c.s
	org := "/orgs/" + url.PathEscape(c.org)
	settings := "https://github.com/organizations/" + c.org + "/settings/"
	owners := map[string]jv{}
	s.done("suppliers", "The installed GitHub apps", c.list(ctx, org+"/installations", func(v jv) {
		for _, i := range v.list("installations") {
			slug := i.s("app_slug")
			a, ok := owners[slug]
			if !ok {
				a, _ = c.Get(ctx, c.base+"/apps/"+url.PathEscape(slug))
				owners[slug] = a
			}
			if strings.EqualFold(a.s("owner/login"), c.org) {
				continue // the organization's own app
			}
			g := Grant{Key: "app:" + slug, Supplier: orElse(a.s("owner/login"), slug), App: orElse(a.s("name"), slug), Kind: "installation", Admin: true, Created: i.t("created_at"),
				Reaches: []string{s.AccountNode()}, Revoke: "Open " + settings + "installations, choose " + orElse(a.s("name"), slug) + ", Configure, and uninstall it."}
			if u, err := url.Parse(a.s("external_url")); err == nil && u.Hostname() != "" {
				g.Domains = []string{u.Hostname()}
			}
			perms := i.strMap("permissions")
			for k, l := range perms {
				g.Scopes = append(g.Scopes, k+":"+l)
			}
			g.Scopes = uniqSorted(g.Scopes)
			g.Level, _ = scopesLevel(g.Scopes)
			if i.s("repository_selection") == "all" {
				g.Note = "It can use every repository, also ones made later."
			} else {
				g.Note = "It can use only the repositories that were chosen for it."
			}
			if i.s("suspended_at") != "" {
				g.Note += " It is suspended at the moment."
			}
			s.Grants = append(s.Grants, g)
		}
	}))
	s.done("suppliers", "The web addresses GitHub sends events to", c.list(ctx, org+"/hooks", func(v jv) {
		u, err := url.Parse(v.s("config/url"))
		if err != nil || u.Hostname() == "" || !v.b("active") {
			return
		}
		g := Grant{Key: "webhook:" + v.s("id"), Supplier: u.Hostname(), App: "Webhook to " + u.Hostname(), Kind: "webhook", Level: LevelRead, Admin: true, Created: v.t("created_at"), Domains: []string{u.Hostname()}, Scopes: v.strs("events"),
			Reaches: []string{s.AccountNode()}, Revoke: "Open " + settings + "hooks and delete the webhook to " + u.Hostname() + "."}
		if u.Scheme != "https" || v.s("config/insecure_ssl") == "1" {
			g.Note = "The events are sent without protection on the way."
		}
		s.Grants = append(s.Grants, g)
	}))
	token := func(id *Identity, k Key) {
		if id != nil {
			id.Keys = append(id.Keys, k)
		}
	}
	err := c.list(ctx, org+"/personal-access-tokens", func(v jv) {
		k := Key{ID: "token " + v.s("token_name"), Kind: "personal access token", Created: v.t("access_granted_at"), LastUsed: v.t("token_last_used_at"), Expires: v.t("token_expires_at"), Active: !v.b("token_expired")}
		k.NeverUsed = k.LastUsed.IsZero()
		token(s.identity("github:"+v.s("owner/login")), k)
	})
	if err != nil {
		s.gap("The personal tokens that can use the organization", err)
	}
	err = c.list(ctx, org+"/credential-authorizations", func(v jv) {
		k := Key{ID: "token ending in " + v.s("token_last_eight"), Kind: strings.ToLower(orElse(v.s("credential_type"), "personal access token")), Created: v.t("credential_authorized_at"), LastUsed: v.t("credential_accessed_at"), Expires: v.t("authorized_credential_expires_at"), Active: true}
		token(s.identity("github:"+v.s("login")), k)
	})
	if err != nil && !notFound(err) {
		s.gap("Tokens and keys that were approved for single sign-on", err)
	}
}

func (c *githubCollector) events(ctx context.Context) {
	s := c.s
	since := c.o.since(c.acc).Format("2006-01-02")
	err := c.list(ctx, "/orgs/"+url.PathEscape(c.org)+"/audit-log?include=all&order=asc&phrase="+url.QueryEscape("created:>="+since), func(v jv) {
		at := v.t("created_at")
		if at.IsZero() {
			at = v.t("@timestamp")
		}
		actor := v.s("actor")
		if id := s.identity("github:" + actor); id != nil && at.After(id.LastActive) {
			id.LastActive = at
		}
		ev := Event{At: at, Kind: EvUse, Identity: "github:" + actor, Name: actor, IP: v.s("actor_ip"), Country: v.s("actor_location/country_code"), Client: clip(v.s("user_agent"), 200), Detail: v.s("action")}
		switch v.s("action") {
		case "org.update_member", "org.add_member":
			if v.s("permission") != "admin" {
				return
			}
			ev.Kind, ev.Actor = EvAdminGrant, actor
			ev.Name = v.s("user")
			ev.Identity = "github:" + ev.Name
			ev.Detail = "was made an owner of the organization"
		default:
			// GitHub writes no sign-ins here. What agents do is kept, to see
			// where they work from.
			if ev.IP == "" || !lowerSet(c.acc.Config.Agents)[strings.ToLower(actor)] {
				return
			}
		}
		s.Events = append(s.Events, ev)
	})
	if err != nil && (notFound(err) || statusOf(err) == 403) {
		s.gap("The log of changes in the organization", errors.New("GitHub gives this only to organizations on GitHub Enterprise Cloud"))
		return
	}
	if s.done("events", "The log of changes in the organization", err) {
		s.Facts["audit_log"] = "yes"
	}
}

// activity looks for the last thing each owner did, to find owners who left.
func (c *githubCollector) activity(ctx context.Context) {
	s := c.s
	n := 0
	for i := range s.Identities {
		id := &s.Identities[i]
		if !id.Admin || id.Kind == IDGuest {
			continue
		}
		if n++; n > maxAdminLookups {
			s.gap("When each owner was last active", fmt.Errorf("the first %d owners were read", maxAdminLookups))
			return
		}
		ok := true
		for _, q := range []struct{ path, at string }{
			{"/search/commits?q=" + url.QueryEscape("org:"+c.org+" author:"+id.Name) + "&sort=author-date&order=desc&per_page=1", "commit/author/date"},
			{"/search/issues?q=" + url.QueryEscape("org:"+c.org+" involves:"+id.Name) + "&sort=updated&order=desc&per_page=1", "updated_at"},
		} {
			v, err := c.Get(ctx, c.base+q.path)
			if err != nil {
				s.gap("When each owner was last active", err)
				ok = false
				break
			}
			for _, x := range v.list("items") {
				if t := x.t(q.at); t.After(id.LastActive) {
					id.LastActive = t
				}
			}
			// GitHub allows 30 searches a minute.
			if !c.o.fast {
				if err := sleep(ctx, 2100*time.Millisecond); err != nil {
					return
				}
			}
		}
		if !ok {
			return
		}
		id.ActivityKnown = true
	}
}
