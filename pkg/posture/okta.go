// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type oktaCollector struct {
	*Client
	base string
	s    *Snapshot
	acc  Account
	o    Options
}

const maxFactorUsers = 2000

func (o Options) collectOkta(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	if secret == "" {
		return nil, errors.New("Okta needs an API token of a read-only administrator")
	}
	base, err := checkBase(orElse(a.Config.BaseURL, "https://"+strings.TrimPrefix(a.Ref, "https://")))
	if err != nil {
		return nil, err
	}
	c := &oktaCollector{Client: &Client{HTTP: o.http(), Allow: getOnly, Every: o.every(100), Sign: func(_ context.Context, r *http.Request, _ []byte) error {
		r.Header.Set("Authorization", "SSWS "+secret)
		return nil
	}}, base: base, acc: a, o: o}
	v, err := c.Get(ctx, base+"/api/v1/org")
	if err != nil {
		return nil, err
	}
	c.s = newSnapshot(a, o.now()())
	s := c.s
	s.Resources = append(s.Resources, Resource{ID: s.AccountNode(), Kind: ResAccount, Name: "Okta " + orElse(v.s("companyName"), a.Ref)})
	c.users(ctx)
	c.apps(ctx)
	c.events(ctx)
	for i := range s.Identities {
		if id := &s.Identities[i]; id.Admin {
			s.access(id.ID, s.AccountNode(), LevelAdmin, "administrator through "+joinAnd(id.AdminVia, 2))
		}
	}
	s.Calls = c.Calls()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return s, nil
}

// list walks Okta's pages, whose addresses are in the Link header.
func (c *oktaCollector) list(ctx context.Context, path string, f func(jv)) error {
	return linkPages(ctx, c.Client, c.base, c.base+path, nil, f)
}

func linkPages(ctx context.Context, c *Client, base, addr string, hdr map[string]string, f func(jv)) error {
	for i := 0; i < maxPages; i++ {
		h := map[string]string{"Accept": "application/json"}
		for k, v := range hdr {
			h[k] = v
		}
		b, rh, err := c.Do(ctx, http.MethodGet, addr, h, nil)
		if err != nil {
			return err
		}
		v, err := parseJSON(b)
		if err != nil {
			return errors.New("the answer is not in the format the vendor documents")
		}
		l := v.list("")
		if v.isObj() {
			l = []jv{v}
		}
		for _, x := range l {
			f(x)
		}
		next := ""
		for _, line := range rh.Values("Link") {
			for _, p := range strings.Split(line, ",") {
				u, rel, ok := strings.Cut(p, ";")
				if ok && strings.Contains(rel, `rel="next"`) {
					next = strings.Trim(strings.TrimSpace(u), "<>")
				}
			}
		}
		if next == "" || next == addr {
			return nil
		}
		if !sameHost(next, base) {
			return errors.New("the vendor pointed to another host for the next page")
		}
		addr = next
	}
	return errors.New("the list is longer than Kestiro reads")
}

func sameHost(a, b string) bool {
	x, err1 := url.Parse(a)
	y, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && strings.EqualFold(x.Host, y.Host) && x.Scheme == y.Scheme
}

func (c *oktaCollector) users(ctx context.Context) {
	s := c.s
	add := func(u jv) {
		st := u.s("status")
		s.Identities = append(s.Identities, Identity{ID: u.s("id"), Kind: IDHuman, Name: orElse(strings.TrimSpace(u.s("profile/firstName")+" "+u.s("profile/lastName")), u.s("profile/login")), Email: orElse(u.s("profile/email"), u.s("profile/login")),
			Active: st != "SUSPENDED" && st != "DEPROVISIONED" && st != "STAGED", Password: true, Created: u.t("created"), LastActive: u.t("lastLogin"), ActivityKnown: true})
	}
	if !s.done("users", "The list of people", c.list(ctx, "/api/v1/users?limit=200", add)) {
		return
	}
	s.done("users", "People whose account was closed", c.list(ctx, "/api/v1/users?limit=200&filter="+url.QueryEscape(`status eq "DEPROVISIONED"`), add))

	var admins []string
	err := c.list(ctx, "/api/v1/iam/assignees/users?limit=100", func(v jv) {
		for _, x := range v.list("value") {
			admins = append(admins, x.s("id"))
		}
	})
	if s.done("rights", "Who is an administrator", err) {
		for _, a := range uniqSorted(admins) {
			id := s.identity(a)
			if id == nil {
				continue
			}
			s.done("rights", "Which administrator role each person has", c.list(ctx, "/api/v1/users/"+url.PathEscape(a)+"/roles", func(r jv) {
				if r.s("status") == "INACTIVE" || r.s("type") == "READ_ONLY_ADMIN" || r.s("type") == "REPORT_ADMIN" {
					return
				}
				id.Admin, id.Standing = true, true
				id.AdminVia = append(id.AdminVia, orElse(r.s("label"), r.s("type")))
			}))
		}
	}
	// Administrators first, in case the company is very large.
	n, cut := 0, 0
	for _, wantAdmin := range []bool{true, false} {
		for i := range s.Identities {
			id := &s.Identities[i]
			if id.Admin != wantAdmin || !id.Active {
				continue
			}
			if n++; n > maxFactorUsers {
				cut++
				continue
			}
			mfa := MFANone
			err := c.list(ctx, "/api/v1/users/"+url.PathEscape(id.ID)+"/factors", func(f jv) {
				if f.s("status") != "ACTIVE" {
					return
				}
				switch t := f.s("factorType"); t {
				case "webauthn", "u2f", "signed_nonce":
					mfa = MFAStrong
				case "email", "question":
				default:
					if mfa == MFANone {
						mfa = MFAWeak
					}
				}
			})
			if !s.done("mfa", "Which second step each person has", err) {
				return
			}
			id.MFA = mfa
		}
	}
	if cut > 0 {
		s.gap("Which second step each person has", fmt.Errorf("%d people were left out because the company is very large", cut))
		s.Read["mfa"] = false
	}
	s.done("keys", "API tokens", c.list(ctx, "/api/v1/api-tokens?limit=200", func(t jv) {
		k := Key{ID: t.s("name"), Kind: "API token", Created: t.t("created"), LastUsed: t.t("lastUpdated"), Expires: t.t("expiresAt"), Active: true}
		if id := s.identity(t.s("userId")); id != nil {
			id.Keys = append(id.Keys, k)
		}
	}))
}

func (c *oktaCollector) apps(ctx context.Context) {
	s := c.s
	var list []jv
	if !s.done("suppliers", "The connected apps", c.list(ctx, "/api/v1/apps?limit=200&filter="+url.QueryEscape(`status eq "ACTIVE"`), func(a jv) { list = append(list, a) })) {
		return
	}
	for i, a := range list {
		if a.s("signOnMode") != "OPENID_CONNECT" || a.s("name") == "saasure" || strings.HasPrefix(a.s("name"), "okta_") {
			continue
		}
		if i > 1000 {
			s.gap("What each app may do in Okta", errors.New("the first 1000 apps were read"))
			s.Read["suppliers"] = false
			break
		}
		var scopes []string
		err := c.list(ctx, "/api/v1/apps/"+url.PathEscape(a.s("id"))+"/grants", func(g jv) {
			if g.s("status") != "INACTIVE" {
				scopes = append(scopes, g.s("scopeId"))
			}
		})
		if err != nil {
			if !notFound(err) {
				s.done("suppliers", "What each app may do in Okta", err)
			}
			continue
		}
		if len(scopes) == 0 {
			continue // it only signs people in
		}
		name := orElse(a.s("label"), a.s("name"))
		g := Grant{Key: "app:" + a.s("id"), Supplier: name, App: name, Kind: "app", Scopes: uniqSorted(scopes), Admin: true, Created: a.t("created"), Reaches: []string{s.AccountNode()},
			Revoke: "In the Okta admin console open Applications, " + name + ", Okta API scopes, and revoke them, or deactivate the app."}
		g.Level, _ = scopesLevel(g.Scopes)
		s.Grants = append(s.Grants, g)
	}
}

func (c *oktaCollector) events(ctx context.Context) {
	s := c.s
	kinds := map[string]string{
		"user.session.start": EvSignIn, "user.session.access_admin_app": EvSignIn, "user.authentication.sso": EvSignIn, "user.authentication.auth_via_mfa": EvPushOK,
		"system.push.send_factor_verify_push": EvPush, "user.mfa.okta_verify.deny_push": EvPushDenied, "user.account.privilege.grant": EvAdminGrant,
	}
	var q []string
	for k := range kinds {
		q = append(q, `eventType eq "`+k+`"`)
	}
	agents := lowerSet(c.acc.Config.Agents)
	for a := range agents {
		if !strings.ContainsAny(a, `"\`) {
			q = append(q, `actor.alternateId eq "`+a+`"`)
		}
	}
	filter := strings.Join(uniqSorted(q), " or ")
	s.done("events", "The log of sign-ins and changes", c.list(ctx, "/api/v1/logs?limit=1000&sortOrder=ASCENDING&since="+url.QueryEscape(c.o.since(c.acc).Format("2006-01-02T15:04:05Z"))+"&until="+url.QueryEscape(s.TakenAt.Format("2006-01-02T15:04:05Z"))+"&filter="+url.QueryEscape(filter), func(e jv) {
		g := e.at("client/geographicalContext")
		ev := Event{At: e.t("published"), Kind: kinds[e.s("eventType")], Identity: e.s("actor/id"), Name: orElse(e.s("actor/alternateId"), e.s("actor/displayName")), IP: e.s("client/ipAddress"),
			Country: g.s("country"), City: g.s("city"), Session: e.s("authenticationContext/externalSessionId"), Client: clip(e.s("client/userAgent/rawUserAgent"), 200), Network: orElse(e.s("securityContext/asOrg"), e.s("securityContext/asNumber")), Detail: e.s("displayMessage")}
		if ev.Session == "unknown" {
			ev.Session = ""
		}
		lat, ok1 := g.f("geolocation/lat")
		lon, ok2 := g.f("geolocation/lon")
		ev.Lat, ev.Lon, ev.HasPlace = lat, lon, ok1 && ok2
		res := e.s("outcome/result")
		switch ev.Kind {
		case "":
			ev.Kind = EvUse
		case EvSignIn:
			if res == "FAILURE" || res == "DENY" {
				ev.Kind = EvSignInFail
			}
		case EvPushOK:
			f := strings.ToUpper(e.s("debugContext/debugData/factor"))
			if f != "" && !strings.Contains(f, "PUSH") {
				return
			}
			if res == "FAILURE" {
				ev.Kind = EvPushDenied
			}
		case EvAdminGrant:
			ev.Actor = ev.Name
			for _, t := range e.list("target") {
				if t.s("type") == "User" {
					ev.Identity, ev.Name = t.s("id"), orElse(t.s("alternateId"), t.s("displayName"))
				}
			}
			ev.Detail = "was given " + orElse(e.s("debugContext/debugData/privilegeGranted"), "an administrator role")
		}
		s.Events = append(s.Events, ev)
		if ev.Kind != EvUse && ev.Kind != EvAdminGrant && agents[strings.ToLower(ev.Name)] {
			ev.Kind = EvUse
			s.Events = append(s.Events, ev)
		}
	}))
}
