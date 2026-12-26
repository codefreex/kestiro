// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// WorkspaceScopes are the read-only permissions an administrator gives to the
// service account in the Google Admin console.
var WorkspaceScopes = []string{
	"https://www.googleapis.com/auth/admin.directory.user.readonly",
	"https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
	"https://www.googleapis.com/auth/admin.directory.customer.readonly",
	"https://www.googleapis.com/auth/admin.reports.audit.readonly",
	"https://www.googleapis.com/auth/admin.reports.usage.readonly",
}

type workspaceCollector struct {
	*Client
	base string
	s    *Snapshot
	acc  Account
	o    Options
}

func (o Options) collectWorkspace(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	if secret == "" || a.Config.AdminEmail == "" {
		return nil, errors.New("a Google directory needs a service account key and the address of an administrator to read as")
	}
	k, err := unpackGoogleKey(secret)
	if err != nil {
		return nil, err
	}
	base := ""
	if a.Config.BaseURL != "" {
		if base, err = checkBase(a.Config.BaseURL); err != nil {
			return nil, err
		}
	}
	b := &bearer{now: o.now(), fetch: func(ctx context.Context) (string, time.Duration, error) {
		t, d, err := googleToken(ctx, o.http(), base, k, a.Config.AdminEmail, strings.Join(WorkspaceScopes, " "), o.now()())
		if codeOf(err) == "unauthorized_client" {
			return "", 0, errors.New("Google does not know this service account yet. Add its client ID with the listed scopes under Security, API controls, Domain-wide delegation")
		}
		return t, d, err
	}}
	c := &workspaceCollector{Client: &Client{HTTP: o.http(), Allow: getOnly, Sign: b.sign, Every: o.every(40)}, base: orElse(base, "https://admin.googleapis.com"), acc: a, o: o}
	v, err := c.Get(ctx, c.base+"/admin/directory/v1/customers/my_customer")
	if err != nil {
		return nil, err
	}
	if d := v.s("customerDomain"); d != "" && a.Ref != "" && !strings.EqualFold(d, a.Ref) {
		return nil, errors.New("this sign-in belongs to " + d + ", not " + a.Ref)
	}
	c.s = newSnapshot(a, o.now()())
	s := c.s
	s.Resources = append(s.Resources, Resource{ID: s.AccountNode(), Kind: ResAccount, Name: a.Provider.Label() + " " + a.Ref})
	c.users(ctx)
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

func (c *workspaceCollector) users(ctx context.Context) {
	s := c.s
	enforced := true
	people := 0
	if !s.done("users", "The list of people", googlePages(ctx, c.Client, c.base+"/admin/directory/v1/users?customer=my_customer&maxResults=500&projection=basic", func(v jv) {
		for _, u := range v.list("users") {
			id := Identity{ID: u.s("id"), Kind: IDHuman, Name: orElse(u.s("name/fullName"), u.s("primaryEmail")), Email: u.s("primaryEmail"), Active: !u.b("suspended") && !u.b("archived"),
				Password: true, Created: u.t("creationTime"), LastActive: u.t("lastLoginTime"), ActivityKnown: true, MFA: MFANone}
			if u.b("isEnrolledIn2Sv") {
				id.MFA = MFAWeak
			}
			if u.b("isAdmin") {
				id.Admin, id.Standing, id.AdminVia = true, true, []string{"Super Admin"}
			}
			if id.Active {
				people++
				enforced = enforced && u.b("isEnforcedIn2Sv")
			}
			s.Identities = append(s.Identities, id)
		}
	})) {
		return
	}
	if people > 0 {
		s.resource(s.AccountNode()).flag("mfa_required", enforced)
	}
	roles := map[string]jv{}
	if s.done("rights", "The administrator roles", googlePages(ctx, c.Client, c.base+"/admin/directory/v1/customer/my_customer/roles?maxResults=100", func(v jv) {
		for _, r := range v.list("items") {
			roles[r.s("roleId")] = r
		}
	})) {
		s.done("rights", "Who has which administrator role", googlePages(ctx, c.Client, c.base+"/admin/directory/v1/customer/my_customer/roleassignments?maxResults=200", func(v jv) {
			for _, a := range v.list("items") {
				r, id := roles[a.s("roleId")], s.identity(a.s("assignedTo"))
				if id == nil || r.isNil() || r.b("isSuperAdminRole") && id.Admin {
					continue
				}
				name := strings.Trim(strings.ReplaceAll(r.s("roleName"), "_", " "), " ")
				if strings.Contains(strings.ToLower(name), "read only") {
					continue
				}
				id.Admin, id.Standing = true, true
				id.AdminVia = append(id.AdminVia, name)
			}
		}))
	}
	// The usage report says who has a security key. It is two to three days
	// behind.
	for back := 2; back <= 5; back++ {
		day := s.TakenAt.AddDate(0, 0, -back).Format("2006-01-02")
		n := 0
		err := googlePages(ctx, c.Client, c.base+"/admin/reports/v1/usage/users/all/dates/"+day+"?maxResults=1000&parameters=accounts:num_security_keys", func(v jv) {
			for _, r := range v.list("usageReports") {
				n++
				for _, p := range r.list("parameters") {
					if p.s("name") != "accounts:num_security_keys" || p.n("intValue") == 0 {
						continue
					}
					for i := range s.Identities {
						if id := &s.Identities[i]; id.Email == r.s("entity/userEmail") && id.MFA == MFAWeak {
							id.MFA = MFAStrong
						}
					}
				}
			}
		})
		if err != nil {
			s.done("mfa", "Who has a security key", err)
			return
		}
		if n > 0 {
			break
		}
	}
	s.done("mfa", "", nil)
}

func (c *workspaceCollector) activity(ctx context.Context, app string, since time.Time, f func(a, ev jv)) error {
	return googlePages(ctx, c.Client, c.base+"/admin/reports/v1/activity/users/all/applications/"+app+"?maxResults=1000&startTime="+url.QueryEscape(since.UTC().Format(time.RFC3339)), func(v jv) {
		for _, a := range v.list("items") {
			for _, e := range a.list("events") {
				f(a, e)
			}
		}
	})
}

func param(ev jv, name string) string {
	for _, p := range ev.list("parameters") {
		if p.s("name") == name {
			return orElse(p.s("value"), strings.Join(p.strs("multiValue"), " "))
		}
	}
	return ""
}

func (c *workspaceCollector) byMail(mail string) string {
	for _, id := range c.s.Identities {
		if strings.EqualFold(id.Email, mail) {
			return id.ID
		}
	}
	return mail
}

func (c *workspaceCollector) events(ctx context.Context) {
	s := c.s
	since := c.o.since(c.acc)
	place := false
	s.done("events", "The log of sign-ins", c.activity(ctx, "login", since, func(a, e jv) {
		ev := Event{At: a.t("id/time"), Identity: c.byMail(a.s("actor/email")), Name: a.s("actor/email"), IP: a.s("ipAddress"), Country: a.s("networkInfo/regionCode"), Client: param(e, "login_type")}
		if l := a.strs("networkInfo/ipAsn"); len(l) > 0 {
			ev.Network = l[0]
		} else if n := a.list("networkInfo/ipAsn"); len(n) > 0 {
			ev.Network = n[0].s("")
		}
		place = place || ev.Country != ""
		switch e.s("name") {
		case "login_success":
			ev.Kind = EvSignIn
		case "login_failure":
			ev.Kind = EvSignInFail
		case "login_challenge", "login_verification":
			ev.Kind = EvPush
			if param(e, "login_challenge_status") == "Challenge Failed." || strings.Contains(strings.ToLower(param(e, "login_challenge_status")), "fail") {
				ev.Kind = EvPushDenied
			} else if strings.Contains(strings.ToLower(param(e, "login_challenge_status")), "pass") {
				ev.Kind = EvPushOK
			}
		default:
			return
		}
		s.Events = append(s.Events, ev)
	}))
	if !place && len(s.Events) > 0 {
		s.gap("Where people sign in from", errors.New("Google did not send the country of the sign-ins, so sign-ins from two places at once cannot be seen"))
	}
	s.done("events", "The log of changes", c.activity(ctx, "admin", since, func(a, e jv) {
		role := ""
		switch e.s("name") {
		case "ASSIGN_ROLE":
			role = strings.Trim(strings.ReplaceAll(param(e, "ROLE_NAME"), "_", " "), " ")
		case "GRANT_ADMIN_PRIVILEGE":
			role = "Super Admin"
		case "GRANT_DELEGATED_ADMIN_PRIVILEGES":
			role = "delegated administrator rights"
		default:
			return
		}
		mail := param(e, "USER_EMAIL")
		s.Events = append(s.Events, Event{At: a.t("id/time"), Kind: EvAdminGrant, Identity: c.byMail(mail), Name: mail, Actor: a.s("actor/email"), IP: a.s("ipAddress"), Detail: "was given " + orElse(role, "an administrator role")})
	}))
	// Google keeps 180 days of agreements to apps. Older ones are named as a
	// gap, because the only other way to read them also allows to delete them.
	type app struct {
		g   Grant
		who map[string]map[string]bool
	}
	apps := map[string]*app{}
	err := c.activity(ctx, "token", s.TakenAt.AddDate(0, 0, -179), func(a, e jv) {
		id, who := param(e, "client_id"), a.s("actor/email")
		if id == "" {
			return
		}
		x := apps[id]
		if x == nil {
			name := orElse(param(e, "app_name"), id)
			x = &app{g: Grant{Key: "app:" + id, Supplier: name, App: name, Kind: "consent", Reaches: []string{s.AccountNode()},
				Revoke: "In the Google Admin console open Security, API controls, App access control, find " + name + " and block it. Each person can also remove it at myaccount.google.com/connections."}, who: map[string]map[string]bool{}}
			apps[id] = x
		}
		at := a.t("id/time")
		switch e.s("name") {
		case "authorize":
			if x.g.Created.IsZero() || at.Before(x.g.Created) {
				x.g.Created = at
			}
			if x.who[who] == nil {
				x.who[who] = map[string]bool{}
			}
			for _, sc := range strings.Fields(strings.ReplaceAll(param(e, "scope"), ",", " ")) {
				x.who[who][sc] = true
			}
		case "revoke":
			delete(x.who, who)
		case "activity":
		}
		if at.After(x.g.LastUsed) {
			x.g.LastUsed = at
		}
	})
	if !s.done("suppliers", "The apps people allowed in", err) {
		return
	}
	s.gap("Apps that were allowed more than 180 days ago", errors.New("Google keeps this log for 180 days; see all of them in the Google Admin console under Security, API controls"))
	for _, x := range apps {
		if len(x.who) == 0 {
			continue
		}
		for who, sc := range x.who {
			x.g.Who = append(x.g.Who, who)
			for k := range sc {
				x.g.Scopes = append(x.g.Scopes, k)
			}
		}
		x.g.Who, x.g.Scopes = uniqSorted(x.g.Who), uniqSorted(x.g.Scopes)
		x.g.Level, _ = scopesLevel(x.g.Scopes)
		for _, w := range x.g.Who {
			if id := s.identity(c.byMail(w)); id != nil && id.Admin {
				x.g.Admin = true
			}
		}
		if len(x.g.Who) > 1 {
			x.g.Note = strconv.Itoa(len(x.g.Who)) + " people allowed it"
		}
		s.Grants = append(s.Grants, x.g)
	}
}
