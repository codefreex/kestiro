// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func getOnly(req *http.Request, _ []byte) error {
	if req.Method != http.MethodGet {
		return ErrNotARead
	}
	return nil
}

type entraCollector struct {
	*Client
	base string
	s    *Snapshot
	acc  Account
	o    Options
}

// microsoftOwn is the directory that owns Microsoft's own apps.
var microsoftOwn = map[string]bool{"f8cdef31-a31e-4b4a-93e4-5f571e91255a": true, "72f988bf-86f1-41af-91ab-2d7cd011db47": true}

// entraAdmin are the roles that can take over the directory, its mail or its
// apps. The value is true for full control.
var entraAdmin = map[string]bool{
	"Global Administrator": true, "Privileged Role Administrator": true, "Privileged Authentication Administrator": true,
	"Application Administrator": false, "Cloud Application Administrator": false, "Hybrid Identity Administrator": false,
	"User Administrator": false, "Authentication Administrator": false, "Exchange Administrator": false, "SharePoint Administrator": false,
	"Security Administrator": false, "Conditional Access Administrator": false, "Intune Administrator": false, "Helpdesk Administrator": false,
	"Password Administrator": false, "Partner Tier2 Support": true, "Domain Name Administrator": false, "External Identity Provider Administrator": false,
}

func (o Options) collectEntra(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	if a.Config.Directory == "" {
		a.Config.Directory = a.Ref
	}
	cl, base, err := o.microsoftClient(a, secret, "https://graph.microsoft.com", getOnly)
	if err != nil {
		return nil, err
	}
	c := &entraCollector{Client: cl, base: orElse(base, "https://graph.microsoft.com"), acc: a, o: o}
	v, err := c.Get(ctx, c.base+"/v1.0/organization")
	if err != nil {
		return nil, err
	}
	c.s = newSnapshot(a, o.now()())
	s := c.s
	name := a.Ref
	if l := v.list("value"); len(l) > 0 {
		name = orElse(l[0].s("displayName"), a.Ref)
	}
	s.Resources = append(s.Resources, Resource{ID: s.AccountNode(), Kind: ResAccount, Name: "Microsoft Entra directory " + name})
	c.users(ctx)
	c.roles(ctx)
	c.policies(ctx)
	c.apps(ctx)
	c.events(ctx)
	for i := range s.Identities {
		id := &s.Identities[i]
		if id.Admin {
			s.access(id.ID, s.AccountNode(), LevelAdmin, "administrator through "+joinAnd(id.AdminVia, 2))
		}
	}
	s.Calls = c.Calls()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return s, nil
}

func (c *entraCollector) list(ctx context.Context, path string, f func(jv)) error {
	return microsoftPages(ctx, c.Client, c.base+path, "@odata.nextLink", f)
}

func (c *entraCollector) users(ctx context.Context) {
	s := c.s
	fields := "id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime"
	add := func(active bool) func(jv) {
		return func(u jv) {
			id := Identity{ID: u.s("id"), Kind: IDHuman, Name: orElse(u.s("displayName"), u.s("userPrincipalName")), Email: u.s("userPrincipalName"), Active: u.b("accountEnabled"), Password: true, Created: u.t("createdDateTime")}
			if u.s("userType") == "Guest" {
				id.Kind = IDGuest
			}
			if active {
				id.ActivityKnown = true
				id.LastActive = u.t("signInActivity/lastSignInDateTime")
				if t := u.t("signInActivity/lastNonInteractiveSignInDateTime"); t.After(id.LastActive) {
					id.LastActive = t
				}
			}
			s.Identities = append(s.Identities, id)
		}
	}
	err := c.list(ctx, "/v1.0/users?$select="+fields+",signInActivity", add(true))
	if st := statusOf(err); st == 403 || st == 400 {
		s.gap("When people last signed in", err)
		s.Identities = nil
		err = c.list(ctx, "/v1.0/users?$select="+fields+"&$top=999", add(false))
	}
	if !s.done("users", "The list of people", err) {
		return
	}
	byID := map[string]*Identity{}
	for i := range s.Identities {
		byID[s.Identities[i].ID] = &s.Identities[i]
	}
	s.done("mfa", "Which second step each person has", c.list(ctx, "/v1.0/reports/authenticationMethods/userRegistrationDetails", func(u jv) {
		id := byID[u.s("id")]
		if id == nil {
			return
		}
		id.MFA = MFANone
		if u.b("isMfaRegistered") {
			id.MFA = MFAWeak
		}
		for _, m := range u.strs("methodsRegistered") {
			switch strings.ToLower(m) {
			case "fido2securitykey", "passkeydevicebound", "passkeydeviceboundauthenticator", "passkeydeviceboundwindowshello", "windowshelloforbusiness", "fido2", "x509certificate", "platformcredential", "macossecureenclavekey":
				id.MFA = MFAStrong
			}
		}
	}))
}

func (c *entraCollector) roles(ctx context.Context) {
	s := c.s
	names := map[string]string{}
	if !s.done("rights", "The administrator roles", c.list(ctx, "/v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId", func(r jv) {
		names[r.s("id")] = r.s("displayName")
	})) {
		return
	}
	// With just-in-time access Microsoft says which assignments are always on.
	timed := map[string]bool{}
	pim := true
	if err := c.list(ctx, "/v1.0/roleManagement/directory/roleAssignmentScheduleInstances", func(r jv) {
		if r.s("assignmentType") == "Activated" || r.s("endDateTime") != "" {
			timed[r.s("principalId")+"|"+r.s("roleDefinitionId")] = true
		}
	}); err != nil {
		pim = false
	}
	s.done("rights", "Who is an administrator", c.list(ctx, "/v1.0/roleManagement/directory/roleAssignments?$expand=principal", func(r jv) {
		name := names[r.s("roleDefinitionId")]
		if _, ok := entraAdmin[name]; !ok {
			return
		}
		pid := r.s("principalId")
		id := s.identity(pid)
		if id == nil {
			kind := IDApp
			if strings.HasSuffix(r.s("principal/@odata.type"), "group") {
				kind = IDGroup
			}
			s.Identities = append(s.Identities, Identity{ID: pid, Kind: kind, Name: orElse(r.s("principal/displayName"), pid), Active: true})
			id = &s.Identities[len(s.Identities)-1]
		}
		id.Admin = true
		id.AdminVia = append(id.AdminVia, name)
		if !pim || !timed[pid+"|"+r.s("roleDefinitionId")] {
			id.Standing = true
		}
	}))
	// Administrators through a group: read who is in it.
	var groups []Identity
	for _, id := range s.Identities {
		if id.Kind == IDGroup && id.Admin {
			groups = append(groups, id)
		}
	}
	for _, g := range groups {
		s.done("rights", "The members of "+g.Name, c.list(ctx, "/v1.0/groups/"+url.PathEscape(g.ID)+"/transitiveMembers?$select=id", func(m jv) {
			if id := s.identity(m.s("id")); id != nil {
				id.Admin = true
				id.Standing = id.Standing || g.Standing
				for _, v := range g.AdminVia {
					id.AdminVia = append(id.AdminVia, v+" (group "+g.Name+")")
				}
				s.access(id.ID, g.ID, LevelMember, "is a member of the group")
			}
		}))
	}
}

func (c *entraCollector) policies(ctx context.Context) {
	acct := c.s.resource(c.s.AccountNode())
	d, err := c.Get(ctx, c.base+"/v1.0/policies/identitySecurityDefaultsEnforcementPolicy")
	if !c.s.done("rules", "The sign-in rules", err) {
		return
	}
	mfa, old := d.b("isEnabled"), d.b("isEnabled")
	err = c.list(ctx, "/v1.0/identity/conditionalAccess/policies", func(p jv) {
		if p.s("state") != "enabled" {
			return
		}
		everyoneIn := false
		for _, u := range p.strs("conditions/users/includeUsers") {
			everyoneIn = everyoneIn || u == "All"
		}
		for _, g := range p.strs("grantControls/builtInControls") {
			apps := strings.Join(p.strs("conditions/applications/includeApplications"), ",") == "All"
			if g == "mfa" && everyoneIn && apps {
				mfa = true
			}
			if g == "block" && everyoneIn {
				for _, t := range p.strs("conditions/clientAppTypes") {
					old = old || t == "other" || t == "exchangeActiveSync"
				}
			}
		}
		if p.s("grantControls/authenticationStrength/id") != "" && everyoneIn {
			mfa = true
		}
	})
	if !c.s.done("rules", "The conditional access rules", err) {
		return
	}
	acct.flag("mfa_required", mfa)
	acct.flag("old_sign_in", !old)
}

func (c *entraCollector) apps(ctx context.Context) {
	s := c.s
	type sp struct {
		id, appID, name, owner, publisher string
		verified                          bool
		roles                             map[string]string
		home                              []string
		created                           time.Time
	}
	sps := map[string]*sp{}
	if !s.done("suppliers", "The connected apps", c.list(ctx, "/v1.0/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,publisherName,verifiedPublisher,accountEnabled,appRoles,homepage,createdDateTime&$top=999", func(v jv) {
		p := &sp{id: v.s("id"), appID: v.s("appId"), name: v.s("displayName"), owner: v.s("appOwnerOrganizationId"), publisher: orElse(v.s("verifiedPublisher/displayName"), v.s("publisherName")), verified: v.s("verifiedPublisher/displayName") != "", roles: map[string]string{}, created: v.t("createdDateTime")}
		for _, r := range v.list("appRoles") {
			p.roles[r.s("id")] = r.s("value")
		}
		if u, err := url.Parse(v.s("homepage")); err == nil && u.Hostname() != "" {
			p.home = []string{u.Hostname()}
		}
		sps[p.id] = p
	})) {
		return
	}
	// An agent can work with a managed identity, which has no secrets and is in
	// no other list.
	agents := lowerSet(c.acc.Config.Agents)
	for _, p := range sps {
		if (agents[strings.ToLower(p.name)] || agents[strings.ToLower(p.appID)] || agents[strings.ToLower(p.id)]) && s.identity(p.id) == nil {
			s.Identities = append(s.Identities, Identity{ID: p.id, Kind: IDApp, Name: p.name, Active: true, Created: p.created, Attrs: map[string]string{"app_id": p.appID}})
		}
	}
	grants := map[string]*Grant{}
	add := func(p *sp, scopes []string, who string, wide bool) {
		if p == nil || microsoftOwn[strings.ToLower(p.owner)] {
			return
		}
		if strings.EqualFold(p.owner, c.acc.Config.Directory) {
			// The company's own app: an identity, not a supplier.
			id := s.identity(p.id)
			if id == nil {
				s.Identities = append(s.Identities, Identity{ID: p.id, Kind: IDApp, Name: p.name, Active: true, Created: p.created})
				id = &s.Identities[len(s.Identities)-1]
				id.setAttr("app_id", p.appID)
			}
			if l, why := scopesLevel(scopes); wide && l == LevelAdmin {
				id.Escalate = uniqSorted(append(id.Escalate, "use "+joinAnd(why, 3)))
				s.access(id.ID, s.AccountNode(), LevelAdmin, "may use "+joinAnd(why, 3))
			}
			id.setAttr("scopes", strings.Join(uniqSorted(append(strings.Fields(id.Attrs["scopes"]), scopes...)), " "))
			return
		}
		g := grants[p.id]
		if g == nil {
			ok := p.verified
			g = &Grant{Key: "app:" + p.appID, Supplier: orElse(p.publisher, p.name), App: p.name, Kind: "consent", Created: p.created, Verified: &ok, Domains: p.home, Reaches: []string{s.AccountNode()},
				Revoke: "In the Microsoft Entra admin center open Enterprise applications, " + p.name + ", Properties, and delete it. To only take back rights, open Permissions and revoke them."}
			grants[p.id] = g
		}
		g.Scopes = uniqSorted(append(g.Scopes, scopes...))
		if wide {
			g.Admin = true
		} else if who != "" {
			g.Who = uniqSorted(append(g.Who, s.NameOf(who)))
		}
	}
	s.done("suppliers", "What people allowed apps to do", c.list(ctx, "/v1.0/oauth2PermissionGrants?$top=999", func(v jv) {
		add(sps[v.s("clientId")], strings.Fields(v.s("scope")), v.s("principalId"), v.s("consentType") == "AllPrincipals")
	}))
	for _, res := range sps {
		switch res.appID {
		case "00000003-0000-0000-c000-000000000000", "00000002-0000-0ff1-ce00-000000000000", "00000003-0000-0ff1-ce00-000000000000":
			s.done("suppliers", "Which apps have rights of their own", c.list(ctx, "/v1.0/servicePrincipals/"+res.id+"/appRoleAssignedTo?$top=999", func(v jv) {
				if r := res.roles[v.s("appRoleId")]; r != "" {
					add(sps[v.s("principalId")], []string{r}, "", true)
				}
			}))
		}
	}
	for _, g := range grants {
		g.Level, _ = scopesLevel(g.Scopes)
		if !g.Admin {
			// One person's agreement reaches only what that person can.
			if g.Level == LevelAdmin {
				g.Level = LevelWrite
			}
		}
		s.Grants = append(s.Grants, *g)
	}
	// Long-lived secrets of the company's own apps.
	byApp := map[string]*sp{}
	for _, p := range sps {
		byApp[p.appID] = p
	}
	s.done("keys", "The secrets of the company's own apps", c.list(ctx, "/v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials,createdDateTime&$top=999", func(v jv) {
		pid := v.s("appId")
		if p := byApp[pid]; p != nil {
			pid = p.id
		}
		id := s.identity(pid)
		if id == nil {
			s.Identities = append(s.Identities, Identity{ID: pid, Kind: IDApp, Name: v.s("displayName"), Active: true, Created: v.t("createdDateTime")})
			id = &s.Identities[len(s.Identities)-1]
		}
		for _, k := range v.list("passwordCredentials") {
			id.Keys = append(id.Keys, Key{ID: orElse(k.s("displayName"), k.s("keyId")), Kind: "client secret", Created: k.t("startDateTime"), Expires: k.t("endDateTime"), Active: k.t("endDateTime").IsZero() || k.t("endDateTime").After(s.TakenAt)})
		}
	}))
}

// scopesLevel says how far a list of permissions reaches, and which ones
// reach furthest. It knows the names of Microsoft, Google, Okta and GitHub.
func scopesLevel(scopes []string) (level string, why []string) {
	rank := map[string]int{"": 0, LevelRead: 1, LevelWrite: 2, LevelAdmin: 3}
	for _, s := range scopes {
		l := scopeLevel(s)
		switch {
		case rank[l] > rank[level]:
			level, why = l, []string{s}
		case rank[l] == rank[level] && l != "":
			why = append(why, s)
		}
	}
	return orElse(level, LevelRead), uniqSorted(why)
}

func scopeLevel(s string) string {
	l := strings.ToLower(s)
	for _, p := range []string{"rolemanagement.readwrite", "approleassignment.readwrite", "directory.readwrite.all", "application.readwrite.all", "full_access_as_app", "sites.fullcontrol.all",
		"privilegedaccess.readwrite", "privilegedassignmentschedule.readwrite", "user-passwordprofile.readwrite", "userauthenticationmethod.readwrite.all", "okta.roles.manage", "okta.users.manage", "okta.policies.manage", "admin:org", "admin.directory.user.security", "organization_administration:write", "administration:write"} {
		if strings.Contains(l, p) {
			return LevelAdmin
		}
	}
	if l == "https://www.googleapis.com/auth/admin.directory.user" || l == "https://www.googleapis.com/auth/admin.directory.rolemanagement" || l == "https://www.googleapis.com/auth/cloud-platform" {
		return LevelAdmin
	}
	for _, p := range []string{"readwrite", ".send", ".manage", ":write", "fullcontrol", "/auth/drive", "mail.google.com", "/auth/gmail.modify", "/auth/gmail.compose", "/auth/gmail.send", "/auth/calendar", "/auth/spreadsheets", "/auth/documents", "/auth/admin.directory", "/auth/contacts"} {
		if strings.Contains(l, p) && !strings.HasSuffix(l, "readonly") && !strings.HasSuffix(l, ".metadata") {
			return LevelWrite
		}
	}
	return LevelRead
}

func (c *entraCollector) events(ctx context.Context) {
	s := c.s
	since := c.o.since(c.acc).Format("2006-01-02T15:04:05Z")
	add := func(v jv) {
		e := Event{At: v.t("createdDateTime"), Kind: EvSignIn, Identity: v.s("userId"), Name: orElse(v.s("userPrincipalName"), v.s("userDisplayName")), IP: v.s("ipAddress"),
			Country: v.s("location/countryOrRegion"), City: v.s("location/city"), Session: v.s("sessionId"), Client: joinWords(v.s("deviceDetail/browser"), v.s("deviceDetail/operatingSystem")), Network: v.s("autonomousSystemNumber"), Detail: v.s("appDisplayName")}
		lat, ok1 := v.f("location/geoCoordinates/latitude")
		lon, ok2 := v.f("location/geoCoordinates/longitude")
		e.Lat, e.Lon, e.HasPlace = lat, lon, ok1 && ok2 && (lat != 0 || lon != 0)
		note := strings.ToLower(v.s("status/additionalDetails"))
		switch code := v.s("status/errorCode"); {
		case code == "500121":
			e.Kind = EvPushDenied
		case code != "0" && code != "":
			e.Kind = EvSignInFail
		case strings.Contains(note, "mfa") && (strings.Contains(note, "completed") || strings.Contains(note, "satisfied") && !strings.Contains(note, "claim")):
			ok := e
			ok.Kind = EvPushOK
			s.Events = append(s.Events, ok)
		}
		s.Events = append(s.Events, e)
	}
	filter := "?$filter=" + url.QueryEscape("createdDateTime ge "+since) + "&$top=999"
	// Only the newer interface names the session, which shows a stolen one.
	err := c.list(ctx, "/beta/auditLogs/signIns"+filter, add)
	if err != nil && statusOf(err) != 0 {
		s.gap("Which session each sign-in belongs to", err)
		s.Events = nil
		err = c.list(ctx, "/v1.0/auditLogs/signIns"+filter, add)
	}
	s.done("events", "The log of sign-ins", err)
	s.done("events", "The log of changes", c.list(ctx, "/v1.0/auditLogs/directoryAudits?$filter="+url.QueryEscape("activityDateTime ge "+since+" and category eq 'RoleManagement'"), func(v jv) {
		if !strings.HasPrefix(v.s("activityDisplayName"), "Add member to role") && !strings.HasPrefix(v.s("activityDisplayName"), "Add eligible member to role") || v.s("result") == "failure" {
			return
		}
		role, who, whoID := "", "", ""
		for _, t := range v.list("targetResources") {
			if u := t.s("userPrincipalName"); u != "" || t.s("type") == "ServicePrincipal" {
				who, whoID = orElse(u, t.s("displayName")), t.s("id")
			}
			for _, p := range t.list("modifiedProperties") {
				if p.s("displayName") == "Role.DisplayName" {
					role = strings.Trim(p.s("newValue"), `"`)
				}
			}
			if t.s("type") == "Role" && role == "" {
				role = t.s("displayName")
			}
		}
		if _, ok := entraAdmin[role]; !ok {
			return
		}
		s.Events = append(s.Events, Event{At: v.t("activityDateTime"), Kind: EvAdminGrant, Identity: whoID, Name: who, Actor: orElse(v.s("initiatedBy/user/userPrincipalName"), v.s("initiatedBy/app/displayName")), IP: v.s("initiatedBy/user/ipAddress"), Detail: "was given " + role})
	}))
	for _, a := range c.acc.Config.Agents {
		for _, id := range s.Identities {
			if id.Kind != IDApp || !strings.EqualFold(id.Name, a) && !strings.EqualFold(id.ID, a) {
				continue
			}
			f := url.QueryEscape("createdDateTime ge " + since + " and signInEventTypes/any(t: t eq 'servicePrincipal') and servicePrincipalId eq '" + strings.ReplaceAll(id.ID, "'", "''") + "'")
			s.done("events", "What the agents did", c.list(ctx, "/beta/auditLogs/signIns?$filter="+f, func(v jv) {
				s.Events = append(s.Events, Event{At: v.t("createdDateTime"), Kind: EvUse, Identity: id.ID, Name: id.Name, IP: v.s("ipAddress"), Country: v.s("location/countryOrRegion"), City: v.s("location/city"), Detail: v.s("resourceDisplayName")})
			}))
		}
	}
}

func joinWords(l ...string) string {
	var out []string
	for _, v := range l {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, " on ")
}
