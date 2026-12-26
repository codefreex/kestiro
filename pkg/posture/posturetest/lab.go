// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package posturetest has local servers that answer like the vendors that
// Kestiro connects to, with seeded weaknesses. Only tests use it.
package posturetest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"
)

// T is what the servers need of a test.
type T interface {
	Helper()
	Logf(format string, args ...any)
	Cleanup(func())
}

// Vendor is a local server that answers like a vendor's published interface.
// It signs in the way the vendor does, and answers only documented reads.
type Vendor struct {
	*httptest.Server
	t T
	// Routes answers by path, or by path and query when the query matters.
	Routes map[string]any
	// Answer answers what depends on more than that.
	Answer func(r *http.Request, query string) (any, bool)
	// Login checks a sign-in request and returns the answer, or nil.
	Login func(r *http.Request, body []byte) any
	// Open is what a stranger may read.
	Open map[string]any
	// Files answers signed-in requests for stored files.
	Files func(w http.ResponseWriter, r *http.Request) bool
	// Auth is the header every read must have.
	Auth string

	// Mu guards Asked, and Routes while the server runs.
	Mu    sync.Mutex
	Asked []string
}

// Refusal is an answer with another status than 200.
type Refusal struct {
	Status int
	Body   any
}

// New starts a server that answers these reads.
func New(t T, auth string, routes map[string]any) *Vendor {
	t.Helper()
	v := &Vendor{t: t, Routes: routes, Auth: auth}
	v.Server = httptest.NewServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.Close)
	return v
}

func (v *Vendor) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	v.Mu.Lock()
	v.Asked = append(v.Asked, r.Method+" "+r.URL.RequestURI())
	v.Mu.Unlock()
	send := func(status int, a any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		switch x := a.(type) {
		case string:
			io.WriteString(w, strings.ReplaceAll(x, "BASE", v.URL))
		default:
			b, _ := json.Marshal(x)
			io.WriteString(w, strings.ReplaceAll(string(b), "BASE", v.URL))
		}
	}
	if v.Login != nil {
		if a := v.Login(r, body); a != nil {
			if x, ok := a.(Refusal); ok {
				send(x.Status, x.Body)
				return
			}
			send(200, a)
			return
		}
	}
	if r.Header.Get("Authorization") == "" {
		v.Mu.Lock()
		a, ok := v.Open[r.URL.Path]
		v.Mu.Unlock()
		if ok {
			send(200, a)
			return
		}
	}
	if r.Header.Get("Authorization") != v.Auth {
		send(401, `{"error":{"code":"401","message":"not signed in"}}`)
		return
	}
	if v.Files != nil && v.Files(w, r) {
		return
	}
	v.Mu.Lock()
	defer v.Mu.Unlock()
	q, _ := url.QueryUnescape(r.URL.RawQuery)
	a, ok := v.Routes[r.Method+" "+r.URL.Path+"?"+q]
	if !ok {
		a, ok = v.Routes[r.Method+" "+r.URL.Path]
	}
	if v.Answer != nil {
		if x, yes := v.Answer(r, q); yes {
			a, ok = x, true
		}
	}
	if !ok && r.Method == http.MethodGet {
		a, ok = v.Routes[r.URL.Path]
	}
	if !ok {
		v.t.Logf("not answered: %s %s", r.Method, r.URL.RequestURI())
		send(404, `{"error":{"code":404,"message":"not found"}}`)
		return
	}
	if x, is := a.(Refusal); is {
		send(x.Status, x.Body)
		return
	}
	send(200, a)
}

// Obj and List are pieces of an answer.
type (
	Obj  = map[string]any
	List = []any
)

// Now is the time in the lab. Every age is counted from it.
var Now = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) // a Wednesday

// Ago is a time before Now, as the vendors write it.
func Ago(d time.Duration) string { return Now.Add(-d).Format(time.RFC3339) }

const day = 24 * time.Hour

// Directory is the id of the Microsoft directory.
const Directory = "11111111-2222-3333-4444-555555555555"

// Entra is a Microsoft directory with seeded weaknesses and signals. Its sign-in is client / app-secret.
func Entra(t T) *Vendor {
	user := func(id, name, mail string, enabled bool, kind string, seen time.Duration) Obj {
		u := Obj{"id": id, "displayName": name, "userPrincipalName": mail, "accountEnabled": enabled, "userType": kind, "createdDateTime": "2023-01-10T08:00:00Z"}
		if seen > 0 {
			u["signInActivity"] = Obj{"lastSignInDateTime": Ago(seen)}
		}
		return u
	}
	signIn := func(at time.Duration, id, mail, ip, city, country string, lat, lon float64, session, browser, asn string, code int, note string) Obj {
		return Obj{"createdDateTime": Ago(at), "userId": id, "userPrincipalName": mail, "ipAddress": ip, "appDisplayName": "Office 365", "sessionId": session, "autonomousSystemNumber": asn,
			"location":     Obj{"city": city, "countryOrRegion": country, "geoCoordinates": Obj{"latitude": lat, "longitude": lon}},
			"deviceDetail": Obj{"browser": browser, "operatingSystem": "Windows"}, "status": Obj{"errorCode": code, "additionalDetails": note}}
	}
	push := func(at time.Duration, code int, note string) Obj {
		return signIn(at, "u-nina", "nina@lab.example", "198.51.100.77", "Lagos", "NG", 6.5, 3.4, "s-n", "Chrome 131", "37282", code, note)
	}
	graph := "00000003-0000-0000-c000-000000000000"
	v := New(t, "Bearer entra-token", map[string]any{
		"/v1.0/organization": Obj{"value": List{Obj{"id": Directory, "displayName": "Lab Company"}}},
		"/v1.0/users": Obj{"value": List{
			user("u-olivia", "Olivia Admin", "olivia@lab.example", true, "Member", day),
			user("u-tom", "Tom Dormant", "tom@lab.example", true, "Member", 200*day),
		}, "@odata.nextLink": "BASE/v1.0/users?$skiptoken=2"},
		"GET /v1.0/users?$skiptoken=2": Obj{"value": List{
			user("u-nina", "Nina Sales", "nina@lab.example", true, "Member", day),
			user("u-gone", "Greta Gone", "greta.gone@lab.example", false, "Member", 90*day),
			user("u-guest", "Extern Berater", "extern_partner.example#EXT#@lab.example", true, "Guest", 3*day),
			user("u-bot", "Support Desk", "support@lab.example", true, "Member", time.Hour),
		}},
		"/v1.0/reports/authenticationMethods/userRegistrationDetails": Obj{"value": List{
			Obj{"id": "u-olivia", "isMfaRegistered": false, "methodsRegistered": List{}},
			Obj{"id": "u-tom", "isMfaRegistered": true, "methodsRegistered": List{"fido2SecurityKey"}},
			Obj{"id": "u-nina", "isMfaRegistered": true, "methodsRegistered": List{"microsoftAuthenticatorPush"}},
			Obj{"id": "u-guest", "isMfaRegistered": true, "methodsRegistered": List{"mobilePhone"}},
			Obj{"id": "u-bot", "isMfaRegistered": false, "methodsRegistered": List{}},
		}},
		"/v1.0/roleManagement/directory/roleDefinitions":                 Obj{"value": List{Obj{"id": "r-ga", "displayName": "Global Administrator"}, Obj{"id": "r-ua", "displayName": "User Administrator"}, Obj{"id": "r-read", "displayName": "Directory Readers"}}},
		"/v1.0/roleManagement/directory/roleAssignmentScheduleInstances": Obj{"value": List{Obj{"principalId": "u-guest", "roleDefinitionId": "r-ua", "assignmentType": "Activated", "endDateTime": Ago(-time.Hour)}}},
		"/v1.0/roleManagement/directory/roleAssignments": Obj{"value": List{
			Obj{"principalId": "u-olivia", "roleDefinitionId": "r-ga", "principal": Obj{"@odata.type": "#microsoft.graph.user", "displayName": "Olivia Admin"}},
			Obj{"principalId": "g-admins", "roleDefinitionId": "r-ga", "principal": Obj{"@odata.type": "#microsoft.graph.group", "displayName": "Admins"}},
			Obj{"principalId": "u-guest", "roleDefinitionId": "r-ua", "principal": Obj{"@odata.type": "#microsoft.graph.user"}},
			Obj{"principalId": "u-nina", "roleDefinitionId": "r-read"},
		}},
		"/v1.0/groups/g-admins/transitiveMembers":                  Obj{"value": List{Obj{"id": "u-tom"}}},
		"/v1.0/policies/identitySecurityDefaultsEnforcementPolicy": Obj{"isEnabled": false},
		"/v1.0/identity/conditionalAccess/policies":                Obj{"value": List{Obj{"state": "enabledForReportingButNotEnforced", "conditions": Obj{"users": Obj{"includeUsers": List{"All"}}, "applications": Obj{"includeApplications": List{"All"}}}, "grantControls": Obj{"builtInControls": List{"mfa"}}}}},
		"/v1.0/servicePrincipals": Obj{"value": List{
			Obj{"id": "sp-graph", "appId": graph, "displayName": "Microsoft Graph", "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a", "appRoles": List{Obj{"id": "role-mail", "value": "Mail.ReadWrite"}, Obj{"id": "role-dir", "value": "Directory.ReadWrite.All"}}},
			Obj{"id": "sp-notes", "appId": "app-notes", "displayName": "Meeting Notes", "appOwnerOrganizationId": "99999999-0000-0000-0000-000000000001", "publisherName": "Unknown Maker", "homepage": "https://notes.example/app"},
			Obj{"id": "sp-crm", "appId": "app-crm", "displayName": "Acme CRM", "appOwnerOrganizationId": "99999999-0000-0000-0000-000000000002", "verifiedPublisher": Obj{"displayName": "Acme Inc"}, "homepage": "https://crm.acme.example"},
			Obj{"id": "sp-own", "appId": "app-own", "displayName": "Payroll Sync", "appOwnerOrganizationId": Directory},
			Obj{"id": "sp-agent", "appId": "app-agent", "displayName": "Invoice Agent", "appOwnerOrganizationId": Directory},
		}},
		"/v1.0/oauth2PermissionGrants": Obj{"value": List{
			Obj{"clientId": "sp-crm", "consentType": "Principal", "principalId": "u-nina", "scope": "Contacts.Read User.Read"},
		}},
		"/v1.0/servicePrincipals/sp-graph/appRoleAssignedTo": Obj{"value": List{
			Obj{"principalId": "sp-notes", "appRoleId": "role-mail"}, Obj{"principalId": "sp-own", "appRoleId": "role-dir"}}},
		"/v1.0/applications": Obj{"value": List{
			Obj{"id": "a1", "appId": "app-own", "displayName": "Payroll Sync", "passwordCredentials": List{Obj{"displayName": "sync", "keyId": "k1", "startDateTime": "2025-01-01T00:00:00Z", "endDateTime": "2099-12-31T00:00:00Z"}}},
		}},
		"/v1.0/auditLogs/directoryAudits": Obj{"value": List{
			Obj{"activityDateTime": "2026-12-13T02:14:00Z", "activityDisplayName": "Add member to role", "result": "success", "initiatedBy": Obj{"user": Obj{"userPrincipalName": "olivia@lab.example", "ipAddress": "198.51.100.9"}},
				"targetResources": List{Obj{"id": "u-nina", "type": "User", "userPrincipalName": "nina@lab.example", "modifiedProperties": List{Obj{"displayName": "Role.DisplayName", "newValue": `"Global Administrator"`}}}}},
			Obj{"activityDateTime": "2026-12-15T10:00:00Z", "activityDisplayName": "Add member to role", "result": "success", "initiatedBy": Obj{"user": Obj{"userPrincipalName": "olivia@lab.example"}},
				"targetResources": List{Obj{"id": "u-guest", "type": "User", "userPrincipalName": "extern", "modifiedProperties": List{Obj{"displayName": "Role.DisplayName", "newValue": `"User Administrator"`}}}}},
		}},
		"/beta/auditLogs/signIns": Obj{"value": List{
			signIn(30*time.Hour, "u-olivia", "olivia@lab.example", "203.0.113.5", "Berlin", "DE", 52.5, 13.4, "s-o1", "Edge 131", "3320", 0, ""),
			signIn(29*time.Hour, "u-olivia", "olivia@lab.example", "198.51.100.200", "Sydney", "AU", -33.9, 151.2, "s-o2", "Edge 131", "1221", 0, ""),
			signIn(20*time.Hour, "u-tom", "tom@lab.example", "203.0.113.6", "Berlin", "DE", 52.5, 13.4, "s-t", "Edge 131", "3320", 0, ""),
			signIn(19*time.Hour, "u-tom", "tom@lab.example", "192.0.2.44", "Berlin", "DE", 52.5, 13.4, "s-t", "Firefox 115", "9009", 0, ""),
			push(10*time.Hour, 500121, "MFA denied; user declined the authentication"), push(10*time.Hour-time.Minute, 500121, "MFA denied"), push(10*time.Hour-2*time.Minute, 500121, "MFA denied"),
			push(10*time.Hour-3*time.Minute, 500121, "MFA denied"), push(10*time.Hour-4*time.Minute, 500121, "MFA denied"), push(10*time.Hour-5*time.Minute, 0, "MFA completed in Azure AD"),
			// Nobody would call these an attack: one city, two networks, one browser.
			signIn(9*time.Hour, "u-guest", "extern", "203.0.113.70", "Hamburg", "DE", 53.5, 10, "s-g", "Safari 18", "3320", 0, ""),
			signIn(8*time.Hour, "u-guest", "extern", "203.0.113.90", "Hamburg", "DE", 53.5, 10, "s-g", "Safari 18", "6805", 0, ""),
			Obj{"createdDateTime": Ago(2 * time.Hour), "userId": "u-bot", "userPrincipalName": "support@lab.example", "ipAddress": "203.0.113.20", "location": Obj{"city": "Berlin", "countryOrRegion": "DE", "geoCoordinates": Obj{"latitude": 52.5, "longitude": 13.4}},
				"deviceDetail": Obj{"browser": "claude-code/2.1", "operatingSystem": "Linux"}, "status": Obj{"errorCode": 0}, "sessionId": "s-b"},
		}},
	})
	// The agent's own sign-ins are asked for on their own.
	agent := Obj{"value": List{
		Obj{"createdDateTime": Ago(5 * time.Hour), "ipAddress": "203.0.113.30", "location": Obj{"countryOrRegion": "DE"}, "resourceDisplayName": "Microsoft Graph"},
		Obj{"createdDateTime": Ago(4 * time.Hour), "ipAddress": "192.0.2.99", "location": Obj{"countryOrRegion": "BR"}, "resourceDisplayName": "Microsoft Graph"},
	}}
	v.Answer = func(r *http.Request, q string) (any, bool) {
		return agent, r.URL.Path == "/beta/auditLogs/signIns" && strings.HasSuffix(q, " and signInEventTypes/any(t: t eq 'servicePrincipal') and servicePrincipalId eq 'sp-agent'")
	}
	v.Login = func(r *http.Request, body []byte) any {
		if r.Method != http.MethodPost {
			return nil
		}
		f, _ := url.ParseQuery(string(body))
		if r.URL.Path != "/"+Directory+"/oauth2/v2.0/token" || f.Get("client_id") != "client" || f.Get("client_secret") != "app-secret" || f.Get("scope") != "https://graph.microsoft.com/.default" {
			return Refusal{401, Obj{"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."}}
		}
		return Obj{"token_type": "Bearer", "expires_in": 3599, "access_token": "entra-token"}
	}
	return v
}

// GoogleKey makes the key file of a Google service account.
func GoogleKey(t T, email string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	file, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": email, "private_key_id": "kid1", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	return string(file)
}

// Workspace is a Google Workspace domain, with the key file of its service account.
func Workspace(t T) (*Vendor, string) {
	user := func(id, name, mail string, admin, mfa, forced, off bool, seen time.Duration) Obj {
		return Obj{"id": id, "primaryEmail": mail, "name": Obj{"fullName": name}, "isAdmin": admin, "isEnrolledIn2Sv": mfa, "isEnforcedIn2Sv": forced, "suspended": off, "creationTime": "2022-03-01T09:00:00.000Z", "lastLoginTime": Ago(seen)}
	}
	act := func(at time.Duration, mail, ip, region, name string, params ...string) Obj {
		var ps List
		for i := 0; i+1 < len(params); i += 2 {
			if params[i] == "scope" {
				ps = append(ps, Obj{"name": "scope", "multiValue": strings.Fields(params[i+1])})
				continue
			}
			ps = append(ps, Obj{"name": params[i], "value": params[i+1]})
		}
		return Obj{"id": Obj{"time": Ago(at)}, "actor": Obj{"email": mail}, "ipAddress": ip, "networkInfo": Obj{"regionCode": region}, "events": List{Obj{"name": name, "parameters": ps}}}
	}
	v := New(t, "Bearer ws-token", map[string]any{
		"/admin/directory/v1/customers/my_customer": Obj{"id": "C1", "customerDomain": "lab.example"},
		"/admin/directory/v1/users": Obj{"users": List{
			user("1", "Olivia Admin", "olivia@lab.example", true, false, false, false, day),
			user("2", "Peter Office", "peter@lab.example", false, true, false, false, day),
			user("3", "Greta Gone", "greta.gone@lab.example", false, false, false, true, 90*day),
		}, "nextPageToken": "p2"},
		"GET /admin/directory/v1/users?customer=my_customer&maxResults=500&projection=basic&pageToken=p2": Obj{"users": List{
			user("4", "Hanna Helpdesk", "hanna@lab.example", false, true, false, false, 120*day)}},
		"/admin/directory/v1/customer/my_customer/roles":                                        Obj{"items": List{Obj{"roleId": "10", "roleName": "_SEED_ADMIN_ROLE", "isSuperAdminRole": true}, Obj{"roleId": "11", "roleName": "_USER_MANAGEMENT_ADMIN_ROLE"}}},
		"/admin/directory/v1/customer/my_customer/roleassignments":                              Obj{"items": List{Obj{"roleId": "10", "assignedTo": "1"}, Obj{"roleId": "11", "assignedTo": "4"}}},
		"/admin/reports/v1/usage/users/all/dates/" + Now.AddDate(0, 0, -2).Format("2006-01-02"): Obj{"usageReports": List{Obj{"entity": Obj{"userEmail": "peter@lab.example"}, "parameters": List{Obj{"name": "accounts:num_security_keys", "intValue": "2"}}}}},
		"/admin/reports/v1/activity/users/all/applications/login": Obj{"items": List{
			act(50*time.Minute, "peter@lab.example", "203.0.113.9", "DE", "login_success", "login_type", "google_password"),
			act(20*time.Minute, "peter@lab.example", "198.51.100.3", "VN", "login_success", "login_type", "google_password")}},
		"/admin/reports/v1/activity/users/all/applications/admin": Obj{"items": List{
			act(60*time.Hour, "olivia@lab.example", "198.51.100.3", "", "GRANT_ADMIN_PRIVILEGE", "USER_EMAIL", "peter@lab.example")}},
		"/admin/reports/v1/activity/users/all/applications/token": Obj{"items": List{
			act(100*day, "olivia@lab.example", "", "", "authorize", "client_id", "77.apps.googleusercontent.com", "app_name", "Mail Merge Pro", "scope", "https://mail.google.com/ https://www.googleapis.com/auth/drive"),
			act(30*day, "peter@lab.example", "", "", "authorize", "client_id", "88.apps.googleusercontent.com", "app_name", "Old Survey", "scope", "https://www.googleapis.com/auth/userinfo.email"),
			act(20*day, "peter@lab.example", "", "", "revoke", "client_id", "88.apps.googleusercontent.com", "app_name", "Old Survey")}},
	})
	secret := GoogleKey(t, "kestiro@lab.iam.gserviceaccount.com")
	v.Login = func(r *http.Request, body []byte) any {
		if r.Method != http.MethodPost || r.URL.Path != "/token" {
			return nil
		}
		f, _ := url.ParseQuery(string(body))
		p := strings.Split(f.Get("assertion"), ".")
		if len(p) != 3 {
			return Refusal{400, Obj{"error": "invalid_grant"}}
		}
		c := claims(p[1])
		if c["iss"] != "kestiro@lab.iam.gserviceaccount.com" || c["sub"] != "admin@lab.example" || strings.Contains(strings.ReplaceAll(c["scope"], ".readonly", ""), "readonly") || strings.Count(c["scope"], ".readonly") != strings.Count(c["scope"], " ")+1 {
			return Refusal{401, Obj{"error": "unauthorized_client", "error_description": "Client is unauthorized to retrieve access tokens using this method"}}
		}
		return Obj{"access_token": "ws-token", "expires_in": 3599}
	}
	return v, secret
}

// Okta is an Okta organization. Its token is okta-token.
func Okta(t T) *Vendor {
	user := func(id, first, last, mail, status string, seen time.Duration) Obj {
		return Obj{"id": id, "status": status, "created": "2023-02-01T00:00:00.000Z", "lastLogin": Ago(seen), "profile": Obj{"firstName": first, "lastName": last, "email": mail, "login": mail}}
	}
	event := func(at time.Duration, kind, id, mail, ip, city, country string, lat, lon float64, session, agent string, more Obj) Obj {
		e := Obj{"published": Ago(at), "eventType": kind, "displayMessage": kind, "actor": Obj{"id": id, "alternateId": mail, "type": "User"}, "outcome": Obj{"result": "SUCCESS"}, "authenticationContext": Obj{"externalSessionId": session},
			"client": Obj{"ipAddress": ip, "userAgent": Obj{"rawUserAgent": agent}, "geographicalContext": Obj{"city": city, "country": country, "geolocation": Obj{"lat": lat, "lon": lon}}}}
		for k, v := range more {
			e[k] = v
		}
		return e
	}
	var log List
	for i := range 7 {
		log = append(log, event(6*time.Hour-time.Duration(i)*time.Minute, "system.push.send_factor_verify_push", "00u2", "ben@lab.example", "198.51.100.4", "Minsk", "Belarus", 53.9, 27.6, "x1", "python-requests/2", nil))
	}
	log = append(log,
		event(5*time.Hour, "user.session.start", "00u1", "ada@lab.example", "203.0.113.4", "Paris", "France", 48.8, 2.3, "s1", "Mozilla/5.0 (Macintosh)", nil),
		event(4*time.Hour, "user.session.access_admin_app", "00u1", "ada@lab.example", "198.51.100.14", "Bogota", "Colombia", 4.7, -74, "s1", "Mozilla/5.0 (X11; Linux)", nil),
		event(3*time.Hour, "user.account.privilege.grant", "00u1", "ada@lab.example", "198.51.100.14", "", "", 0, 0, "s1", "x", Obj{"target": List{Obj{"type": "User", "id": "00u2", "alternateId": "ben@lab.example"}}, "debugContext": Obj{"debugData": Obj{"privilegeGranted": "Super administrator"}}}))
	return New(t, "SSWS okta-token", map[string]any{
		"/api/v1/org":   Obj{"companyName": "Lab Company"},
		"/api/v1/users": List{user("00u1", "Ada", "Admin", "ada@lab.example", "ACTIVE", day), user("00u2", "Ben", "Buyer", "ben@lab.example", "ACTIVE", day), user("00u4", "Ute", "Idle", "ute@lab.example", "ACTIVE", 300*day)},
		`GET /api/v1/users?limit=200&filter=status eq "DEPROVISIONED"`: List{user("00u3", "Greta", "Gone", "greta.gone@lab.example", "DEPROVISIONED", 90*day)},
		"/api/v1/iam/assignees/users":                                  Obj{"value": List{Obj{"id": "00u1"}, Obj{"id": "00u4"}}},
		"/api/v1/users/00u1/roles":                                     List{Obj{"type": "SUPER_ADMIN", "label": "Super Organization Administrator", "status": "ACTIVE"}},
		"/api/v1/users/00u4/roles":                                     List{Obj{"type": "APP_ADMIN", "label": "Application Administrator", "status": "ACTIVE"}},
		"/api/v1/users/00u1/factors":                                   List{Obj{"factorType": "webauthn", "status": "ACTIVE"}},
		"/api/v1/users/00u4/factors":                                   List{},
		"/api/v1/users/00u2/factors":                                   List{Obj{"factorType": "push", "status": "ACTIVE"}},
		"/api/v1/api-tokens":                                           List{Obj{"name": "old import", "userId": "00u4", "created": "2023-03-01T00:00:00Z", "lastUpdated": "2023-04-01T00:00:00Z"}},
		"/api/v1/apps":                                                 List{Obj{"id": "0oa1", "name": "oidc_client", "label": "HR Suite", "signOnMode": "OPENID_CONNECT", "created": "2024-01-01T00:00:00Z"}, Obj{"id": "0oa2", "name": "slack", "label": "Slack", "signOnMode": "SAML_2_0"}},
		"/api/v1/apps/0oa1/grants":                                     List{Obj{"scopeId": "okta.users.manage", "status": "ACTIVE"}},
		"/api/v1/logs":                                                 log,
	})
}

// GitHub is a GitHub organization. Its token is gh-token.
func GitHub(t T) *Vendor {
	org := "/orgs/lab-org"
	who := func(l ...string) List {
		var out List
		for _, x := range l {
			out = append(out, Obj{"login": x})
		}
		return out
	}
	return New(t, "Bearer gh-token", map[string]any{
		org:              Obj{"login": "lab-org", "name": "Lab Company", "two_factor_requirement_enabled": false, "default_repository_permission": "write"},
		org + "/repos":   List{Obj{"full_name": "lab-org/shop", "private": true, "topics": List{"critical"}}, Obj{"full_name": "lab-org/site", "private": false, "visibility": "public"}},
		org + "/members": who("ada", "ben", "greta.gone"),
		"GET " + org + "/members?role=admin&per_page=100":                        who("ada", "ben"),
		"GET " + org + "/members?filter=2fa_disabled&per_page=100":               who("ben"),
		"GET " + org + "/members?filter=2fa_insecure&per_page=100":               who("greta.gone"),
		org + "/outside_collaborators":                                           who("freelancer"),
		"GET " + org + "/outside_collaborators?filter=2fa_disabled&per_page=100": who(),
		"/repos/lab-org/shop/collaborators":                                      List{Obj{"login": "freelancer", "permissions": Obj{"admin": true, "push": true}}},
		"/repos/lab-org/site/collaborators":                                      List{},
		org + "/installations":                                                   Obj{"total_count": 1, "installations": List{Obj{"id": 5, "app_slug": "code-robot", "created_at": "2024-05-01T00:00:00Z", "repository_selection": "all", "permissions": Obj{"contents": "write", "metadata": "read", "administration": "write"}}}},
		"/apps/code-robot":                                                       Obj{"name": "Code Robot", "owner": Obj{"login": "robot-inc"}, "external_url": "https://coderobot.example"},
		org + "/hooks":                                                           List{Obj{"id": 9, "active": true, "created_at": "2024-01-01T00:00:00Z", "events": List{"push"}, "config": Obj{"url": "http://ci.old-vendor.example/hook"}}},
		org + "/personal-access-tokens":                                          List{Obj{"token_name": "laptop", "owner": Obj{"login": "ada"}, "access_granted_at": "2024-01-01T00:00:00Z", "token_expired": false}},
		org + "/credential-authorizations":                                       Refusal{404, Obj{"message": "Not Found"}},
		org + "/audit-log":                                                       Refusal{404, Obj{"message": "Not Found"}},
		"/search/commits":                                                        Obj{"items": List{}},
		"/search/issues":                                                         Obj{"items": List{}},
		"GET /search/commits?q=org:lab-org author:ada&sort=author-date&order=desc&per_page=1": Obj{"items": List{Obj{"commit": Obj{"author": Obj{"date": Ago(2 * day)}}}}},
	})
}

// Project is the id of the Google Cloud project.
const Project = "lab-shop"

// GoogleCloud is a Google Cloud project, with the key file of its service account.
func GoogleCloud(t T) (*Vendor, string) {
	secret := GoogleKey(t, "kestiro-read@lab-shop.iam.gserviceaccount.com")
	bind := func(role string, m ...string) Obj { return Obj{"role": role, "members": m} }
	p := "/v1/projects/" + Project
	sa := func(n string) string { return n + "@lab-shop.iam.gserviceaccount.com" }
	comp := "/compute/v1/projects/" + Project
	v := New(t, "Bearer gcp-token", map[string]any{
		p: Obj{"projectId": Project, "projectNumber": "4242", "name": "Shop", "labels": Obj{"kestiro-verify": "labtoken"}},
		"POST " + p + ":getIamPolicy": Obj{"bindings": List{
			bind("roles/owner", "user:olivia@lab.example"),
			bind("roles/editor", "serviceAccount:4242-compute@developer.gserviceaccount.com", "serviceAccount:"+sa("deployer")),
			bind("roles/storage.objectViewer", "user:peter@lab.example", "serviceAccount:reports@partner-tool.iam.gserviceaccount.com"),
			bind("roles/viewer", "user:consultant@other.example"),
			bind("projects/"+Project+"/roles/helper", "serviceAccount:"+sa("helper")),
		}},
		"POST " + p + ":getAncestry":             Obj{"ancestor": List{Obj{"resourceId": Obj{"type": "project", "id": Project}}, Obj{"resourceId": Obj{"type": "organization", "id": "77"}}}},
		"POST /v1/organizations/77:getIamPolicy": Obj{"bindings": List{bind("roles/resourcemanager.organizationAdmin", "user:olivia@lab.example")}},
		p + "/roles/helper":                      Obj{"includedPermissions": List{"iam.serviceAccounts.getAccessToken"}},
		p + "/locations/global/activityTypes/serviceAccountLastAuthentication/activities:query":    Obj{"activities": List{Obj{"fullResourceName": "//iam.googleapis.com/projects/lab-shop/serviceAccounts/" + sa("deployer"), "activity": Obj{"lastAuthenticatedTime": Ago(day)}}}},
		p + "/locations/global/activityTypes/serviceAccountKeyLastAuthentication/activities:query": Obj{"activities": List{Obj{"fullResourceName": "//iam.googleapis.com/projects/lab-shop/serviceAccounts/1/keys/k-used", "activity": Obj{"lastAuthenticatedTime": Ago(day)}}}},
		p + "/serviceAccounts": Obj{"accounts": List{Obj{"email": sa("deployer"), "uniqueId": "1"}, Obj{"email": sa("helper"), "uniqueId": "2"}, Obj{"email": "4242-compute@developer.gserviceaccount.com", "uniqueId": "3"}}},
		p + "/serviceAccounts/" + sa("deployer") + "/keys": Obj{"keys": List{
			Obj{"name": "projects/lab-shop/serviceAccounts/x/keys/k-used", "validAfterTime": "2024-01-01T00:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z", "keyAlgorithm": "KEY_ALG_RSA_2048"},
			Obj{"name": "projects/lab-shop/serviceAccounts/x/keys/k-idle", "validAfterTime": "2024-01-01T00:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z", "keyAlgorithm": "KEY_ALG_RSA_1024"}}},
		p + "/serviceAccounts/" + sa("helper") + "/keys":                                         Obj{},
		p + "/serviceAccounts/4242-compute@developer.gserviceaccount.com/keys":                   Obj{},
		"POST " + p + "/serviceAccounts/" + sa("deployer") + ":getIamPolicy":                     Obj{"bindings": List{bind("roles/iam.workloadIdentityUser", "allAuthenticatedUsers")}},
		"POST " + p + "/serviceAccounts/" + sa("helper") + ":getIamPolicy":                       Obj{},
		"POST " + p + "/serviceAccounts/4242-compute@developer.gserviceaccount.com:getIamPolicy": Obj{},
		"/storage/v1/b": Obj{"items": List{
			Obj{"name": "lab-orders", "location": "EU", "labels": Obj{"critical": "yes", "owner": "data-team"}, "iamConfiguration": Obj{"publicAccessPrevention": "enforced", "uniformBucketLevelAccess": Obj{"enabled": true}}},
			Obj{"name": "lab-brochures", "location": "EU", "iamConfiguration": Obj{"publicAccessPrevention": "inherited", "uniformBucketLevelAccess": Obj{"enabled": true}}},
			Obj{"name": "lab-blocked", "location": "EU", "iamConfiguration": Obj{"publicAccessPrevention": "enforced", "uniformBucketLevelAccess": Obj{"enabled": true}}}}},
		"/storage/v1/b/lab-orders/iam":    Obj{"bindings": List{bind("roles/storage.objectAdmin", "serviceAccount:"+sa("deployer"))}},
		"/storage/v1/b/lab-brochures/iam": Obj{"bindings": List{bind("roles/storage.objectViewer", "allUsers")}},
		"/storage/v1/b/lab-blocked/iam":   Obj{"bindings": List{bind("roles/storage.objectViewer", "allUsers")}},
		comp + "/global/firewalls": Obj{"items": List{
			Obj{"name": "allow-ssh", "direction": "INGRESS", "network": "https://www.googleapis.com/compute/v1/projects/lab-shop/global/networks/default", "sourceRanges": List{"0.0.0.0/0"}, "allowed": List{Obj{"IPProtocol": "tcp", "ports": List{"22"}}}},
			Obj{"name": "allow-office", "direction": "INGRESS", "network": "global/networks/default", "sourceRanges": List{"203.0.113.0/24"}, "allowed": List{Obj{"IPProtocol": "tcp", "ports": List{"3389"}}}},
			Obj{"name": "old-open", "direction": "INGRESS", "disabled": true, "network": "global/networks/default", "sourceRanges": List{"0.0.0.0/0"}, "allowed": List{Obj{"IPProtocol": "all"}}}}},
		comp: Obj{"commonInstanceMetadata": Obj{"items": List{}}},
		comp + "/aggregated/instances": Obj{"items": Obj{"zones/europe-west3-a": Obj{"instances": List{
			Obj{"name": "shop-1", "zone": "https://www.googleapis.com/compute/v1/projects/lab-shop/zones/europe-west3-a", "serviceAccounts": List{Obj{"email": "4242-compute@developer.gserviceaccount.com", "scopes": List{"https://www.googleapis.com/auth/cloud-platform"}}},
				"networkInterfaces": List{Obj{"network": "x/global/networks/default", "accessConfigs": List{Obj{"natIP": "203.0.114.80"}}}}}}}, "zones/us-east1-b": Obj{"warning": Obj{"code": "NO_RESULTS_ON_PAGE"}}}},
		comp + "/global/networks": Obj{"items": List{Obj{"name": "default", "networkFirewallPolicyEnforcementOrder": "AFTER_CLASSIC_FIREWALL"}}},
		// What Google puts into every organization: its policy leaves the decision to the network.
		comp + "/zones/europe-west3-a/instances/shop-1/getEffectiveFirewalls": Obj{"firewallPolicys": List{Obj{"type": "HIERARCHY", "name": "99001", "shortName": "company", "rules": List{
			Obj{"action": "goto_next", "direction": "INGRESS", "priority": 2147483645, "match": Obj{"srcIpRanges": List{"0.0.0.0/0", "::/0"}, "layer4Configs": List{Obj{"ipProtocol": "all"}}}}}}}},
		comp + "/zones/europe-west3-a/instances/shop-1": Obj{"name": "shop-1", "networkInterfaces": List{Obj{"accessConfigs": List{Obj{"natIP": "203.0.114.80"}}}}},
		comp + "/aggregated/subnetworks":                Obj{"items": Obj{"regions/europe-west3": Obj{"subnetworks": List{Obj{"name": "default", "region": "x/regions/europe-west3", "purpose": "PRIVATE"}}}}},
		p + "/instances": Obj{"items": List{Obj{"name": "orders-db", "region": "europe-west3", "databaseVersion": "POSTGRES_16", "ipAddresses": List{Obj{"type": "PRIMARY", "ipAddress": "203.0.113.81"}},
			"settings": Obj{"backupConfiguration": Obj{"enabled": false}, "ipConfiguration": Obj{"ipv4Enabled": true, "sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED", "authorizedNetworks": List{Obj{"value": "0.0.0.0/0"}}}}}}},
		p + "/locations/-/clusters": Obj{"clusters": List{Obj{"name": "shop", "location": "europe-west3", "currentMasterVersion": "1.31", "loggingService": "logging.googleapis.com/kubernetes", "databaseEncryption": Obj{"state": "DECRYPTED"}, "legacyAbac": Obj{"enabled": true}, "nodeConfig": Obj{"serviceAccount": "default"}}}},
		p + "/secrets":              Refusal{403, Obj{"error": Obj{"code": 403, "status": "PERMISSION_DENIED", "message": "Secret Manager API has not been used in project 4242 before or it is disabled."}}},
		"POST /v2/entries:list":     Obj{},
	})
	v.Login = func(r *http.Request, body []byte) any {
		if r.URL.Path != "/token" {
			return nil
		}
		f, _ := url.ParseQuery(string(body))
		s := strings.Split(f.Get("assertion"), ".")
		if len(s) != 3 {
			return Refusal{400, Obj{"error": "invalid_grant"}}
		}
		// Google takes its read-only scope for projects, storage and logs only.
		// Service accounts, networks, servers, databases, clusters and secrets
		// refuse it, whatever role the account has.
		if claims(s[1])["scope"] != "https://www.googleapis.com/auth/cloud-platform" {
			return Obj{"access_token": "too-narrow", "expires_in": 3600}
		}
		return Obj{"access_token": "gcp-token", "expires_in": 3600}
	}
	return v, secret
}

// Subscription is the id of the Azure subscription.
const Subscription = "aaaaaaaa-0000-0000-0000-000000000001"

// Azure is an Azure subscription. Its sign-in is client / app-secret.
func Azure(t T) *Vendor {
	sub := "/subscriptions/" + Subscription
	rg := sub + "/resourceGroups/shop/providers/"
	role := func(id string) string { return sub + "/providers/Microsoft.Authorization/roleDefinitions/" + id }
	assign := func(role, who, kind, scope string) Obj {
		return Obj{"properties": Obj{"roleDefinitionId": role, "principalId": who, "principalType": kind, "scope": scope}}
	}
	rule := func(name string, prio int, access, from string, ports ...string) Obj {
		return Obj{"name": name, "properties": Obj{"direction": "Inbound", "protocol": "Tcp", "priority": prio, "access": access, "sourceAddressPrefix": from, "destinationPortRanges": ports}}
	}
	v := New(t, "Bearer azure-token", map[string]any{
		sub: Obj{"subscriptionId": Subscription, "displayName": "Shop", "tenantId": Directory, "tags": Obj{"kestiro-verify": "LABTOKEN"}},
		sub + "/providers/Microsoft.Storage/storageAccounts": Obj{"value": List{
			Obj{"id": rg + "Microsoft.Storage/storageAccounts/labfiles", "name": "labfiles", "location": "westeurope", "tags": Obj{"owner": "web-team"}, "properties": Obj{"allowBlobPublicAccess": true, "supportsHttpsTrafficOnly": false, "minimumTlsVersion": "TLS1_0", "allowSharedKeyAccess": true, "keyCreationTime": Obj{"key1": "2024-01-01T00:00:00Z"}, "primaryEndpoints": Obj{"blob": "https://labfiles.blob.core.windows.net/"}, "networkAcls": Obj{"defaultAction": "Allow"}}},
			Obj{"id": rg + "Microsoft.Storage/storageAccounts/labsafe", "name": "labsafe", "location": "westeurope", "tags": Obj{"critical": "yes"}, "properties": Obj{"allowBlobPublicAccess": false, "supportsHttpsTrafficOnly": true, "minimumTlsVersion": "TLS1_2", "allowSharedKeyAccess": false, "publicNetworkAccess": "Disabled"}}}},
		rg + "Microsoft.Storage/storageAccounts/labfiles/blobServices/default/containers": Obj{"value": List{Obj{"id": rg + "Microsoft.Storage/storageAccounts/labfiles/blobServices/default/containers/images", "name": "images", "properties": Obj{"publicAccess": "Container"}}}},
		rg + "Microsoft.Storage/storageAccounts/labsafe/blobServices/default/containers":  Obj{"value": List{Obj{"id": rg + "Microsoft.Storage/storageAccounts/labsafe/blobServices/default/containers/orders", "name": "orders", "properties": Obj{"publicAccess": "Blob"}}}},
		sub + "/providers/Microsoft.Network/networkSecurityGroups": Obj{"value": List{
			Obj{"id": rg + "Microsoft.Network/networkSecurityGroups/shop-nsg", "name": "shop-nsg", "properties": Obj{"securityRules": List{rule("rdp", 200, "Allow", "*", "3389"), rule("no-ssh", 100, "Deny", "Internet", "22"), rule("ssh", 300, "Allow", "Internet", "22")}}}}},
		sub + "/providers/Microsoft.Network/publicIPAddresses": Obj{"value": List{
			Obj{"id": rg + "Microsoft.Network/publicIPAddresses/ip1", "sku": Obj{"name": "Standard"}, "properties": Obj{"ipAddress": "203.0.113.90"}},
			Obj{"id": rg + "Microsoft.Network/publicIPAddresses/ip2", "sku": Obj{"name": "Standard"}, "properties": Obj{"ipAddress": "203.0.113.91"}},
			Obj{"id": rg + "Microsoft.Network/publicIPAddresses/ip3", "sku": Obj{"name": "Basic"}, "properties": Obj{"ipAddress": "203.0.113.92"}}}},
		sub + "/providers/Microsoft.Network/virtualNetworks": Obj{"value": List{}},
		sub + "/providers/Microsoft.Network/networkInterfaces": Obj{"value": List{
			Obj{"id": rg + "Microsoft.Network/networkInterfaces/nic1", "properties": Obj{"networkSecurityGroup": Obj{"id": rg + "Microsoft.Network/networkSecurityGroups/SHOP-NSG"}, "ipConfigurations": List{Obj{"properties": Obj{"publicIPAddress": Obj{"id": rg + "Microsoft.Network/publicIPAddresses/ip1"}}}}}},
			Obj{"id": rg + "Microsoft.Network/networkInterfaces/nic2", "properties": Obj{"ipConfigurations": List{Obj{"properties": Obj{"publicIPAddress": Obj{"id": rg + "Microsoft.Network/publicIPAddresses/ip2"}}}}}},
			Obj{"id": rg + "Microsoft.Network/networkInterfaces/nic3", "properties": Obj{"ipConfigurations": List{Obj{"properties": Obj{"publicIPAddress": Obj{"id": rg + "Microsoft.Network/publicIPAddresses/ip3"}}}}}}}},
		sub + "/providers/Microsoft.Compute/virtualMachines":         Obj{"value": List{Obj{"id": rg + "Microsoft.Compute/virtualMachines/shop-vm", "name": "shop-vm", "location": "westeurope", "identity": Obj{"principalId": "mi-shop"}, "properties": Obj{"networkProfile": Obj{"networkInterfaces": List{Obj{"id": rg + "Microsoft.Network/networkInterfaces/nic1"}}}}}}},
		sub + "/providers/Microsoft.Compute/disks":                   Obj{"value": List{}},
		sub + "/providers/Microsoft.Sql/servers":                     Obj{"value": List{Obj{"id": rg + "Microsoft.Sql/servers/lab-sql", "name": "lab-sql", "location": "westeurope", "properties": Obj{"fullyQualifiedDomainName": "lab-sql.database.windows.net", "publicNetworkAccess": "Enabled", "minimalTlsVersion": "1.0"}}}},
		rg + "Microsoft.Sql/servers/lab-sql/firewallRules":           Obj{"value": List{Obj{"properties": Obj{"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}}}},
		sub + "/providers/Microsoft.DBforPostgreSQL/flexibleServers": Obj{"value": List{}},
		sub + "/providers/Microsoft.DBforMySQL/flexibleServers":      Obj{"value": List{}},
		sub + "/providers/Microsoft.KeyVault/vaults":                 Obj{"value": List{Obj{"id": rg + "Microsoft.KeyVault/vaults/lab-vault", "name": "lab-vault", "location": "westeurope", "properties": Obj{"vaultUri": "https://lab-vault.vault.azure.net/", "publicNetworkAccess": "Enabled", "enableRbacAuthorization": true}}}},
		rg + "Microsoft.KeyVault/vaults/lab-vault/keys": Obj{"value": List{
			Obj{"id": rg + "Microsoft.KeyVault/vaults/lab-vault/keys/orders", "name": "orders", "properties": Obj{"attributes": Obj{"enabled": true}}},
			Obj{"id": rg + "Microsoft.KeyVault/vaults/lab-vault/keys/invoices", "name": "invoices", "properties": Obj{"attributes": Obj{"enabled": true}}}}},
		// The list has only names; size and replacement rule come with each key.
		rg + "Microsoft.KeyVault/vaults/lab-vault/keys/orders":        Obj{"id": rg + "Microsoft.KeyVault/vaults/lab-vault/keys/orders", "name": "orders", "properties": Obj{"attributes": Obj{"enabled": true}, "kty": "RSA", "keySize": 1024, "rotationPolicy": Obj{"lifetimeActions": List{Obj{"trigger": Obj{"timeBeforeExpiry": "P30D"}, "action": Obj{"type": "notify"}}}}}},
		rg + "Microsoft.KeyVault/vaults/lab-vault/keys/invoices":      Obj{"id": rg + "Microsoft.KeyVault/vaults/lab-vault/keys/invoices", "name": "invoices", "properties": Obj{"attributes": Obj{"enabled": true}, "kty": "RSA", "keySize": 4096, "rotationPolicy": Obj{"lifetimeActions": List{Obj{"trigger": Obj{"timeAfterCreate": "P90D"}, "action": Obj{"type": "rotate"}}}}}},
		sub + "/providers/Microsoft.ContainerService/managedClusters": Obj{"value": List{Obj{"id": rg + "Microsoft.ContainerService/managedClusters/shop", "name": "shop", "location": "westeurope", "properties": Obj{"kubernetesVersion": "1.31", "fqdn": "shop.hcp.example", "enableRBAC": true}}}},
		sub + "/providers/Microsoft.Insights/diagnosticSettings":      Obj{"value": List{}},
		sub + "/providers/Microsoft.Authorization/roleDefinitions": Obj{"value": List{
			Obj{"id": role("owner"), "properties": Obj{"roleName": "Owner", "permissions": List{Obj{"actions": List{"*"}}}}},
			Obj{"id": role("contrib"), "properties": Obj{"roleName": "Contributor", "permissions": List{Obj{"actions": List{"*"}, "notActions": List{"Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write"}}}}},
			Obj{"id": role("blob"), "properties": Obj{"roleName": "Storage Blob Data Reader", "permissions": List{Obj{"actions": List{"Microsoft.Storage/storageAccounts/blobServices/containers/read"}, "dataActions": List{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"}}}}}}},
		sub + "/providers/Microsoft.Authorization/roleAssignments": Obj{"value": List{
			assign(role("owner"), "u-olivia", "User", sub), assign(role("contrib"), "mi-shop", "ServicePrincipal", sub), assign(role("blob"), "u-nina", "User", rg+"Microsoft.Storage/storageAccounts/labsafe")}},
		sub + "/providers/Microsoft.Insights/eventtypes/management/values": Obj{"value": List{}},
	})
	v.Login = func(r *http.Request, body []byte) any {
		f, _ := url.ParseQuery(string(body))
		if r.Method != http.MethodPost || r.URL.Path != "/"+Directory+"/oauth2/v2.0/token" {
			return nil
		}
		if f.Get("client_secret") != "app-secret" || f.Get("scope") != "https://management.azure.com/.default" {
			return Refusal{401, Obj{"error": "invalid_client"}}
		}
		return Obj{"expires_in": 3599, "access_token": "azure-token"}
	}
	return v
}

// claims are the text values of a signed sign-in request.
func claims(segment string) map[string]string {
	b, _ := base64.RawURLEncoding.DecodeString(segment)
	var v map[string]any
	_ = json.Unmarshal(b, &v)
	out := map[string]string{}
	for k, x := range v {
		if s, ok := x.(string); ok {
			out[k] = s
		}
	}
	return out
}
