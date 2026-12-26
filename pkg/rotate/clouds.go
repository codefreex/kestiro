// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Google Cloud

// GCP rotates service account keys. The credential value is the whole key
// file: it makes a new key for the same service account through the IAM API
// and deletes the old one once the replacement is in use.
type GCP struct {
	opts        Options
	replacement *Credential
}

type gcpKey struct {
	Type      string `json:"type"`
	Project   string `json:"project_id"`
	KeyID     string `json:"private_key_id"`
	Key       string `json:"private_key"`
	Email     string `json:"client_email"`
	TokenAddr string `json:"token_uri"`
}

func parseGCPKey(v string) (gcpKey, bool) {
	var k gcpKey
	if json.Unmarshal([]byte(v), &k) != nil || k.Type != "service_account" || k.Key == "" || k.Email == "" {
		return k, false
	}
	return k, true
}

func (g *GCP) Name() string                { return "gcp" }
func (g *GCP) Label() string               { return "Google Cloud" }
func (g *GCP) CanCreate() bool             { return true }
func (g *GCP) APIRevoke() bool             { return true }
func (g *GCP) UseReplacement(c Credential) { g.replacement = &c }
func (g *GCP) CreateHelp(Credential) string {
	return "Create a new key for the same service account in the Google Cloud console (IAM, Service accounts, Keys)"
}

func (g *GCP) RevokeHelp(old Credential) string {
	return "Delete the key " + old.Masked() + " of " + old.Owner + " in the Google Cloud console (IAM, Service accounts, Keys)."
}

// token signs in as the service account (RFC 7523). dead is true when Google
// no longer knows the key.
func (g *GCP) token(ctx context.Context, c Credential) (tok string, dead bool, detail string, err error) {
	k, ok := parseGCPKey(c.Value)
	if !ok {
		return "", false, "", fmt.Errorf("this is not a complete service account key file")
	}
	// The address in the key file is not used: the file may come from
	// anyone, and it must not decide where a signed statement is sent.
	aud := "https://oauth2.googleapis.com/token"
	block, _ := pem.Decode([]byte(k.Key))
	if block == nil {
		return "", false, "", fmt.Errorf("the private key in the file cannot be read")
	}
	parsed, perr := x509.ParsePKCS8PrivateKey(block.Bytes)
	if perr != nil {
		parsed, perr = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if perr != nil || !ok {
		return "", false, "", fmt.Errorf("the private key in the file cannot be read")
	}
	now := g.opts.now()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	in := enc(map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.KeyID}) + "." + enc(map[string]any{
		"iss": k.Email, "aud": aud, "scope": "https://www.googleapis.com/auth/cloud-platform", "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()})
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", false, "", fmt.Errorf("sign with the key: %w", err)
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {in + "." + base64.RawURLEncoding.EncodeToString(sig)}}
	code, b, err := httpJSON(ctx, g.opts.client(), http.MethodPost, base(g.opts.Endpoints.API["gcp-token"], "https://oauth2.googleapis.com")+"/token",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
	if err != nil {
		return "", false, "", err
	}
	var a struct {
		Token string `json:"access_token"`
		Error string `json:"error"`
		Desc  string `json:"error_description"`
	}
	_ = json.Unmarshal(b, &a)
	switch {
	case code == http.StatusOK && a.Token != "":
		return a.Token, false, "", nil
	case code == http.StatusBadRequest && a.Error == "invalid_grant" && !strings.Contains(a.Desc, "timeframe"), code == http.StatusUnauthorized:
		return "", true, clip(a.Desc, 120), nil
	}
	return "", false, "", fmt.Errorf("Google answered %d %s", code, clip(a.Error+" "+a.Desc, 160))
}

// Check signs in with the key.
func (g *GCP) Check(ctx context.Context, c Credential) (Status, error) {
	_, dead, detail, err := g.token(ctx, c)
	if err != nil {
		return Status{}, err
	}
	if dead {
		return Status{Detail: "Google rejected the key (" + orDash(detail) + ")", HTTPStatus: http.StatusBadRequest}, nil
	}
	k, _ := parseGCPKey(c.Value)
	return Status{Live: true, Account: k.Email, Detail: "Google accepted the key", HTTPStatus: http.StatusOK}, nil
}

func (g *GCP) iam(ctx context.Context, as Credential, method, path string, body []byte) (int, []byte, error) {
	tok, dead, _, err := g.token(ctx, as)
	if err != nil {
		return 0, nil, err
	}
	if dead {
		return 0, nil, fmt.Errorf("Google rejected the key")
	}
	return httpJSON(ctx, g.opts.client(), method, base(g.opts.Endpoints.API["gcp-iam"], "https://iam.googleapis.com")+path,
		map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, body)
}

func (g *GCP) Create(ctx context.Context, old Credential) (Credential, error) {
	k, _ := parseGCPKey(old.Value)
	code, b, err := g.iam(ctx, old, http.MethodPost, "/v1/projects/-/serviceAccounts/"+url.PathEscape(k.Email)+"/keys", []byte(`{}`))
	if err != nil {
		return Credential{}, err
	}
	if code == http.StatusForbidden {
		return Credential{}, fmt.Errorf("the service account %s may not make its own keys; create one in the Google Cloud console", k.Email)
	}
	var a struct {
		Data string `json:"privateKeyData"`
	}
	raw, derr := []byte(nil), error(nil)
	if json.Unmarshal(b, &a) == nil {
		raw, derr = base64.StdEncoding.DecodeString(a.Data)
	}
	nk, ok := parseGCPKey(string(raw))
	if code != http.StatusOK || derr != nil || !ok {
		return Credential{}, fmt.Errorf("Google refused to create a key (%d)", code)
	}
	return Credential{Provider: "gcp", Kind: old.Kind, ID: nk.KeyID, Owner: nk.Email, Value: strings.TrimSpace(string(raw))}, nil
}

func (g *GCP) remove(ctx context.Context, c, as Credential) error {
	k, _ := parseGCPKey(c.Value)
	code, _, err := g.iam(ctx, as, http.MethodDelete, "/v1/projects/-/serviceAccounts/"+url.PathEscape(k.Email)+"/keys/"+url.PathEscape(k.KeyID), nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusNotFound {
		return fmt.Errorf("Google refused to delete the key (%d)", code)
	}
	return nil
}

func (g *GCP) Revoke(ctx context.Context, old Credential) error {
	as := old
	if g.replacement != nil {
		as = *g.replacement
	}
	return g.remove(ctx, old, as)
}

func (g *GCP) Undo(ctx context.Context, created Credential) error {
	return g.remove(ctx, created, created)
}

func (g *GCP) reach(ctx context.Context, c Credential, r *Reach) error {
	r.Data = dataInfra
	tok, _, _, err := g.token(ctx, c)
	if err != nil {
		return err
	}
	h := map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}
	crm := base(g.opts.Endpoints.API["gcp-projects"], "https://cloudresourcemanager.googleapis.com")
	k, _ := parseGCPKey(c.Value)
	projects := []string{k.Project}
	code, b, err := httpJSON(ctx, g.opts.client(), http.MethodGet, crm+"/v1/projects?pageSize=100", h, nil)
	if err != nil {
		return err
	}
	if code == http.StatusOK {
		var l struct {
			Projects []struct {
				ID string `json:"projectId"`
			} `json:"projects"`
		}
		_ = json.Unmarshal(b, &l)
		for _, p := range l.Projects {
			if p.ID != k.Project {
				projects = append(projects, p.ID)
			}
		}
	} else {
		r.limit("Google did not list projects (%d); only the project of the key was looked at.", code)
	}
	// testIamPermissions answers which of these the caller holds.
	ask := []string{"resourcemanager.projects.setIamPolicy", "iam.serviceAccountKeys.create", "compute.instances.create", "compute.instances.list", "storage.objects.get", "storage.objects.create", "storage.buckets.list",
		"cloudsql.instances.connect", "cloudsql.instances.list", "bigquery.tables.getData", "bigquery.jobs.create", "secretmanager.versions.access", "container.clusters.get", "run.services.update", "cloudfunctions.functions.update", "firebase.projects.update", "aiplatform.endpoints.predict"}
	q, _ := json.Marshal(map[string][]string{"permissions": ask})
	for i, p := range projects {
		if i == 25 {
			r.limit("Only the first 25 projects were looked at.")
			break
		}
		if p == "" {
			continue
		}
		code, b, err := httpJSON(ctx, g.opts.client(), http.MethodPost, crm+"/v1/projects/"+url.PathEscape(p)+":testIamPermissions", h, q)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			r.limit("Google did not say what the key may do in project %s (%d).", clip(p, 60), code)
			continue
		}
		var a struct{ Permissions []string }
		_ = json.Unmarshal(b, &a)
		level := ""
		for _, perm := range a.Permissions {
			l := "write"
			switch {
			case perm == ask[0], perm == ask[1]:
				l = "admin"
			case strings.HasSuffix(perm, ".list"), strings.HasSuffix(perm, ".get"), strings.HasSuffix(perm, ".getData"), strings.HasSuffix(perm, ".access"), strings.HasSuffix(perm, ".connect"):
				l = "read"
			}
			if levelRank(l) > levelRank(level) {
				level = l
			}
			r.add(Access{Kind: "permission", Name: perm + " in " + p, Level: l, Private: true})
		}
		r.add(Access{Kind: "cloud project", Name: p, Level: level, Private: true})
	}
	r.Summary = "It acts as the service account " + k.Email
	return nil
}

// ---------------------------------------------------------------------------
// Azure

// Azure rotates the client secret of an app registration through Microsoft
// Graph. ID is the application (client) id, Owner the directory (tenant) id.
type Azure struct {
	opts        Options
	replacement *Credential
}

func (a *Azure) Name() string                { return "azure" }
func (a *Azure) Label() string               { return "Azure" }
func (a *Azure) CanCreate() bool             { return true }
func (a *Azure) APIRevoke() bool             { return true }
func (a *Azure) UseReplacement(c Credential) { a.replacement = &c }
func (a *Azure) CreateHelp(Credential) string {
	return "Create a new client secret for the same app registration in the Azure portal (App registrations, Certificates & secrets)"
}
func (a *Azure) RevokeHelp(old Credential) string {
	return "Delete the old client secret of the app " + old.ID + " in the Azure portal (App registrations, Certificates & secrets)."
}

func (a *Azure) login() string {
	return base(a.opts.Endpoints.API["azure-login"], "https://login.microsoftonline.com")
}
func (a *Azure) graph() string {
	return base(a.opts.Endpoints.API["azure-graph"], "https://graph.microsoft.com")
}

func (a *Azure) token(ctx context.Context, c Credential, scope string) (tok string, dead bool, detail string, err error) {
	if !guidRe.MatchString(c.ID) || c.Owner == "" || strings.ContainsAny(c.Owner, "/?#") {
		return "", false, "", fmt.Errorf("an Azure check needs the client id and the tenant id next to the secret")
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ID}, "client_secret": {c.Value}, "scope": {scope}}
	code, b, err := httpJSON(ctx, a.opts.client(), http.MethodPost, a.login()+"/"+url.PathEscape(c.Owner)+"/oauth2/v2.0/token",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
	if err != nil {
		return "", false, "", err
	}
	var r struct {
		Token string `json:"access_token"`
		Error string `json:"error"`
		Codes []int  `json:"error_codes"`
	}
	_ = json.Unmarshal(b, &r)
	if code == http.StatusOK && r.Token != "" {
		return r.Token, false, "", nil
	}
	for _, n := range r.Codes {
		switch n {
		case 7000215, 7000222: // wrong secret, secret has ended
			return "", true, fmt.Sprintf("AADSTS%d", n), nil
		case 700016, 90002: // no such app, no such directory
			return "", true, fmt.Sprintf("AADSTS%d, the app or its directory is gone", n), nil
		}
	}
	return "", false, "", fmt.Errorf("Azure answered %d %s %v", code, clip(r.Error, 60), r.Codes)
}

const (
	graphScope = "https://graph.microsoft.com/.default"
	armScope   = "https://management.azure.com/.default"
)

func (a *Azure) Check(ctx context.Context, c Credential) (Status, error) {
	_, dead, detail, err := a.token(ctx, c, graphScope)
	if err != nil {
		return Status{}, err
	}
	if dead {
		return Status{Detail: "Azure rejected the secret (" + detail + ")", HTTPStatus: http.StatusUnauthorized}, nil
	}
	return Status{Live: true, Account: "app " + c.ID, Detail: "Azure accepted the secret", HTTPStatus: http.StatusOK}, nil
}

func (a *Azure) call(ctx context.Context, as Credential, method, path string, body any) (int, []byte, error) {
	tok, dead, _, err := a.token(ctx, as, graphScope)
	if err != nil {
		return 0, nil, err
	}
	if dead {
		return 0, nil, fmt.Errorf("Azure rejected the secret")
	}
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	return httpJSON(ctx, a.opts.client(), method, a.graph()+path, map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, b)
}

func (a *Azure) app(c Credential) string { return "/v1.0/applications(appId='" + c.ID + "')" }

type azSecret struct {
	KeyID string `json:"keyId"`
	Hint  string `json:"hint"`
	Text  string `json:"secretText"`
}

func (a *Azure) Create(ctx context.Context, old Credential) (Credential, error) {
	code, b, err := a.call(ctx, old, http.MethodPost, a.app(old)+"/addPassword", map[string]any{"passwordCredential": map[string]string{"displayName": "Replaced by Kestiro"}})
	if err != nil {
		return Credential{}, err
	}
	if code == http.StatusForbidden {
		return Credential{}, fmt.Errorf("the app may not change its own secrets; create one in the Azure portal (App registrations, Certificates & secrets)")
	}
	var s azSecret
	if err := json.Unmarshal(b, &s); err != nil || code != http.StatusOK || s.Text == "" {
		return Credential{}, fmt.Errorf("Azure refused to create a secret (%d)", code)
	}
	return Credential{Provider: "azure", Kind: old.Kind, ID: old.ID, Owner: old.Owner, Value: s.Text}, nil
}

// remove deletes the secret of c, which Azure shows only by its first three
// characters. When two secrets start alike, a person has to choose.
func (a *Azure) remove(ctx context.Context, c, as Credential) error {
	code, b, err := a.call(ctx, as, http.MethodGet, a.app(c)+"?$select=id,passwordCredentials", nil)
	if err != nil {
		return err
	}
	var app struct {
		Secrets []azSecret `json:"passwordCredentials"`
	}
	if code != http.StatusOK || json.Unmarshal(b, &app) != nil {
		return ErrManualRevoke
	}
	id := ""
	for _, s := range app.Secrets {
		if s.Hint != "" && strings.HasPrefix(c.Value, s.Hint) {
			if id != "" {
				return ErrManualRevoke
			}
			id = s.KeyID
		}
	}
	if id == "" {
		return ErrManualRevoke
	}
	code, _, err = a.call(ctx, as, http.MethodPost, a.app(c)+"/removePassword", map[string]string{"keyId": id})
	if err != nil {
		return err
	}
	if code != http.StatusNoContent && code != http.StatusOK {
		return fmt.Errorf("Azure refused to delete the secret (%d)", code)
	}
	return nil
}

func (a *Azure) Revoke(ctx context.Context, old Credential) error {
	as := old
	if a.replacement != nil {
		as = *a.replacement
	}
	return a.remove(ctx, old, as)
}

func (a *Azure) Undo(ctx context.Context, created Credential) error {
	return a.remove(ctx, created, created)
}

// azureRoles are the ids of the built-in roles that matter most.
var azureRoles = map[string][2]string{
	"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": {"Owner", "admin"},
	"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": {"User Access Administrator", "admin"},
	"b24988ac-6180-42a0-ab88-20f7382dd24c": {"Contributor", "write"},
	"acdd72a7-3385-48ef-bd42-f606fba81ae7": {"Reader", "read"},
}

func (a *Azure) reach(ctx context.Context, c Credential, r *Reach) error {
	r.Data = dataInfra
	r.Summary = "It acts as the Azure app " + c.ID
	tok, dead, _, err := a.token(ctx, c, armScope)
	if err != nil || dead {
		r.limit("The app cannot sign in to Azure Resource Manager, so subscriptions were not listed.")
		return err
	}
	arm := base(a.opts.Endpoints.API["azure-arm"], "https://management.azure.com")
	h := map[string]string{"Authorization": "Bearer " + tok}
	code, b, err := httpJSON(ctx, a.opts.client(), http.MethodGet, arm+"/subscriptions?api-version=2020-01-01", h, nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		r.limit("Azure did not list subscriptions (%d).", code)
		return nil
	}
	var subs struct {
		Value []struct {
			ID   string `json:"subscriptionId"`
			Name string `json:"displayName"`
		} `json:"value"`
	}
	_ = json.Unmarshal(b, &subs)
	who := jwtClaim(tok, "oid")
	for _, s := range subs.Value {
		sub := Access{Kind: "cloud subscription", Name: s.Name, Private: true}
		if guidRe.MatchString(who) && guidRe.MatchString(s.ID) {
			code, b, err := httpJSON(ctx, a.opts.client(), http.MethodGet, arm+"/subscriptions/"+s.ID+"/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter="+url.QueryEscape("assignedTo('"+who+"')"), h, nil)
			if err != nil {
				return err
			}
			var ra struct {
				Value []struct {
					P struct {
						Role  string `json:"roleDefinitionId"`
						Scope string `json:"scope"`
					} `json:"properties"`
				} `json:"value"`
			}
			if code != http.StatusOK {
				r.limit("Azure did not list the roles in %s (%d).", clip(s.Name, 60), code)
			}
			_ = json.Unmarshal(b, &ra)
			for _, x := range ra.Value {
				role := azureRoles[x.P.Role[strings.LastIndexByte(x.P.Role, '/')+1:]]
				if role[0] == "" {
					role[0] = "another role"
				}
				r.add(Access{Kind: "role", Name: role[0] + " on " + strings.TrimPrefix(x.P.Scope, "/subscriptions/"+s.ID), Level: role[1], Private: true})
				if levelRank(role[1]) > levelRank(sub.Level) {
					sub.Level = role[1]
				}
			}
		}
		r.add(sub)
	}
	return nil
}

// jwtClaim reads one text out of a token this program just received.
func jwtClaim(tok, name string) string {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		return ""
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	s, _ := m[name].(string)
	return s
}

// ---------------------------------------------------------------------------
// Services whose API makes the replacement

// OpenAI makes a new key for the same project with an admin key: a service
// account key in the project (Admin API), then deletes the old key. Without
// an admin key a person does both.
type OpenAI struct{ Token }

func (o *OpenAI) CanCreate() bool { return o.admin() != nil && o.admin().Owner != "" }

func (o *OpenAI) project() string {
	return base(o.opts.Endpoints.API["openai"], "https://api.openai.com") + "/v1/organization/projects/" + url.PathEscape(o.admin().Owner)
}

func (o *OpenAI) ask(ctx context.Context, method, path string, body []byte) (int, any, error) {
	h := map[string]string{"Authorization": "Bearer " + o.admin().Value, "Content-Type": "application/json"}
	code, b, err := httpJSON(ctx, o.opts.client(), method, o.project()+path, h, body)
	var v any
	_ = json.Unmarshal(b, &v)
	return code, v, err
}

func (o *OpenAI) Create(ctx context.Context, old Credential) (Credential, error) {
	code, v, err := o.ask(ctx, http.MethodPost, "/service_accounts", []byte(`{"name":"Replaced by Kestiro"}`))
	if err != nil {
		return Credential{}, err
	}
	val := ""
	if s, ok := jsonAt(v, "api_key.value").(string); ok {
		val = s
	}
	if code != http.StatusOK && code != http.StatusCreated || val == "" {
		return Credential{}, fmt.Errorf("OpenAI refused to create a key (%d)", code)
	}
	return Credential{Provider: "openai", Kind: old.Kind, Value: val, Owner: jsonText(v, "id")}, nil
}

func (o *OpenAI) Undo(ctx context.Context, created Credential) error {
	code, _, err := o.ask(ctx, http.MethodDelete, "/service_accounts/"+url.PathEscape(created.Owner), nil)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("OpenAI answered %d", code)
	}
	return err
}

func (o *OpenAI) APIRevoke() bool { return o.CanCreate() }

func (o *OpenAI) Revoke(ctx context.Context, old Credential) error {
	if !o.CanCreate() {
		return ErrManualRevoke
	}
	after := ""
	for page := 0; page < 50; page++ {
		code, v, err := o.ask(ctx, http.MethodGet, "/api_keys?limit=100"+after, nil)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("OpenAI refused the admin key (%d)", code)
		}
		list, _ := jsonAt(v, "data").([]any)
		for _, k := range list {
			if !fitsStars(old.Value, jsonText(k, "redacted_value")) {
				continue
			}
			path := "/api_keys/" + url.PathEscape(jsonText(k, "id"))
			// The key of a service account goes with its account.
			if sa := jsonText(k, "owner.service_account.id"); sa != "" {
				path = "/service_accounts/" + url.PathEscape(sa)
			}
			code, _, err := o.ask(ctx, http.MethodDelete, path, nil)
			if err != nil {
				return err
			}
			if code != http.StatusOK {
				return fmt.Errorf("OpenAI answered %d", code)
			}
			return nil
		}
		more, _ := jsonAt(v, "has_more").(bool)
		last := jsonText(v, "last_id")
		if !more || last == "" {
			break
		}
		after = "&after=" + url.QueryEscape(last)
	}
	return ErrManualRevoke // the key belongs to another project
}

// fitsStars: "sk-proj-abc***********xyz" fits a key with that start and end.
func fitsStars(key, shown string) bool {
	i, j := strings.IndexAny(shown, "*."), strings.LastIndexAny(shown, "*.")
	return i >= 3 && len(shown)-j-1 >= 3 && len(key) > i+len(shown)-j-1 && strings.HasPrefix(key, shown[:i]) && strings.HasSuffix(key, shown[j+1:])
}

// SendGrid makes a new key with the same permissions, when the old key may
// manage keys, and then deletes the old one. The middle part of a SendGrid
// key is its id.
type SendGrid struct {
	Token
	canMake     bool
	replacement *Credential
}

func (s *SendGrid) CanCreate() bool             { return s.canMake }
func (s *SendGrid) APIRevoke() bool             { return s.canMake }
func (s *SendGrid) UseReplacement(c Credential) { s.replacement = &c }

// Prepare finds out whether the key may make keys; it changes nothing.
func (s *SendGrid) Prepare(ctx context.Context, old Credential) error {
	_, v, _, err := s.who(ctx, old)
	if err != nil {
		return err
	}
	have := 0
	for _, sc := range jsonTexts(v, "scopes") {
		if sc == "api_keys.create" || sc == "api_keys.delete" {
			have++
		}
	}
	s.canMake = have == 2
	return nil
}

func (s *SendGrid) Create(ctx context.Context, old Credential) (Credential, error) {
	_, v, _, err := s.who(ctx, old)
	if err != nil {
		return Credential{}, err
	}
	body, _ := json.Marshal(map[string]any{"name": "Replaced by Kestiro", "scopes": jsonTexts(v, "scopes")})
	code, b, err := httpJSON(ctx, s.opts.client(), http.MethodPost, s.base(old)+"/v3/api_keys", withJSON(s.api.header(old.Value)), body)
	if err != nil {
		return Credential{}, err
	}
	var a struct {
		Key string `json:"api_key"`
		ID  string `json:"api_key_id"`
	}
	if json.Unmarshal(b, &a) != nil || code != http.StatusCreated && code != http.StatusOK || a.Key == "" {
		return Credential{}, fmt.Errorf("SendGrid refused to create a key (%d)", code)
	}
	return Credential{Provider: "sendgrid", Kind: old.Kind, Value: a.Key}, nil
}

func (s *SendGrid) remove(ctx context.Context, c, as Credential) error {
	p := strings.Split(c.Value, ".")
	if len(p) != 3 {
		return ErrManualRevoke
	}
	code, _, err := httpJSON(ctx, s.opts.client(), http.MethodDelete, s.base(c)+"/v3/api_keys/"+url.PathEscape(p[1]), s.api.header(as.Value), nil)
	if err != nil {
		return err
	}
	if code != http.StatusNoContent && code != http.StatusNotFound {
		return fmt.Errorf("SendGrid answered %d", code)
	}
	return nil
}

func (s *SendGrid) Revoke(ctx context.Context, old Credential) error {
	if s.replacement == nil || !s.canMake {
		return ErrManualRevoke
	}
	return s.remove(ctx, old, *s.replacement)
}

func (s *SendGrid) Undo(ctx context.Context, created Credential) error {
	return s.remove(ctx, created, created)
}

func withJSON(h map[string]string) map[string]string {
	h["Content-Type"] = "application/json"
	return h
}

// Twilio rotates the auth token of an account the way Twilio means it: a
// second token is made and both work; promoting the second ends the first.
// ID is the account SID.
type Twilio struct {
	opts        Options
	replacement *Credential
}

func (t *Twilio) Name() string                { return "twilio" }
func (t *Twilio) Label() string               { return "Twilio" }
func (t *Twilio) CanCreate() bool             { return true }
func (t *Twilio) APIRevoke() bool             { return true }
func (t *Twilio) UseReplacement(c Credential) { t.replacement = &c }
func (t *Twilio) CreateHelp(Credential) string {
	return "Create a secondary auth token in the Twilio console (Account, API keys & tokens)"
}
func (t *Twilio) RevokeHelp(Credential) string {
	return "Promote the secondary auth token in the Twilio console (Account, API keys & tokens); that ends the old one."
}

func (t *Twilio) ask(ctx context.Context, as Credential, method, where, path string) (int, []byte, error) {
	def := "https://api.twilio.com"
	if where == "twilio-accounts" {
		def = "https://accounts.twilio.com"
	}
	h := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(as.ID+":"+as.Value))}
	return httpJSON(ctx, t.opts.client(), method, base(t.opts.Endpoints.API[where], def)+path, h, nil)
}

func (t *Twilio) Check(ctx context.Context, c Credential) (Status, error) {
	if !twilioSID.MatchString(c.ID) {
		return Status{}, fmt.Errorf("a Twilio check needs the account SID next to the auth token")
	}
	code, b, err := t.ask(ctx, c, http.MethodGet, "twilio", "/2010-04-01/Accounts/"+c.ID+".json")
	if err != nil {
		return Status{}, err
	}
	switch code {
	case http.StatusOK:
		var v any
		_ = json.Unmarshal(b, &v)
		return Status{Live: true, Account: jsonText(v, "friendly_name"), Detail: "Twilio accepted the token", HTTPStatus: code}, nil
	case http.StatusUnauthorized:
		return Status{Detail: "Twilio rejected the token (401)", HTTPStatus: code}, nil
	}
	return Status{}, fmt.Errorf("Twilio answered %d", code)
}

func (t *Twilio) Create(ctx context.Context, old Credential) (Credential, error) {
	code, b, err := t.ask(ctx, old, http.MethodPost, "twilio-accounts", "/v1/AuthTokens/Secondary")
	if err != nil {
		return Credential{}, err
	}
	var a struct {
		Token string `json:"secondary_auth_token"`
	}
	if json.Unmarshal(b, &a) != nil || code != http.StatusCreated && code != http.StatusOK || a.Token == "" {
		return Credential{}, fmt.Errorf("Twilio refused to create a second token (%d); there may already be one", code)
	}
	return Credential{Provider: "twilio", Kind: old.Kind, ID: old.ID, Value: a.Token}, nil
}

func (t *Twilio) Revoke(ctx context.Context, old Credential) error {
	as := old
	if t.replacement != nil {
		as = *t.replacement
	}
	code, _, err := t.ask(ctx, as, http.MethodPost, "twilio-accounts", "/v1/AuthTokens/Promote")
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("Twilio answered %d", code)
	}
	return err
}

func (t *Twilio) Undo(ctx context.Context, created Credential) error {
	code, _, err := t.ask(ctx, created, http.MethodDelete, "twilio-accounts", "/v1/AuthTokens/Secondary")
	if err == nil && code != http.StatusNoContent {
		err = fmt.Errorf("Twilio answered %d", code)
	}
	return err
}

func (t *Twilio) reach(ctx context.Context, c Credential, r *Reach) error {
	r.Data, r.Level = dataMail, "admin"
	r.Summary = "It sends messages and makes calls on the account's bill, and reads the log of both"
	code, b, err := t.ask(ctx, c, http.MethodGet, "twilio", "/2010-04-01/Accounts/"+c.ID+"/IncomingPhoneNumbers.json?PageSize=100")
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		r.limit("Twilio did not list phone numbers (%d).", code)
		return nil
	}
	var v any
	_ = json.Unmarshal(b, &v)
	listCall{items: "incoming_phone_numbers", name: "friendly_name", kind: "phone number"}.each(v, func(n, _ string) {
		r.add(Access{Kind: "phone number", Name: n, Level: "write", Private: true})
	})
	return nil
}
