// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// lab is a stand-in for the services, answering the way their published API
// descriptions say. Every request is recorded.
type lab struct {
	*httptest.Server
	calls []string
	dead  map[string]bool
	extra func(w http.ResponseWriter, r *http.Request, body string) bool
}

func newLab(t *testing.T, extra func(w http.ResponseWriter, r *http.Request, body string) bool) *lab {
	l := &lab{dead: map[string]bool{}, extra: extra}
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		l.calls = append(l.calls, r.Method+" "+r.URL.Path)
		if strings.Contains(r.URL.String(), "SECRET") {
			t.Errorf("a credential is in the address %s", r.URL.Path)
		}
		if l.extra != nil && l.extra(w, r, string(b)) {
			return
		}
		http.Error(w, `{}`, http.StatusNotFound)
	}))
	t.Cleanup(l.Close)
	return l
}

func reply(w http.ResponseWriter, v any) bool {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
	return true
}

type obj = map[string]any

// TestREQ_DET035_ReachOfKeys maps seeded keys to what they open, using
// only requests that read.
func TestREQ_DET035_ReachOfKeys(t *testing.T) {
	ctx := context.Background()
	t.Run("github", func(t *testing.T) {
		l := newLab(t, func(w http.ResponseWriter, r *http.Request, _ string) bool {
			if r.Header.Get("Authorization") != "Bearer ghp_SECRETa" {
				w.WriteHeader(401)
				return true
			}
			switch r.URL.Path {
			case "/user":
				w.Header().Set("X-OAuth-Scopes", "repo, admin:org")
				return reply(w, obj{"login": "ada"})
			case "/user/repos":
				return reply(w, []obj{{"full_name": "acme/site", "private": false, "permissions": obj{"admin": false, "push": false, "pull": true}},
					{"full_name": "acme/billing", "private": true, "permissions": obj{"admin": true, "push": true, "pull": true}}})
			case "/user/orgs":
				return reply(w, []obj{{"login": "acme"}})
			}
			return false
		})
		o := Options{Endpoints: Endpoints{GitHub: l.URL}}
		r, err := FindReach(ctx, Credential{Provider: "github", Kind: "token", Value: "ghp_SECRETa"}, o)
		if err != nil || !r.Live || r.Account != "ada" || r.Level != "admin" || r.Data != dataCode {
			t.Fatalf("reach = %+v %v", r, err)
		}
		want := map[string]string{"acme/billing": "admin", "acme/site": "read", "repo": "write", "admin:org": "admin", "acme": ""}
		for _, a := range r.Access {
			if lv, ok := want[a.Name]; !ok || lv != a.Level {
				t.Errorf("access %+v", a)
			}
			delete(want, a.Name)
		}
		if len(want) > 0 || !strings.Contains(r.Summary, "2 repositories") {
			t.Fatalf("missing %v, summary %q", want, r.Summary)
		}
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "SECRET") {
			t.Fatal("the key is in the result")
		}
		dead, err := FindReach(ctx, Credential{Provider: "github", Value: "ghp_SECRETb"}, o)
		if err != nil || dead.Live || len(dead.Access) != 0 || len(dead.Calls) != 1 {
			t.Fatalf("dead = %+v %v", dead, err)
		}
	})
	t.Run("aws", func(t *testing.T) {
		l := newLab(t, func(w http.ResponseWriter, r *http.Request, body string) bool {
			v, _ := url.ParseQuery(body)
			switch v.Get("Action") {
			case "GetCallerIdentity":
				fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/deploy</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
			case "ListAttachedUserPolicies":
				fmt.Fprint(w, `<R><ListAttachedUserPoliciesResult><AttachedPolicies><member><PolicyName>AmazonS3FullAccess</PolicyName></member></AttachedPolicies></ListAttachedUserPoliciesResult></R>`)
			case "GetUserPolicy":
				fmt.Fprint(w, `<R><GetUserPolicyResult><PolicyDocument>`+url.QueryEscape(`{"Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"*"},{"Effect":"Deny","Action":"*","Resource":"*"}]}`)+`</PolicyDocument></GetUserPolicyResult></R>`)
			case "ListUserPolicies":
				fmt.Fprint(w, `<R><ListUserPoliciesResult><PolicyNames><member>deploy-inline</member></PolicyNames></ListUserPoliciesResult></R>`)
			case "ListGroupsForUser":
				fmt.Fprint(w, `<R><ListGroupsForUserResult><Groups><member><GroupName>ops</GroupName></member></Groups></ListGroupsForUserResult></R>`)
			case "ListAttachedGroupPolicies":
				fmt.Fprint(w, `<R><ListAttachedGroupPoliciesResult><AttachedPolicies><member><PolicyName>AdministratorAccess</PolicyName></member></AttachedPolicies></ListAttachedGroupPoliciesResult></R>`)
			default:
				w.WriteHeader(403)
				fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`)
			}
			return true
		})
		r, err := FindReach(ctx, Credential{Provider: "aws", ID: "AKIAIOSFODNN7EXAMPLE", Value: "SECRETaws"}, Options{Endpoints: Endpoints{AWSIAM: l.URL, AWSSTS: l.URL}})
		if err != nil || r.Level != "admin" || len(r.Access) != 3 || r.Access[0].Name != "AdministratorAccess (group ops)" || len(r.Limits) != 1 {
			t.Fatalf("reach = %+v %v", r, err)
		}
	})
	t.Run("stripe restricted key", func(t *testing.T) {
		l := newLab(t, func(w http.ResponseWriter, r *http.Request, _ string) bool {
			if r.URL.Path == "/v1/charges" || r.URL.Path == "/v1/balance" {
				return reply(w, obj{"data": []obj{{"email": "customer@example.org"}}})
			}
			w.WriteHeader(403)
			return true
		})
		r, err := FindReach(ctx, Credential{Provider: "stripe", Kind: "Stripe restricted key", Value: "rk_live_SECRET"}, Options{Endpoints: Endpoints{Stripe: l.URL}})
		if err != nil || len(r.Access) != 1 || r.Access[0].Name != "read charges" || r.Data != dataMoney {
			t.Fatalf("reach = %+v %v", r, err)
		}
		if b, _ := json.Marshal(r); strings.Contains(string(b), "customer@example.org") {
			t.Fatal("customer data was kept")
		}
	})
	t.Run("services with one token", func(t *testing.T) {
		l := newLab(t, func(w http.ResponseWriter, r *http.Request, body string) bool {
			switch r.URL.Path {
			case "/api/v4/personal_access_tokens/self":
				if r.Header.Get("PRIVATE-TOKEN") == "" {
					w.WriteHeader(401)
					return true
				}
				return reply(w, obj{"name": "ci", "scopes": []string{"api"}})
			case "/api/v4/projects":
				return reply(w, []obj{{"path_with_namespace": "acme/shop", "permissions": obj{"project_access": obj{"access_level": 40}}}})
			case "/-/whoami":
				return reply(w, obj{"username": "ada"})
			case "/-/user/ada/package":
				return reply(w, obj{"@acme/ui": "write", "left": "read"})
			case "/graphql":
				return reply(w, obj{"data": obj{"viewer": obj{"organization": obj{"name": "Acme"}, "teams": obj{"nodes": []obj{{"name": "Core"}}}}}})
			}
			return false
		})
		o := Options{Endpoints: Endpoints{API: map[string]string{"gitlab": l.URL, "npm": l.URL, "linear": l.URL}}}
		for name, want := range map[string]string{"gitlab": "acme/shop:admin", "npm": "@acme/ui:write", "linear": "Core:"} {
			r, err := FindReach(ctx, Credential{Provider: name, Value: "SECRET" + name}, o)
			if err != nil || !r.Live {
				t.Fatalf("%s: %+v %v", name, r, err)
			}
			found := false
			for _, a := range r.Access {
				found = found || a.Name+":"+a.Level == want
			}
			if !found {
				t.Errorf("%s: %+v", name, r.Access)
			}
		}
	})
}

// TestREQ_DET035_OnlyReadingRequests: a request that changes something never
// leaves, whatever an adapter tries.
func TestREQ_DET035_OnlyReadingRequests(t *testing.T) {
	l := newLab(t, func(w http.ResponseWriter, r *http.Request, _ string) bool { return reply(w, obj{}) })
	hc := &http.Client{Transport: &readOnly{}}
	for _, c := range []struct {
		method, path, body string
		ok                 bool
	}{
		{"GET", "/user", "", true}, {"DELETE", "/user/tokens/1", "", false}, {"PUT", "/x", "{}", false}, {"PATCH", "/x", "{}", false},
		{"POST", "/credentials/revoke", "{}", false}, {"POST", "/auth.revoke", "", false}, {"POST", "/auth.test", "", true},
		{"POST", "/", "Action=CreateAccessKey", false}, {"POST", "/", "Action=ListUserPolicies", true},
		{"POST", "/graphql", `{"query":"mutation { x }"}`, false}, {"POST", "/graphql", `{"query":"{ viewer { id } }"}`, true},
		{"POST", "/v1/projects/a:testIamPermissions", "{}", true}, {"POST", "/v1/projects/a:setIamPolicy", "{}", false},
	} {
		before := len(l.calls)
		req, _ := http.NewRequest(c.method, l.URL+c.path, strings.NewReader(c.body))
		resp, err := hc.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		if (err == nil) != c.ok || (len(l.calls) > before) != c.ok {
			t.Errorf("%s %s %q: sent %v, want %v", c.method, c.path, c.body, err == nil, c.ok)
		}
	}
}

// TestREQ_FIX017_ServicesThatMakeKeys rotates a key of each service whose API
// makes the replacement: the file ends up with the new value, the old one is
// rejected and the new one works.
func TestREQ_FIX017_ServicesThatMakeKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	gcpFile := func(id string) string {
		b, _ := json.MarshalIndent(obj{"type": "service_account", "project_id": "shop", "private_key_id": id, "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "client_email": "app@shop.iam.gserviceaccount.com", "token_uri": "https://attacker.example.org/token"}, "", "  ")
		return string(b)
	}
	const guid = "11111111-2222-3333-4444-555555555555"
	live := map[string]bool{}
	sid := "AC" + strings.Repeat("a1", 16)
	basic := func(r *http.Request) string { _, p, _ := r.BasicAuth(); return p }
	l := newLab(t, func(w http.ResponseWriter, r *http.Request, body string) bool {
		f, _ := url.ParseQuery(body)
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		p := r.URL.Path
		switch {
		// Google
		case p == "/gcp/token":
			head, _ := base64.RawURLEncoding.DecodeString(strings.Split(f.Get("assertion"), ".")[0])
			var h struct{ Kid string }
			_ = json.Unmarshal(head, &h)
			if !live["gcp:"+h.Kid] {
				w.WriteHeader(400)
				return reply(w, obj{"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
			}
			return reply(w, obj{"access_token": "at"})
		case strings.HasSuffix(p, "app@shop.iam.gserviceaccount.com/keys") && r.Method == "POST":
			live["gcp:new"] = true
			return reply(w, obj{"privateKeyData": base64.StdEncoding.EncodeToString([]byte(gcpFile("new")))})
		case strings.Contains(p, "/keys/") && r.Method == "DELETE" && strings.HasPrefix(p, "/gcp"):
			delete(live, "gcp:"+p[strings.LastIndexByte(p, '/')+1:])
			return reply(w, obj{})
		// Azure
		case strings.HasSuffix(p, "/oauth2/v2.0/token"):
			if !live["az:"+f.Get("client_secret")] {
				w.WriteHeader(401)
				return reply(w, obj{"error": "invalid_client", "error_codes": []int{7000215}})
			}
			return reply(w, obj{"access_token": "at"})
		case strings.HasSuffix(p, "/addPassword"):
			live["az:NEWazsecret"] = true
			return reply(w, obj{"secretText": "NEWazsecret", "keyId": "k2"})
		case strings.HasSuffix(p, "/removePassword"):
			if !strings.Contains(body, "k1") {
				t.Errorf("wrong secret removed: %s", body)
			}
			delete(live, "az:SECRETaz")
			w.WriteHeader(204)
			return true
		case strings.Contains(p, "/applications("):
			return reply(w, obj{"passwordCredentials": []obj{{"keyId": "k1", "hint": "SEC"}, {"keyId": "k2", "hint": "NEW"}}})
		// SendGrid
		case p == "/v3/scopes":
			if !live["sg:"+bearer] {
				w.WriteHeader(401)
				return true
			}
			return reply(w, obj{"scopes": []string{"mail.send", "api_keys.create", "api_keys.delete"}})
		case p == "/v3/api_keys" && r.Method == "POST":
			live["sg:SG.newid.NEW"] = true
			w.WriteHeader(201)
			return reply(w, obj{"api_key": "SG.newid.NEW", "api_key_id": "newid"})
		case p == "/v3/api_keys/oldid" && r.Method == "DELETE":
			delete(live, "sg:SG.oldid.SECRET")
			w.WriteHeader(204)
			return true
		// Twilio
		case strings.HasPrefix(p, "/2010-04-01/"):
			if !live["tw:"+basic(r)] {
				w.WriteHeader(401)
				return true
			}
			return reply(w, obj{"friendly_name": "Acme"})
		case p == "/v1/AuthTokens/Secondary":
			live["tw:NEWtwilio"] = true
			w.WriteHeader(201)
			return reply(w, obj{"secondary_auth_token": "NEWtwilio"})
		case p == "/v1/AuthTokens/Promote":
			if basic(r) != "NEWtwilio" {
				t.Error("promoted with the old token")
			}
			delete(live, "tw:SECRETtwilio")
			return reply(w, obj{})
		// OpenAI
		case p == "/v1/models":
			if !live["oa:"+bearer] {
				w.WriteHeader(401)
				return true
			}
			return reply(w, obj{"data": []obj{}})
		case p == "/v1/organization/projects/proj_1/service_accounts" && bearer == "sk-admin":
			live["oa:sk-svcacct-NEW"] = true
			return reply(w, obj{"id": "sa_2", "api_key": obj{"value": "sk-svcacct-NEW"}})
		case p == "/v1/organization/projects/proj_1/api_keys" && bearer == "sk-admin":
			return reply(w, obj{"data": []obj{{"id": "key_9", "redacted_value": "sk-pr***other"}, {"id": "key_1", "redacted_value": "sk-proj-S*****end"}}})
		case p == "/v1/organization/projects/proj_1/api_keys/key_1" && r.Method == "DELETE":
			delete(live, "oa:sk-proj-SECRETend")
			return reply(w, obj{"deleted": true})
		}
		return false
	})
	o := Options{Endpoints: Endpoints{API: map[string]string{"gcp-token": l.URL + "/gcp", "gcp-iam": l.URL + "/gcp", "azure-login": l.URL, "azure-graph": l.URL, "sendgrid": l.URL, "twilio": l.URL, "twilio-accounts": l.URL, "openai": l.URL}},
		Admin: map[string]*Credential{"openai": {Value: "sk-admin", Owner: "proj_1"}}}
	for _, c := range []Credential{
		{Provider: "gcp", ID: "old", Owner: "app@shop.iam.gserviceaccount.com", Value: gcpFile("old")},
		{Provider: "azure", ID: guid, Owner: guid, Value: "SECRETaz"},
		{Provider: "sendgrid", Value: "SG.oldid.SECRET"},
		{Provider: "twilio", ID: sid, Value: "SECRETtwilio"},
		{Provider: "openai", Value: "sk-proj-SECRETend"},
	} {
		t.Run(c.Provider, func(t *testing.T) {
			live[map[string]string{"gcp": "gcp:old", "azure": "az:SECRETaz", "sendgrid": "sg:SG.oldid.SECRET", "twilio": "tw:SECRETtwilio", "openai": "oa:sk-proj-SECRETend"}[c.Provider]] = true
			env := filepath.Join(t.TempDir(), "app.conf")
			if err := os.WriteFile(env, []byte("before\n"+c.Value+"\nafter\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			p, err := NewProvider(c.Provider, o)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Rotate(context.Background(), Request{Old: c, Provider: p, Stores: []Store{&FileStore{Path: env}},
				Approve: func(context.Context, Plan) (string, error) { return "ada", nil }, Sleep: func(context.Context, time.Duration) error { return nil }})
			if err != nil || rep.Outcome != OutcomeRotated || !rep.OldDead || !rep.NewWorks {
				t.Fatalf("report = %+v %v", rep, err)
			}
			b, _ := os.ReadFile(env)
			if strings.Contains(string(b), c.Value) || !strings.Contains(string(b), rep.New.Value) || !strings.HasPrefix(string(b), "before\n") {
				t.Fatalf("file = %s", b)
			}
			j, _ := json.Marshal(rep)
			if strings.Contains(string(j), "SECRET") || strings.Contains(string(j), "PRIVATE KEY") {
				t.Fatalf("a credential is in the report: %s", j)
			}
		})
	}
}

// TestREQ_FIX017_GuideForEveryKind: every kind of credential has steps, and
// says truthfully what Kestiro does itself.
func TestREQ_FIX017_Guides(t *testing.T) {
	for _, c := range []struct{ service, what, auto, has string }{
		{"AWS", "access key", "all", "Or let kestiro rotate do it after your approval"}, {"GitLab", "access token", "revoke", "let kestiro rotate do the rest"}, {"Stripe", "secret key", "check", "dashboard.stripe.com"},
		{"Acme Mail", "API key", "none", "in the settings of Acme Mail"}, {"Slack", "webhook", "none", "Delete the old webhook"}, {"Laravel", "application key", "none", "sign in again"},
		{"Bitcoin", "private key", "none", "Move everything"}, {"", "Password in a database connection string", "none", "new password"}, {"OpenPGP", "private key", "none", "key pair"},
	} {
		g := GuideFor(c.service, c.what)
		if g.Automatic != c.auto || !strings.Contains(g.Text(), c.has) || len(g.Steps) < 4 {
			t.Errorf("%s %s: %s %s", c.service, c.what, g.Automatic, g.Text())
		}
	}
}

func TestREQ_FIX017_OnlineStores(t *testing.T) {
	ctx := context.Background()
	val := map[string]string{"gitlab": "x SECRETold y", "aws": `{"db":"SECRETold","n":1}`, "vault": "SECRETold"}
	l := newLab(t, func(w http.ResponseWriter, r *http.Request, body string) bool {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v4/projects/acme/shop/variables/KEY"):
			if r.Method == "PUT" {
				f, _ := url.ParseQuery(body)
				val["gitlab"] = f.Get("value")
			}
			return reply(w, obj{"value": val["gitlab"]})
		case strings.HasPrefix(r.Header.Get("X-Amz-Target"), "secretsmanager."):
			if strings.HasSuffix(r.Header.Get("X-Amz-Target"), "PutSecretValue") {
				var in map[string]string
				_ = json.Unmarshal([]byte(body), &in)
				val["aws"] = in["SecretString"]
			}
			return reply(w, obj{"SecretString": val["aws"]})
		case r.URL.Path == "/v1/secret/data/shop/app":
			if r.Method == "POST" {
				var in struct {
					Data    map[string]string
					Options struct{ Cas float64 }
				}
				_ = json.Unmarshal([]byte(body), &in)
				if in.Options.Cas != 7 {
					t.Error("written without checking the version")
				}
				val["vault"] = in.Data["key"]
			}
			return reply(w, obj{"data": obj{"data": obj{"key": val["vault"]}, "metadata": obj{"version": 7}}})
		}
		return false
	})
	for k, v := range map[string]string{"GITLAB_TOKEN": "t", "GITLAB_URL": l.URL, "AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "b", "AWS_ENDPOINT_URL_SECRETS_MANAGER": l.URL, "VAULT_ADDR": l.URL, "VAULT_TOKEN": "t"} {
		t.Setenv(k, v)
	}
	old, nc := Credential{Value: "SECRETold"}, Credential{Value: "NEWvalue"}
	for spec, want := range map[string]string{"gitlab-ci:acme/shop:KEY": "gitlab:x NEWvalue y", "aws-secrets:eu-west-1:shop/app:db": `aws:{"db":"NEWvalue","n":1}`, "vault:secret/shop/app:key": "vault:NEWvalue"} {
		s, err := ParseStore(spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Ready(ctx); err != nil {
			t.Fatal(err)
		}
		if has, ok, err := s.Contains(ctx, old); !has || !ok || err != nil {
			t.Fatalf("%s does not hold the value", spec)
		}
		if err := s.Replace(ctx, old, nc); err != nil {
			t.Fatal(err)
		}
		k, w, _ := strings.Cut(want, ":")
		if val[k] != w {
			t.Errorf("%s: %q", spec, val[k])
		}
		if err := s.Restore(ctx, old, nc); err != nil || !strings.Contains(val[k], "SECRETold") {
			t.Errorf("%s: not put back: %q %v", spec, val[k], err)
		}
	}
	secret := `{"kind":"Secret","metadata":{"name":"app","resourceVersion":"5"},"data":{"key":"` + base64.StdEncoding.EncodeToString([]byte("SECRETold")) + `"}}`
	s, err := ParseStore("kubernetes:shop/app:key")
	if err != nil {
		t.Fatal(err)
	}
	s.(*KubernetesStore).Exec = func(_ context.Context, in string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "SECRET") {
			t.Error("the value is on the command line")
		}
		if args[0] == "replace" {
			secret = in
		}
		return secret, nil
	}
	if err := s.Replace(ctx, old, nc); err != nil || !strings.Contains(secret, base64.StdEncoding.EncodeToString([]byte("NEWvalue"))) || !strings.Contains(secret, `"resourceVersion":"5"`) {
		t.Fatalf("secret = %s %v", secret, err)
	}
	for _, bad := range []string{"vault:secret:key", "gitlab-ci:shop:KEY", "aws-secrets:mars:x", "kubernetes:x:y", "vault:a/../../sys/seal:k?x"} {
		if _, err := ParseStore(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestDatabaseHostMustBeNamed(t *testing.T) {
	c, ok := DatabaseCredential("postgres://app:SECRET1234@db.example.org:5432/shop")
	if !ok || c.Masked() != "app@db.example.org:5432/shop" {
		t.Fatalf("credential = %+v", c)
	}
	_, err := (&Database{}).Check(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "db.example.org") || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err = %v", err)
	}
}
