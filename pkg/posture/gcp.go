// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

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
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// gcpReads are the reads that Google makes with POST. Everything else must be
// a GET.
var gcpReads = regexp.MustCompile(`(:getIamPolicy|:getAncestry|/v2/entries:list)$`)

// gcpSecretRead matches the reads that would return a secret's content.
var gcpSecretRead = regexp.MustCompile(`(?i):access$|/versions/[^/]+:|alt=media`)

func gcpAllow(sample bool) func(*http.Request, []byte) error {
	return func(req *http.Request, _ []byte) error {
		p := req.URL.EscapedPath()
		if strings.HasSuffix(p, ":access") {
			return ErrNotARead
		}
		if req.Method == http.MethodGet {
			if gcpSecretRead.MatchString(p+"?"+req.URL.RawQuery) && !(sample && strings.Contains(p, "/o/") && req.URL.Query().Get("alt") == "media") {
				return ErrNotARead
			}
			return nil
		}
		if req.Method == http.MethodPost && gcpReads.MatchString(p) {
			return nil
		}
		return ErrNotARead
	}
}

// googleKey is what is kept of a service account key file: enough to sign in,
// short enough for the key store of every system.
type googleKey struct {
	email, id string
	key       *rsa.PrivateKey
}

// PackGoogleKey turns a service account key file into the short form that is
// kept in the key store.
func PackGoogleKey(file []byte) (string, string, error) {
	v, err := parseJSON(file)
	if err != nil || v.s("type") != "service_account" || v.s("client_email") == "" {
		return "", "", errors.New("this is not a Google service account key file (a JSON file with \"type\": \"service_account\")")
	}
	block, _ := pem.Decode([]byte(v.s("private_key")))
	if block == nil {
		return "", "", errors.New("the private key in the file cannot be read")
	}
	s := "gk1|" + v.s("client_email") + "|" + v.s("private_key_id") + "|" + base64.StdEncoding.EncodeToString(block.Bytes)
	if _, err := unpackGoogleKey(s); err != nil {
		return "", "", err
	}
	return s, v.s("client_email"), nil
}

func unpackGoogleKey(s string) (*googleKey, error) {
	f := strings.Split(s, "|")
	if len(f) != 4 || f[0] != "gk1" {
		return nil, errors.New("the stored Google key cannot be read; connect the account again")
	}
	der, err := base64.StdEncoding.DecodeString(f[3])
	if err != nil {
		return nil, errors.New("the stored Google key cannot be read; connect the account again")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		parsed, err = x509.ParsePKCS1PrivateKey(der)
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("the private key cannot be read")
	}
	return &googleKey{email: f[1], id: f[2], key: k}, nil
}

func signJWT(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	h := map[string]string{"alg": "RS256", "typ": "JWT"}
	if kid != "" {
		h["kid"] = kid
	}
	in := enc(h) + "." + enc(claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// bearer holds a short-lived token and gets a new one in time.
type bearer struct {
	mu    sync.Mutex
	tok   string
	until time.Time
	now   func() time.Time
	fetch func(context.Context) (string, time.Duration, error)
}

func (b *bearer) sign(ctx context.Context, req *http.Request, _ []byte) error {
	t, err := b.token(ctx)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+t)
	return nil
}

func (b *bearer) token(ctx context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tok != "" && b.now().Before(b.until) {
		return b.tok, nil
	}
	t, d, err := b.fetch(ctx)
	if err != nil {
		return "", err
	}
	if t == "" {
		return "", errors.New("the sign-in gave no token")
	}
	b.tok, b.until = t, b.now().Add(max(d-2*time.Minute, 30*time.Second))
	return t, nil
}

// postForm asks a sign-in address for a token. It is the only request that is
// not a read of the account itself.
func postForm(ctx context.Context, hc *http.Client, addr string, f url.Values) (jv, error) {
	allow := func(req *http.Request, _ []byte) error { return nil }
	c := &Client{HTTP: hc, Allow: allow}
	b, _, err := c.Do(ctx, http.MethodPost, addr, map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, []byte(f.Encode()))
	if err != nil {
		return jv{}, err
	}
	return parseJSON(b)
}

// cloudScope is what a sign-in to Google Cloud asks for. Google accepts its
// read-only scope for a few interfaces only (not for service accounts, networks,
// servers, databases, clusters or secrets), so the limits are the read-only role
// of the account and gcpAllow, which lets no write leave this computer.
const cloudScope = "https://www.googleapis.com/auth/cloud-platform"

// googleToken signs in with a service account key; subject is the person it
// acts for (Google Workspace), or empty.
func googleToken(ctx context.Context, hc *http.Client, base string, k *googleKey, subject, scope string, now time.Time) (string, time.Duration, error) {
	aud := "https://oauth2.googleapis.com/token"
	claims := map[string]any{"iss": k.email, "aud": aud, "scope": scope, "iat": now.Unix(), "exp": now.Add(30 * time.Minute).Unix()}
	if subject != "" {
		claims["sub"] = subject
	}
	jwt, err := signJWT(k.key, k.id, claims)
	if err != nil {
		return "", 0, err
	}
	addr := aud
	if base != "" {
		addr = base + "/token"
	}
	v, err := postForm(ctx, hc, addr, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}})
	if err != nil {
		return "", 0, err
	}
	return v.s("access_token"), time.Duration(v.n("expires_in")) * time.Second, nil
}

type gcpCollector struct {
	*Client
	base string
	p    string // project
	s    *Snapshot
	o    Options
	acc  Account
	// who holds which roles on the project
	roles   map[string][]string // member -> roles
	custom  map[string][]string // role -> permissions
	buckets map[string][]gcpBinding
	nets    map[string][]string
}

type gcpBinding struct {
	role    string
	members []string
	cond    string
}

func (o Options) gcpClient(a Account, secret string) (*Client, string, error) {
	base := ""
	if a.Config.BaseURL != "" {
		b, err := checkBase(a.Config.BaseURL)
		if err != nil {
			return nil, "", err
		}
		base = b
	}
	b := &bearer{now: o.now()}
	b.fetch = func(ctx context.Context) (string, time.Duration, error) {
		tok, d, err := o.googleBase(ctx, base, a, secret)
		if err != nil || a.Config.Impersonate == "" {
			return tok, d, err
		}
		host := orElse(base, "https://iamcredentials.googleapis.com")
		path := "/v1/projects/-/serviceAccounts/" + url.PathEscape(a.Config.Impersonate) + ":generateAccessToken"
		c := &Client{HTTP: o.http(), Allow: func(r *http.Request, _ []byte) error {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":generateAccessToken") {
				return nil
			}
			return ErrNotARead
		}, Sign: func(_ context.Context, r *http.Request, _ []byte) error {
			r.Header.Set("Authorization", "Bearer "+tok)
			return nil
		}}
		v, _, err := c.JSON(ctx, http.MethodPost, host+path, map[string]any{"scope": []string{cloudScope}, "lifetime": "3600s"})
		if err != nil {
			return "", 0, fmt.Errorf("Google did not let Kestiro act as %s. Your own account needs the role Service Account Token Creator on it: %w", a.Config.Impersonate, err)
		}
		return v.s("accessToken"), time.Hour, nil
	}
	return &Client{HTTP: o.http(), Allow: gcpAllow(a.Config.SampleData), Sign: b.sign, Every: o.every(30)}, base, nil
}

// googleBase signs in as the stored service account, or as the person who is
// signed in with Google's own tool on this computer.
func (o Options) googleBase(ctx context.Context, base string, a Account, secret string) (string, time.Duration, error) {
	if secret != "" {
		k, err := unpackGoogleKey(secret)
		if err != nil {
			return "", 0, err
		}
		return googleToken(ctx, o.http(), base, k, "", cloudScope, o.now()())
	}
	if !a.Config.UseCLI {
		if f := adcFile(o.getenv()); f != nil && f.s("type") == "authorized_user" {
			v, err := postForm(ctx, o.http(), orElse(base, "https://oauth2.googleapis.com")+"/token", url.Values{"grant_type": {"refresh_token"},
				"client_id": {f.s("client_id")}, "client_secret": {f.s("client_secret")}, "refresh_token": {f.s("refresh_token")}})
			if err == nil {
				return v.s("access_token"), time.Duration(v.n("expires_in")) * time.Second, nil
			}
		}
	}
	out, err := runTool(ctx, "gcloud", "auth", "print-access-token", "--quiet")
	if err != nil {
		return "", 0, errors.New("no Google sign-in was found on this computer. Run gcloud auth login, or connect with a service account key file")
	}
	return strings.TrimSpace(string(out)), 30 * time.Minute, nil
}

func adcFile(getenv func(string) string) *jv {
	p := getenv("GOOGLE_APPLICATION_CREDENTIALS")
	if p == "" {
		if runtime.GOOS == "windows" {
			p = filepath.Join(getenv("APPDATA"), "gcloud", "application_default_credentials.json")
		} else {
			h, _ := os.UserHomeDir()
			p = filepath.Join(h, ".config", "gcloud", "application_default_credentials.json")
		}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	v, err := parseJSON(b)
	if err != nil {
		return nil
	}
	return &v
}

// api is the address of a Google service. A replacement address serves all of
// them, told apart by their paths.
func (c *gcpCollector) api(service, path string) string {
	if c.base != "" {
		return c.base + path
	}
	return "https://" + service + ".googleapis.com" + path
}

// list walks all pages of a Google list.
func (c *gcpCollector) list(ctx context.Context, addr string, f func(jv)) error {
	return googlePages(ctx, c.Client, addr, f)
}

func googlePages(ctx context.Context, c *Client, addr string, f func(jv)) error {
	token := ""
	for i := 0; i < maxPages; i++ {
		u := addr
		if token != "" {
			sep := "?"
			if strings.Contains(u, "?") {
				sep = "&"
			}
			u += sep + "pageToken=" + url.QueryEscape(token)
		}
		v, err := c.Get(ctx, u)
		if err != nil {
			return err
		}
		f(v)
		if token = v.s("nextPageToken"); token == "" {
			return nil
		}
	}
	return errors.New("the list is longer than Kestiro reads")
}

// off means that the service was never turned on in this project, so there is
// nothing in it.
func gcpOff(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.Contains(m, "SERVICE_DISABLED") || strings.Contains(m, "has not been used in project") || strings.Contains(m, "it is disabled")
}

func (c *gcpCollector) read(area, what string, err error) bool {
	if gcpOff(err) {
		c.s.done(area, "", nil)
		return false
	}
	return c.s.done(area, what, err)
}

func (o Options) collectGCP(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	cl, base, err := o.gcpClient(a, secret)
	if err != nil {
		return nil, err
	}
	c := &gcpCollector{Client: cl, base: base, p: a.Ref, o: o, acc: a, roles: map[string][]string{}, custom: map[string][]string{}, buckets: map[string][]gcpBinding{}, nets: map[string][]string{}}
	v, err := c.Get(ctx, c.api("cloudresourcemanager", "/v1/projects/"+url.PathEscape(a.Ref)))
	if err != nil {
		return nil, err
	}
	c.s = newSnapshot(a, o.now()())
	s := c.s
	proj := Resource{ID: s.AccountNode(), Kind: ResAccount, Name: "Google Cloud project " + orElse(v.s("name"), a.Ref), Tags: v.strMap("labels")}
	proj.attr("number", v.s("projectNumber"))
	s.Resources = append(s.Resources, proj)
	c.access(ctx)
	c.accounts(ctx)
	c.storage(ctx)
	c.compute(ctx)
	c.sql(ctx)
	c.gke(ctx)
	c.secrets(ctx)
	c.reach()
	c.events(ctx)
	s.Calls = c.Calls()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return s, nil
}

func bindings(v jv) []gcpBinding {
	var out []gcpBinding
	for _, b := range v.list("bindings") {
		out = append(out, gcpBinding{role: b.s("role"), members: b.strs("members"), cond: b.s("condition/title")})
	}
	return out
}

func (c *gcpCollector) access(ctx context.Context) {
	s := c.s
	v, _, err := c.JSON(ctx, http.MethodPost, c.api("cloudresourcemanager", "/v1/projects/"+url.PathEscape(c.p)+":getIamPolicy"), map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}})
	if !s.done("rights", "Who has which role on the project", err) {
		return
	}
	add := func(v jv, where string) {
		for _, b := range bindings(v) {
			for _, m := range b.members {
				if strings.HasPrefix(m, "deleted:") {
					continue
				}
				r := b.role
				if where != "" {
					r += " on the " + where
				}
				c.roles[m] = append(c.roles[m], r)
				if m == "allUsers" || m == "allAuthenticatedUsers" {
					continue
				}
				if s.identity(m) == nil {
					s.Identities = append(s.Identities, gcpIdentity(m))
				}
			}
			if strings.HasPrefix(b.role, "projects/") || strings.HasPrefix(b.role, "organizations/") {
				if _, ok := c.custom[b.role]; !ok {
					rv, err := c.Get(ctx, c.api("iam", "/v1/"+b.role))
					if err != nil {
						s.gap("What the role "+b.role+" allows", err)
					}
					c.custom[b.role] = rv.strs("includedPermissions")
				}
			}
		}
	}
	add(v, "")
	// Data access records are off unless somebody turned them on; changes are
	// always recorded.
	dataLog := false
	for _, x := range v.list("auditConfigs") {
		if x.s("service") != "allServices" {
			continue
		}
		for _, l := range x.list("auditLogConfigs") {
			dataLog = dataLog || l.s("logType") == "DATA_READ"
		}
	}
	s.resource(s.AccountNode()).flag("data_log", dataLog)

	anc, _, err := c.JSON(ctx, http.MethodPost, c.api("cloudresourcemanager", "/v1/projects/"+url.PathEscape(c.p)+":getAncestry"), map[string]any{})
	if err != nil {
		s.gap("The folder and organization above the project", err)
		return
	}
	for _, x := range anc.list("ancestor") {
		t, id := x.s("resourceId/type"), x.s("resourceId/id")
		path := map[string]string{"organization": "/v1/organizations/", "folder": "/v2/folders/"}[t]
		if path == "" {
			continue
		}
		pv, _, err := c.JSON(ctx, http.MethodPost, c.api("cloudresourcemanager", path+url.PathEscape(id)+":getIamPolicy"), map[string]any{})
		if err != nil {
			s.gap("Roles given on the "+t+" above the project", err)
			continue
		}
		add(pv, t+" "+id)
	}
}

func gcpIdentity(member string) Identity {
	kind, name, _ := strings.Cut(member, ":")
	name, _, _ = strings.Cut(name, "?uid=")
	id := Identity{ID: member, Name: name, Active: true}
	switch kind {
	case "user":
		id.Kind, id.Email = IDHuman, name
	case "group", "domain", "principalSet":
		id.Kind = IDGroup
		if kind == "group" {
			id.Email = name
		}
	default:
		id.Kind, id.Email = IDService, name
		if googleOwn(name) {
			id.setAttr("service_role", "yes")
		}
	}
	return id
}

// googleAgent matches the accounts that Google's own services use in every
// project, as the list at cloud.google.com/iam/docs/service-agents has them. The
// customer cannot sign in as them, and nobody outside Google can. The part after
// the @ is the project of the account, so it must be one of Google's.
var googleAgent = regexp.MustCompile(`^(?:[^@]+@(?:gcp-sa-[a-z0-9-]+|gs-project-accounts|storage-transfer-service|bigquery-encryption|cloud-filer|cloud-memcache-sa|cloud-ml|cloud-redis|cloud-tpu|cloudcomposer-accounts|compute-system|container-analysis|container-engine-robot|containerregistry|dataflow-service-producer-prod|dataproc-accounts|dlp-api|firebase-rules|gae-api-prod|gcf-admin-robot|gcp-gae-service|gcp-ri-[a-z]+|remotebuildexecution|security-center-api|serverless-robot-prod|service-consumer-management|service-networking)\.iam|\d+@cloudservices)\.gserviceaccount\.com$`)

func googleOwn(mail string) bool { return googleAgent.MatchString(strings.ToLower(mail)) }

func (c *gcpCollector) accounts(ctx context.Context) {
	s := c.s
	used, usedKey, known := map[string]time.Time{}, map[string]time.Time{}, true
	for kind, m := range map[string]map[string]time.Time{"serviceAccountLastAuthentication": used, "serviceAccountKeyLastAuthentication": usedKey} {
		err := c.list(ctx, c.api("policyanalyzer", "/v1/projects/"+url.PathEscape(c.p)+"/locations/global/activityTypes/"+kind+"/activities:query?pageSize=1000"), func(v jv) {
			for _, a := range v.list("activities") {
				n := a.s("fullResourceName")
				n = n[strings.LastIndex(n, "/")+1:]
				if t := a.t("activity/lastAuthenticatedTime"); !t.IsZero() {
					m[n] = t
				}
				if e := a.s("activity/serviceAccount/fullResourceName"); e != "" && kind == "serviceAccountLastAuthentication" {
					m[e[strings.LastIndex(e, "/")+1:]] = a.t("activity/lastAuthenticatedTime")
				}
			}
		})
		if err != nil {
			known = false
			s.gap("When service accounts and their keys were last used", err)
			break
		}
	}
	var list []jv
	err := c.list(ctx, c.api("iam", "/v1/projects/"+url.PathEscape(c.p)+"/serviceAccounts?pageSize=100"), func(v jv) { list = append(list, v.list("accounts")...) })
	if !c.read("users", "Service accounts", err) {
		return
	}
	for _, a := range list {
		mail := a.s("email")
		id := "serviceAccount:" + mail
		if s.identity(id) == nil {
			s.Identities = append(s.Identities, gcpIdentity(id))
		}
		it := s.identity(id)
		it.Name = orElse(a.s("displayName"), mail)
		it.Active = !a.b("disabled")
		if known {
			it.ActivityKnown = true
			it.LastActive = used[mail]
			if it.LastActive.IsZero() {
				it.LastActive = used[a.s("uniqueId")]
			}
		}
		ks, err := c.Get(ctx, c.api("iam", "/v1/projects/"+url.PathEscape(c.p)+"/serviceAccounts/"+url.PathEscape(mail)+"/keys?keyTypes=USER_MANAGED"))
		if !s.done("users", "The keys of service accounts", err) {
			continue
		}
		for _, k := range ks.list("keys") {
			n := k.s("name")
			n = n[strings.LastIndex(n, "/")+1:]
			key := Key{ID: n, Kind: "service account key", Created: k.t("validAfterTime"), Expires: k.t("validBeforeTime"), Active: !k.b("disabled")}
			if key.Expires.Year() > 9000 {
				key.Expires = time.Time{}
			}
			if strings.HasSuffix(k.s("keyAlgorithm"), "RSA_1024") {
				key.Weak = "it is only 1024 bits long"
			}
			if known {
				key.LastUsed = usedKey[n]
				key.NeverUsed = key.LastUsed.IsZero()
			}
			it.Keys = append(it.Keys, key)
		}
		// Who may act as this service account.
		p, _, err := c.JSON(ctx, http.MethodPost, c.api("iam", "/v1/projects/"+url.PathEscape(c.p)+"/serviceAccounts/"+url.PathEscape(mail)+":getIamPolicy"), map[string]any{})
		if err != nil {
			s.gap("Who may act as each service account", err)
			continue
		}
		for _, b := range bindings(p) {
			if !gcpActAs(b.role) {
				continue
			}
			for _, m := range b.members {
				if m == "allUsers" || m == "allAuthenticatedUsers" {
					s.access(Internet, id, LevelAssume, "anyone may act as this service account ("+b.role+")")
					it.Trust = "anyone"
					continue
				}
				s.access(m, id, LevelAssume, "allowed by "+b.role)
			}
		}
	}
}

func gcpActAs(role string) bool {
	switch role {
	case "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser", "roles/iam.serviceAccountKeyAdmin", "roles/iam.serviceAccountAdmin", "roles/iam.workloadIdentityUser":
		return true
	}
	return false
}

func (c *gcpCollector) storage(ctx context.Context) {
	s := c.s
	var list []jv
	err := c.list(ctx, c.api("storage", "/storage/v1/b?project="+url.QueryEscape(c.p)+"&maxResults=500&projection=full"), func(v jv) { list = append(list, v.list("items")...) })
	if !c.read("storage", "The list of storage buckets", err) {
		return
	}
	for i, b := range list {
		if i >= maxBuckets {
			s.gap("Storage buckets", fmt.Errorf("the first %d of %d buckets were read", maxBuckets, len(list)))
			s.Read["storage"] = false
			break
		}
		name := b.s("name")
		r := Resource{ID: "gs://" + name, Kind: ResBucket, Name: name, Region: strings.ToLower(b.s("location")), Tags: b.strMap("labels")}
		prevented := b.s("iamConfiguration/publicAccessPrevention") == "enforced"
		r.flag("public_blocked", prevented)
		r.flag("uniform", b.b("iamConfiguration/uniformBucketLevelAccess/enabled"))
		r.flag("logged", b.s("logging/logBucket") != "")
		r.flag("versioned", b.b("versioning/enabled"))
		var why []string
		if !b.b("iamConfiguration/uniformBucketLevelAccess/enabled") && !prevented {
			for _, a := range b.list("acl") {
				if e := a.s("entity"); e == "allUsers" || e == "allAuthenticatedUsers" {
					r.Public = LevelRead
					if a.s("role") != "READER" {
						r.Public = LevelWrite
					}
					why = append(why, "its access list names "+e)
				}
			}
		}
		p, err := c.Get(ctx, c.api("storage", "/storage/v1/b/"+url.PathEscape(name)+"/iam?optionsRequestedPolicyVersion=3"))
		if s.done("storage", "Who can use each storage bucket", err) {
			bs := bindings(p)
			c.buckets[r.ID] = bs
			for _, x := range bs {
				for _, m := range x.members {
					if (m == "allUsers" || m == "allAuthenticatedUsers") && !prevented {
						l := gcpStorageLevel(x.role)
						if l == "" {
							continue
						}
						if r.Public != LevelWrite {
							r.Public = l
						}
						who := "anyone"
						if m == "allAuthenticatedUsers" {
							who = "anyone with a Google account"
						}
						why = append(why, fmt.Sprintf("the role %s lets %s in", x.role, who))
					}
				}
			}
		}
		r.PublicWhy = strings.Join(why, "; ")
		s.Resources = append(s.Resources, r)
	}
}

func gcpStorageLevel(role string) string {
	switch role {
	case "roles/storage.objectViewer", "roles/storage.legacyObjectReader", "roles/storage.legacyBucketReader", "roles/storage.insightsCollectorService":
		return LevelRead
	case "roles/storage.admin", "roles/storage.objectAdmin", "roles/storage.objectCreator", "roles/storage.objectUser", "roles/storage.legacyBucketWriter", "roles/storage.legacyBucketOwner", "roles/storage.legacyObjectOwner", "roles/owner", "roles/editor":
		return LevelWrite
	}
	return ""
}

func (c *gcpCollector) compute(ctx context.Context) {
	s := c.s
	root := "/compute/v1/projects/" + url.PathEscape(c.p)
	var list []jv
	err := c.list(ctx, c.api("compute", root+"/global/firewalls"), func(v jv) {
		for _, f := range v.list("items") {
			if f.s("direction") != "EGRESS" {
				list = append(list, f)
			}
		}
	})
	for _, f := range list {
		r := Resource{ID: "gcp://" + c.p + "/firewall/" + f.s("name"), Kind: ResFirewall, Name: f.s("name")}
		r.flag("off", f.b("disabled"))
		if !f.b("disabled") {
			r.Ports = gcpOpen(gcpPorts(f.list("allowed"), "IPProtocol", everySource(f.strs("sourceRanges"))), f, list)
		}
		s.Resources = append(s.Resources, r)
	}
	if !c.read("network", "Firewall rules", err) {
		return
	}
	pv, err := c.Get(ctx, c.api("compute", root))
	oslogin := false
	if s.done("servers", "The settings of the project's servers", err) {
		for _, m := range pv.list("commonInstanceMetadata/items") {
			oslogin = oslogin || strings.EqualFold(m.s("key"), "enable-oslogin") && strings.EqualFold(m.s("value"), "true")
		}
	}
	number := s.resource(s.AccountNode()).Attrs["number"]
	var cards []gcpCard
	err = c.list(ctx, c.api("compute", root+"/aggregated/instances"), func(v jv) {
		zones, _ := v.at("items").v.(map[string]any)
		for _, z := range zones {
			for _, i := range (jv{z}).list("instances") {
				zone := i.s("zone")
				zone = zone[strings.LastIndex(zone, "/")+1:]
				r := Resource{ID: "gcp://" + c.p + "/server/" + zone + "/" + i.s("name"), Kind: ResServer, Name: i.s("name"), Region: zone, Tags: i.strMap("labels")}
				r.attr("host", i.s("name"))
				acct := ""
				scopes := []string{}
				for _, a := range i.list("serviceAccounts") {
					acct, scopes = a.s("email"), a.strs("scopes")
				}
				if acct != "" {
					r.attr("role", "serviceAccount:"+acct)
					full := false
					for _, x := range scopes {
						full = full || strings.HasSuffix(x, "/auth/cloud-platform")
					}
					r.flag("default_account", number != "" && acct == number+"-compute@developer.gserviceaccount.com" && full)
				}
				own := oslogin
				for _, m := range i.list("metadata/items") {
					if strings.EqualFold(m.s("key"), "enable-oslogin") {
						own = strings.EqualFold(m.s("value"), "true")
					}
				}
				r.flag("os_login", own)
				for _, n := range i.list("networkInterfaces") {
					k := gcpCard{server: len(s.Resources), net: last(n.s("network")), name: orElse(n.s("name"), "nic0"), inside: net.ParseIP(n.s("networkIP")), tags: i.strs("tags/items"), account: acct}
					for _, ac := range n.list("accessConfigs") {
						if ip := ac.s("natIP"); ip != "" {
							k.hasV4 = true
							r.attr("ip", ip)
						}
					}
					for _, ac := range n.list("ipv6AccessConfigs") {
						if ip := ac.s("externalIpv6"); ip != "" {
							k.hasV6 = true
							r.attr("ip", orElse(r.Attrs["ip"], ip))
						}
					}
					if k.hasV4 || k.hasV6 {
						cards = append(cards, k)
					}
				}
				s.Resources = append(s.Resources, r)
			}
		}
	})
	s.done("servers", "Servers", err)
	c.exposure(ctx, root, list, cards)
	err = c.list(ctx, c.api("compute", root+"/aggregated/subnetworks"), func(v jv) {
		regions, _ := v.at("items").v.(map[string]any)
		for _, z := range regions {
			for _, n := range (jv{z}).list("subnetworks") {
				if p := n.s("purpose"); p != "" && p != "PRIVATE" {
					continue
				}
				r := Resource{ID: "gcp://" + c.p + "/subnet/" + last(n.s("region")) + "/" + n.s("name"), Kind: ResNetwork, Name: n.s("name"), Region: last(n.s("region"))}
				r.flag("logged", n.b("enableFlowLogs") || n.b("logConfig/enable"))
				s.Resources = append(s.Resources, r)
			}
		}
	})
	s.done("networklogs", "Network logs", err)
}

// gcpOpen leaves out the ports that another rule closes for everyone. Rules
// with a lower number win, and at the same number the one that denies.
func gcpOpen(ports []Port, allow jv, rules []jv) []Port {
	var out []Port
	for _, p := range ports {
		closed := false
		for _, d := range rules {
			if d.b("disabled") || gcpPriority(d) > gcpPriority(allow) || last(d.s("network")) != last(allow.s("network")) || !slices.Contains(d.strs("sourceRanges"), p.Source) {
				continue
			}
			if len(d.strs("targetTags"))+len(d.strs("targetServiceAccounts")) > 0 && (!sameSet(d.strs("targetTags"), allow.strs("targetTags")) || !sameSet(d.strs("targetServiceAccounts"), allow.strs("targetServiceAccounts"))) {
				continue // it closes them for some of the servers only
			}
			for _, x := range d.list("denied") {
				if proto := x.s("IPProtocol"); proto != "all" && proto != p.Proto {
					continue
				}
				all := x.strs("ports")
				if len(all) == 0 {
					closed = true
				}
				for _, r := range all {
					q := portRange(r, p.Proto, "")
					closed = closed || q.From <= p.From && q.To >= p.To
				}
			}
		}
		if !closed {
			out = append(out, p)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	return strings.Join(uniqSorted(a), "\x00") == strings.Join(uniqSorted(b), "\x00")
}

func last(s string) string { return s[strings.LastIndex(s, "/")+1:] }

// gcpTargets: a rule without targets applies to every server.
func gcpTargets(want, have []string) bool {
	if len(want) == 0 {
		return true
	}
	for _, w := range want {
		for _, h := range have {
			if w == h {
				return true
			}
		}
	}
	return false
}

func portRange(p, proto, source string) Port {
	a, b, ok := strings.Cut(p, "-")
	from, _ := strconv.Atoi(strings.TrimSpace(a))
	to := from
	if ok {
		to, _ = strconv.Atoi(strings.TrimSpace(b))
	}
	if p == "*" {
		from, to = 0, 65535
	}
	return Port{From: from, To: to, Proto: strings.ToLower(proto), Source: source}
}

func (c *gcpCollector) sql(ctx context.Context) {
	s := c.s
	err := c.list(ctx, c.api("sqladmin", "/v1/projects/"+url.PathEscape(c.p)+"/instances"), func(v jv) {
		for _, d := range v.list("items") {
			r := Resource{ID: "gcp://" + c.p + "/sql/" + d.s("name"), Kind: ResDatabase, Name: d.s("name"), Region: d.s("region"), Tags: d.strMap("settings/userLabels")}
			engine := strings.ToLower(d.s("databaseVersion"))
			port := 5432
			if strings.HasPrefix(engine, "mysql") {
				port = 3306
			} else if strings.HasPrefix(engine, "sqlserver") {
				port = 1433
			}
			r.attr("engine", engine)
			r.attr("port", strconv.Itoa(port))
			for _, a := range d.list("ipAddresses") {
				if a.s("type") == "PRIMARY" {
					r.attr("host", a.s("ipAddress"))
				}
			}
			r.flag("backed_up", d.b("settings/backupConfiguration/enabled"))
			mode := d.s("settings/ipConfiguration/sslMode")
			r.flag("tls_only", d.b("settings/ipConfiguration/requireSsl") || mode == "ENCRYPTED_ONLY" || mode == "TRUSTED_CLIENT_CERTIFICATE_REQUIRED")
			pub := d.b("settings/ipConfiguration/ipv4Enabled")
			r.flag("public_address", pub)
			if pub {
				for _, n := range d.list("settings/ipConfiguration/authorizedNetworks") {
					if everyone(n.s("value")) {
						r.Ports = append(r.Ports, Port{From: port, To: port, Proto: "tcp", Source: n.s("value")})
					}
				}
			}
			s.Resources = append(s.Resources, r)
		}
	})
	c.read("databases", "Databases", err)
}

func (c *gcpCollector) gke(ctx context.Context) {
	s := c.s
	v, err := c.Get(ctx, c.api("container", "/v1/projects/"+url.PathEscape(c.p)+"/locations/-/clusters"))
	if !c.read("clusters", "Kubernetes clusters", err) {
		return
	}
	for _, k := range v.list("clusters") {
		r := Resource{ID: "gcp://" + c.p + "/cluster/" + k.s("location") + "/" + k.s("name"), Kind: ResCluster, Name: k.s("name"), Region: k.s("location"), Tags: k.strMap("resourceLabels")}
		r.attr("version", k.s("currentMasterVersion"))
		open := !k.b("privateClusterConfig/enablePrivateEndpoint") && !k.b("masterAuthorizedNetworksConfig/enabled")
		for _, b := range k.list("masterAuthorizedNetworksConfig/cidrBlocks") {
			open = open || everyone(b.s("cidrBlock"))
		}
		r.flag("api_public", open)
		if open {
			r.Ports = []Port{{From: 443, To: 443, Proto: "tcp", Source: "0.0.0.0/0"}}
		}
		r.flag("logged", k.s("loggingService") != "none")
		r.flag("secrets_encrypted", k.s("databaseEncryption/state") == "ENCRYPTED" || k.s("databaseEncryption/currentState") == "CURRENT_STATE_ENCRYPTED")
		r.flag("old_sign_in", k.b("legacyAbac/enabled") || k.s("masterAuth/username") != "" || k.s("masterAuth/clientCertificate") != "")
		acct := k.s("nodeConfig/serviceAccount")
		if acct == "default" || acct == "" {
			if n := s.resource(s.AccountNode()).Attrs["number"]; n != "" {
				acct = n + "-compute@developer.gserviceaccount.com"
				r.flag("default_account", true)
			}
		}
		if acct != "" && !k.b("autopilot/enabled") {
			r.attr("role", "serviceAccount:"+acct)
		}
		s.Resources = append(s.Resources, r)
	}
}

func (c *gcpCollector) secrets(ctx context.Context) {
	s := c.s
	var list []jv
	err := c.list(ctx, c.api("secretmanager", "/v1/projects/"+url.PathEscape(c.p)+"/secrets?pageSize=250"), func(v jv) { list = append(list, v.list("secrets")...) })
	if !c.read("secrets", "Stored secrets", err) {
		return
	}
	for _, x := range list {
		name := last(x.s("name"))
		r := Resource{ID: "gcp://" + c.p + "/secret/" + name, Kind: ResSecret, Name: name, Tags: x.strMap("labels")}
		r.flag("rotated", x.s("rotation/nextRotationTime") != "")
		// The secret itself only says when it was made. Its newest version says
		// when the value changed; this read returns dates, never the value.
		nv, err := c.Get(ctx, c.api("secretmanager", "/v1/projects/"+url.PathEscape(c.p)+"/secrets/"+url.PathEscape(name)+"/versions/latest"))
		if err == nil {
			r.attr("changed", ts(nv.t("createTime")))
		} else if !notFound(err) {
			s.gap("When stored secrets were last changed", err)
		}
		p, err := c.Get(ctx, c.api("secretmanager", "/v1/projects/"+url.PathEscape(c.p)+"/secrets/"+url.PathEscape(name)+":getIamPolicy"))
		if err == nil {
			for _, b := range bindings(p) {
				if b.role != "roles/secretmanager.secretAccessor" && b.role != "roles/secretmanager.admin" {
					continue
				}
				for _, m := range b.members {
					if m == "allUsers" || m == "allAuthenticatedUsers" {
						r.Public, r.PublicWhy = LevelRead, "the role "+b.role+" lets anyone read it"
						continue
					}
					s.access(m, r.ID, LevelRead, "allowed by "+b.role)
				}
			}
		}
		s.Resources = append(s.Resources, r)
	}
}

// gcpAdmin and gcpEscalate name the built-in roles that give full control, or
// a way to it.
var gcpAdmin = map[string]bool{"roles/owner": true, "roles/resourcemanager.projectIamAdmin": true, "roles/iam.securityAdmin": true, "roles/resourcemanager.organizationAdmin": true, "roles/resourcemanager.folderAdmin": true, "roles/resourcemanager.folderIamAdmin": true}

var gcpEscalate = map[string]string{
	"roles/editor":                         "start servers and functions with any service account (roles/editor)",
	"roles/iam.serviceAccountTokenCreator": "sign in as any service account (roles/iam.serviceAccountTokenCreator)",
	"roles/iam.serviceAccountKeyAdmin":     "make keys for any service account (roles/iam.serviceAccountKeyAdmin)",
	"roles/iam.serviceAccountAdmin":        "decide who may act as any service account (roles/iam.serviceAccountAdmin)",
	"roles/iam.organizationRoleAdmin":      "add rights to roles (roles/iam.organizationRoleAdmin)",
	"roles/iam.roleAdmin":                  "add rights to roles (roles/iam.roleAdmin)",
	"roles/deploymentmanager.editor":       "start deployments with the project's own service account (roles/deploymentmanager.editor)",
	"roles/cloudfunctions.admin":           "run code as service accounts (roles/cloudfunctions.admin)",
	"roles/iam.workloadIdentityPoolAdmin":  "let outside systems sign in (roles/iam.workloadIdentityPoolAdmin)",
	"roles/cloudbuild.builds.editor":       "run code as the build service account (roles/cloudbuild.builds.editor)",
}

func (c *gcpCollector) reach() {
	s := c.s
	node := s.AccountNode()
	openEdges(s)
	domains := map[string]int{}
	for _, i := range s.Identities {
		if i.Kind == IDHuman {
			domains[domainOf(i.Email)]++
		}
	}
	home, best := "", 0
	for d, n := range domains {
		if n > best || n == best && d < home {
			home, best = d, n
		}
	}
	for i := range s.Identities {
		id := &s.Identities[i]
		var direct []string
		for _, r := range c.roles[id.ID] {
			role, _, _ := strings.Cut(r, " on the ")
			direct = append(direct, role)
			if gcpAdmin[role] || containsAny(c.custom[role], "resourcemanager.projects.setIamPolicy") {
				id.Admin, id.Standing = true, true
				id.AdminVia = append(id.AdminVia, r)
			} else if e := gcpEscalate[role]; e != "" {
				id.Escalate = append(id.Escalate, e)
			} else if containsAny(c.custom[role], "iam.serviceAccounts.getAccessToken", "iam.serviceAccountKeys.create", "iam.serviceAccounts.actAs") {
				id.Escalate = append(id.Escalate, "act as any service account ("+role+")")
			}
		}
		switch {
		case id.Admin:
			s.access(id.ID, node, LevelAdmin, "administrator through "+joinAnd(id.AdminVia, 2))
		case len(id.Escalate) > 0:
			s.access(id.ID, node, LevelAdmin, "can take over the project: it may "+id.Escalate[0])
		}
		c.supplier(id, direct, home)
	}
	for i := range s.Resources {
		r := &s.Resources[i]
		if role := r.Attrs["role"]; role != "" {
			s.access(r.ID, role, LevelRunsAs, "programs on it use the rights of this service account")
			if s.identity(role) == nil {
				s.Identities = append(s.Identities, gcpIdentity(role))
			}
		}
		switch {
		case r.Kind == ResBucket:
			for _, b := range c.buckets[r.ID] {
				l := gcpStorageLevel(b.role)
				if l == "" {
					continue
				}
				for _, m := range b.members {
					for _, who := range c.expand(m) {
						s.access(who, r.ID, l, "allowed by "+b.role)
					}
				}
			}
			for who, rs := range c.roles {
				for _, x := range rs {
					role, _, _ := strings.Cut(x, " on the ")
					l := gcpStorageLevel(role)
					if l == "" && containsAny(c.custom[role], "storage.objects.get") {
						l = LevelRead
					}
					if l != "" && !gcpAdmin[role] && who != "allUsers" && who != "allAuthenticatedUsers" {
						s.access(who, r.ID, l, "allowed by "+x)
					}
				}
			}
			s.access(node, r.ID, LevelAdmin, "everything in the project")
		case r.Kind == ResSecret:
			for who, rs := range c.roles {
				for _, x := range rs {
					role, _, _ := strings.Cut(x, " on the ")
					if role == "roles/secretmanager.secretAccessor" || role == "roles/secretmanager.admin" || containsAny(c.custom[role], "secretmanager.versions.access") {
						s.access(who, r.ID, LevelRead, "allowed by "+x)
					}
				}
			}
			s.access(node, r.ID, LevelAdmin, "everything in the project")
		case r.Kind == ResDatabase || r.Critical && r.Kind != ResAccount:
			s.access(node, r.ID, LevelAdmin, "everything in the project")
		}
	}
}

// expand turns Google's "everyone who can view the project" into names.
func (c *gcpCollector) expand(m string) []string {
	kind, _, _ := strings.Cut(m, ":")
	want := map[string]string{"projectOwner": "roles/owner", "projectEditor": "roles/editor", "projectViewer": "roles/viewer"}[kind]
	if want == "" {
		if m == "allUsers" || m == "allAuthenticatedUsers" {
			return nil
		}
		return []string{m}
	}
	if want == "roles/owner" {
		return nil // owners reach everything through the project
	}
	var out []string
	for who, rs := range c.roles {
		for _, r := range rs {
			if r == want {
				out = append(out, who)
			}
		}
	}
	return out
}

func containsAny(have []string, want ...string) bool {
	for _, h := range have {
		for _, w := range want {
			if h == w {
				return true
			}
		}
	}
	return false
}

func domainOf(mail string) string {
	return strings.ToLower(mail[strings.LastIndex(mail, "@")+1:])
}

// supplier records identities of other companies that have a role here.
func (c *gcpCollector) supplier(id *Identity, roles []string, home string) {
	if len(roles) == 0 {
		return
	}
	if googleOwn(id.Email) {
		return
	}
	d := domainOf(id.Email)
	level := LevelRead
	for _, r := range roles {
		if id.Admin || len(id.Escalate) > 0 {
			level = LevelAdmin
			break
		}
		if !strings.Contains(strings.ToLower(r), "viewer") && !strings.Contains(strings.ToLower(r), "reader") && !strings.HasSuffix(r, "Reviewer") {
			level = LevelWrite
		}
	}
	take := make([]string, len(c.roles[id.ID])) // one command for each role, whatever its conditions
	for i, r := range c.roles[id.ID] {
		role, where, _ := strings.Cut(r, " on the ")
		on := "projects remove-iam-policy-binding " + c.p
		if org, ok := strings.CutPrefix(where, "organization "); ok {
			on = "organizations remove-iam-policy-binding " + org
		} else if folder, ok := strings.CutPrefix(where, "folder "); ok {
			on = "resource-manager folders remove-iam-policy-binding " + folder
		}
		take[i] = "gcloud " + on + " --member=" + id.ID + " --role=" + role + " --all"
	}
	g := Grant{Key: "member:" + id.ID, App: id.Email, Scopes: roles, Level: level, Admin: id.Admin, LastUsed: id.LastActive,
		Revoke: "In the Google Cloud console open IAM and Admin, IAM, and remove " + id.Email + ", or run: " + strings.Join(take, " && ")}
	switch {
	case id.Kind == IDService && strings.HasSuffix(d, ".iam.gserviceaccount.com"):
		proj := strings.TrimSuffix(d, ".iam.gserviceaccount.com")
		if proj == c.p {
			return
		}
		g.Kind, g.Supplier = "app", "Google Cloud project "+proj
	case id.Kind == IDHuman && home != "" && d != home:
		g.Kind, g.Supplier = "guest", d
		g.Domains = []string{d}
		id.Kind = IDGuest
	default:
		return
	}
	c.s.Grants = append(c.s.Grants, g)
}

func (c *gcpCollector) events(ctx context.Context) {
	since := c.o.since(c.acc).Format(time.RFC3339)
	filter := `timestamp>="` + since + `" AND protoPayload.methodName:"SetIamPolicy"`
	read := func(filter string, f func(jv)) error {
		token := ""
		for page := 0; page < 10; page++ {
			in := map[string]any{"resourceNames": []string{"projects/" + c.p}, "filter": filter, "pageSize": 200, "orderBy": "timestamp desc"}
			if token != "" {
				in["pageToken"] = token
			}
			v, _, err := c.JSON(ctx, http.MethodPost, c.api("logging", "/v2/entries:list"), in)
			if err != nil {
				return err
			}
			for _, e := range v.list("entries") {
				f(e)
			}
			if token = v.s("nextPageToken"); token == "" {
				break
			}
		}
		return nil
	}
	err := read(filter, func(e jv) {
		p := e.at("protoPayload")
		for _, d := range p.list("serviceData/policyDelta/bindingDeltas") {
			role := d.s("role")
			if d.s("action") != "ADD" || !(gcpAdmin[role] || gcpEscalate[role] != "") {
				continue
			}
			m := d.s("member")
			_, name, _ := strings.Cut(m, ":")
			c.s.Events = append(c.s.Events, Event{At: e.t("timestamp"), Kind: EvAdminGrant, Identity: m, Name: name, Actor: p.s("authenticationInfo/principalEmail"),
				IP: p.s("requestMetadata/callerIp"), Client: clip(p.s("requestMetadata/callerSuppliedUserAgent"), 200), Detail: "was given " + role})
		}
	})
	if !c.read("events", "The log of changes", err) {
		return
	}
	for _, a := range c.acc.Config.Agents {
		mail := a[strings.LastIndex(a, ":")+1:]
		if strings.ContainsAny(mail, "\"\\\n") {
			continue
		}
		err := read(`timestamp>="`+since+`" AND protoPayload.authenticationInfo.principalEmail="`+mail+`"`, func(e jv) {
			p := e.at("protoPayload")
			c.s.Events = append(c.s.Events, Event{At: e.t("timestamp"), Kind: EvUse, Identity: "serviceAccount:" + mail, Name: mail, IP: p.s("requestMetadata/callerIp"),
				Client: clip(p.s("requestMetadata/callerSuppliedUserAgent"), 200), Detail: p.s("methodName")})
		})
		c.read("events", "What the agents did", err)
	}
}
