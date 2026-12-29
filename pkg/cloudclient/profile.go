// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/keys"
)

// ProfileFile is the non-secret Cloud profile inside the Kestiro home.
const ProfileFile = "cloud.json"

// Secret names in the key store.
const (
	SecretSession = "cloud-session"
	SecretMachine = "cloud-machine"
)

// Environment variables.
const (
	EnvServer = "KESTIRO_SERVER"
	EnvToken  = "KESTIRO_TOKEN"
	EnvOrg    = "KESTIRO_ORG"
)

// Profile is what this machine remembers about Kestiro Cloud. It holds no
// secrets.
type Profile struct {
	Server string `json:"server"`
	// Signed-in person.
	UserID   string     `json:"user_id,omitempty"`
	Email    string     `json:"email,omitempty"`
	SignedIn *time.Time `json:"signed_in_at,omitempty"`
	OrgID    string     `json:"org_id,omitempty"`
	OrgName  string     `json:"org_name,omitempty"`
	OrgSlug  string     `json:"org_slug,omitempty"`
	OrgRole  string     `json:"org_role,omitempty"`
	// Linked machine (Guard on this computer).
	MachineID    string      `json:"machine_id,omitempty"`
	MachineName  string      `json:"machine_name,omitempty"`
	MachineOrgID string      `json:"machine_org_id,omitempty"`
	MachineOrg   string      `json:"machine_org_name,omitempty"`
	LinkedAt     *time.Time  `json:"linked_at,omitempty"`
	SigningKey   *SigningKey `json:"policy_signing_key,omitempty"`
}

// LoadProfile reads the profile from home; a missing file is an empty
// profile.
func LoadProfile(home string) (*Profile, error) {
	b, err := core.ReadFile(filepath.Join(home, ProfileFile))
	if errors.Is(err, fs.ErrNotExist) {
		return &Profile{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the Cloud profile: %w", err)
	}
	var p Profile
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("the Cloud profile %s is damaged; delete it and sign in again: %w", filepath.Join(home, ProfileFile), err)
	}
	return &p, nil
}

// Save writes the profile with mode 0600 (atomically).
func (p *Profile) Save(home string) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", home, err)
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(home, ".cloud-*.json")
	if err != nil {
		return fmt.Errorf("save the Cloud profile: %w", err)
	}
	name := tmp.Name()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("save the Cloud profile: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := core.ReplaceFile(name, filepath.Join(home, ProfileFile)); err != nil {
		os.Remove(name)
		return fmt.Errorf("save the Cloud profile: %w", err)
	}
	return os.Chmod(filepath.Join(home, ProfileFile), 0o600)
}

// ClearPerson forgets the signed-in person (the machine link stays).
func (p *Profile) ClearPerson() {
	p.UserID, p.Email, p.SignedIn = "", "", nil
	p.OrgID, p.OrgName, p.OrgSlug, p.OrgRole = "", "", "", ""
}

// SecretStore keeps the session and machine credential.
type SecretStore interface {
	Get(name string) (string, error)
	Set(name, value string) error
	Delete(name string) error
}

// ErrNoSecret means nothing is stored under that name.
var ErrNoSecret = errors.New("not stored")

// KeyStore stores Cloud secrets in the system keychain or the encrypted key
// file (pkg/keys), never in plain text.
func KeyStore(ks *keys.Store) SecretStore { return keyStore{ks} }

type keyStore struct{ ks *keys.Store }

func (k keyStore) Get(name string) (string, error) {
	v, _, err := k.ks.Lookup(name)
	if errors.Is(err, keys.ErrNotFound) {
		return "", ErrNoSecret
	}
	return v, err
}

func (k keyStore) Set(name, value string) error { return k.ks.Set(name, value) }
func (k keyStore) Delete(name string) error     { return k.ks.Delete(name) }

// MemoryStore keeps secrets in memory (tests and one-off runs).
type MemoryStore struct {
	mu sync.Mutex
	m  map[string]string
}

// Get implements SecretStore.
func (s *MemoryStore) Get(name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[name]
	if !ok {
		return "", ErrNoSecret
	}
	return v, nil
}

// Set implements SecretStore.
func (s *MemoryStore) Set(name, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]string{}
	}
	s.m[name] = value
	return nil
}

// Delete implements SecretStore.
func (s *MemoryStore) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, name)
	return nil
}

// Env reads environment variables (os.Getenv when nil).
type Env func(string) string

func (e Env) get(k string) string {
	if e == nil {
		return os.Getenv(k)
	}
	return e(k)
}

// ServerFor picks the server: flag, then KESTIRO_SERVER, then the profile,
// then the default.
func ServerFor(flag string, p *Profile, env Env) string {
	for _, v := range []string{flag, env.get(EnvServer), p.Server} {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return DefaultServer
}

// ErrNotSignedIn is returned when no session or token is available.
var ErrNotSignedIn = core.Usage("not signed in to Kestiro Cloud. Run: kestiro cloud login (or set KESTIRO_TOKEN)")

// PersonClient returns a client for the signed-in person (KESTIRO_TOKEN
// wins over the stored session).
func PersonClient(ctx context.Context, server string, secrets SecretStore, env Env) (*Client, error) {
	c, err := New(server)
	if err != nil {
		return nil, err
	}
	if tok := strings.TrimSpace(env.get(EnvToken)); tok != "" {
		c.Token = tok
		return c, nil
	}
	tok, err := secrets.Get(SecretSession)
	if errors.Is(err, ErrNoSecret) || (err == nil && tok == "") {
		return nil, ErrNotSignedIn
	}
	if err != nil {
		return nil, fmt.Errorf("read the stored session: %w", err)
	}
	c.Token = tok
	return c, nil
}

// errNoOrg says how to choose the organization on a computer and in a build.
var errNoOrg = core.Usage("no organization chosen. Run: kestiro cloud org use <name>. In a build, set KESTIRO_ORG to the short name or id of your organization")

// OrgFor picks the organization: KESTIRO_ORG, then the profile. KESTIRO_ORG
// is returned as it was written unless it names the profile's organization;
// use Client.Organization to have a short name looked up.
func OrgFor(p *Profile, env Env) (string, error) {
	if v := strings.TrimSpace(env.get(EnvOrg)); v != "" {
		if p.OrgID != "" && (strings.EqualFold(v, p.OrgSlug) || strings.EqualFold(v, p.OrgID)) {
			return p.OrgID, nil
		}
		return v, nil
	}
	if p.OrgID != "" {
		return p.OrgID, nil
	}
	return "", errNoOrg
}

// Organization picks the organization and returns its id: KESTIRO_ORG (a
// short name, a name or an id), then the profile, then, for an API token,
// the organization the token belongs to.
func (c *Client) Organization(ctx context.Context, p *Profile, env Env) (string, error) {
	want, err := OrgFor(p, env)
	token := strings.HasPrefix(c.Token, "kst_")
	if (err == nil && (want == p.OrgID || orgID.MatchString(want))) || (err != nil && !token) {
		return want, err
	}
	orgs, lerr := c.Orgs(ctx)
	if lerr != nil {
		if err != nil {
			return "", err
		}
		if StatusOf(lerr) == http.StatusNotFound {
			return want, nil // a server without this list wants the id
		}
		return "", fmt.Errorf("look up the organization %q (KESTIRO_ORG): %w", want, lerr)
	}
	if err != nil { // a token and nothing chosen
		if len(orgs) == 1 {
			return orgs[0].ID, nil
		}
		return "", err
	}
	o, err := MatchOrg(orgs, want)
	if err != nil {
		return "", err
	}
	return o.ID, nil
}

var orgID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// MatchOrg finds an organization by its id, short name or name.
func MatchOrg(orgs []Org, ref string) (*Org, error) {
	ref = strings.TrimSpace(ref)
	var hits []*Org
	for i := range orgs {
		o := &orgs[i]
		if o.ID == ref || strings.EqualFold(o.Slug, ref) {
			return o, nil
		}
		if strings.EqualFold(o.Name, ref) {
			hits = append(hits, o)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		names := make([]string, 0, len(orgs))
		for _, o := range orgs {
			names = append(names, o.Slug)
		}
		if len(names) == 0 {
			return nil, core.Usage("you are not a member of any organization")
		}
		return nil, core.Usage("no organization matches %q. Yours: %s", ref, strings.Join(names, ", "))
	}
	return nil, core.Usage("more than one organization is called %q; use its short name or id (kestiro cloud org list)", ref)
}
