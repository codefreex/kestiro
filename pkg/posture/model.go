// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package posture reads the accounts a company runs on (cloud accounts,
// sign-in directories, GitHub organizations and databases) with read-only
// access, and reports what is wrong: public storage, open networks, old keys,
// administrators without a second step, access given to other companies,
// personal data that too many can read, and the ways an attacker could go from
// one to the next.
//
// Nothing in this package can change an account. Every request goes through
// Client, which refuses calls that are not on the list of reads.
package posture

import (
	"sort"
	"strings"
	"time"
)

// Provider is a kind of account.
type Provider string

const (
	AWS       Provider = "aws"
	GCP       Provider = "gcp"
	Azure     Provider = "azure"
	Entra     Provider = "entra"
	Workspace Provider = "google_workspace"
	Okta      Provider = "okta"
	GitHub    Provider = "github"
	Database  Provider = "database"
)

// Providers lists every kind of account in the order they are shown.
var Providers = []Provider{AWS, GCP, Azure, Entra, Workspace, Okta, GitHub, Database}

// Label is the name people know the provider by.
func (p Provider) Label() string {
	switch p {
	case AWS:
		return "AWS"
	case GCP:
		return "Google Cloud"
	case Azure:
		return "Azure"
	case Entra:
		return "Microsoft Entra"
	case Workspace:
		return "Google directory"
	case Okta:
		return "Okta"
	case GitHub:
		return "GitHub"
	case Database:
		return "Database"
	}
	return string(p)
}

// Area is cloud, identity or data.
func (p Provider) Area() string {
	switch p {
	case AWS, GCP, Azure:
		return "cloud"
	case Database:
		return "data"
	}
	return "identity"
}

// RefName says what the provider calls the id of an account.
func (p Provider) RefName() string {
	switch p {
	case AWS:
		return "Account number"
	case GCP:
		return "Project ID"
	case Azure:
		return "Subscription ID"
	case Entra:
		return "Directory ID"
	case Workspace:
		return "Main domain"
	case Okta:
		return "Okta address"
	case GitHub:
		return "Organization name"
	case Database:
		return "Database"
	}
	return "Account"
}

// ParseProvider accepts the names people use.
func ParseProvider(s string) (Provider, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "aws", "amazon":
		return AWS, true
	case "gcp", "google", "google-cloud", "google_cloud":
		return GCP, true
	case "azure":
		return Azure, true
	case "entra", "azure-ad", "microsoft", "microsoft-entra":
		return Entra, true
	case "google_workspace", "google-workspace", "workspace", "gsuite":
		return Workspace, true
	case "okta":
		return Okta, true
	case "github":
		return GitHub, true
	case "database", "postgres", "postgresql", "mysql", "db":
		return Database, true
	}
	return "", false
}

// Config is what Kestiro needs to know to sign in. It holds no secrets: those
// are in the key store under SecretName.
type Config struct {
	// AWS
	RoleARN    string   `json:"role_arn,omitempty"`
	ExternalID string   `json:"external_id,omitempty"`
	Profile    string   `json:"profile,omitempty"`
	Regions    []string `json:"regions,omitempty"`
	// Google Cloud: the read-only service account to act as.
	Impersonate string `json:"impersonate,omitempty"`
	// Azure, Entra, Okta: the app that signs in, and its directory.
	ClientID  string `json:"client_id,omitempty"`
	Directory string `json:"directory,omitempty"`
	// Google Workspace: the administrator the service account reads as.
	AdminEmail string `json:"admin_email,omitempty"`
	// UseCLI signs in with the vendor's own command line tool on this computer.
	UseCLI bool `json:"use_cli,omitempty"`
	// BaseURL replaces the vendor's address (a company server or a test).
	BaseURL string `json:"base_url,omitempty"`

	// ChangeWindow is when new administrators are expected, for example
	// "Mon-Fri 09:00-17:00 Europe/Berlin". Empty means no window is set.
	ChangeWindow string `json:"change_window,omitempty"`
	// Agents names the identities that software agents use.
	Agents []string `json:"agents,omitempty"`
	// AgentHosts lists where each agent identity is expected to work from:
	// addresses, address ranges or host names.
	AgentHosts map[string][]string `json:"agent_hosts,omitempty"`
	// Critical lists the systems that matter most, by id or name.
	Critical []string `json:"critical,omitempty"`
	// SampleData turns the search for personal data on for this account.
	SampleData bool `json:"sample_data,omitempty"`
}

// Status of the last check of an account.
const (
	StatusNever   = "never"
	StatusOK      = "ok"
	StatusPartial = "partial"
	StatusFailed  = "failed"
)

// Account is one connected account.
type Account struct {
	ID       string   `json:"id"`
	Provider Provider `json:"provider"`
	Name     string   `json:"name"`
	// Ref is the vendor's own id: account number, project, subscription,
	// directory, domain, organization.
	Ref    string `json:"ref"`
	Config Config `json:"config"`
	// Owner gets the findings that name no other owner.
	Owner string `json:"owner"`
	// Code is a folder with the Terraform that manages this account.
	Code      string `json:"code"`
	ProjectID string `json:"project_id"`
	// EveryHours is how often it is checked by itself; 0 is only by hand.
	EveryHours  int       `json:"every_hours"`
	CreatedAt   time.Time `json:"created_at"`
	LastCheckAt time.Time `json:"last_check_at,omitzero"`
	Status      string    `json:"status"`
	LastError   string    `json:"last_error"`
	// Open is how many findings the last check saw.
	Open int `json:"open"`
}

// SecretName is the name of the account's secret in the key store.
func (a Account) SecretName() string {
	return "posture-" + strings.ToLower(strings.ReplaceAll(a.ID, "_", "-"))
}

// Due reports whether the account should be checked now.
func (a Account) Due(now time.Time) bool {
	return a.EveryHours > 0 && !now.Before(a.LastCheckAt.Add(time.Duration(a.EveryHours)*time.Hour))
}

// Kinds of resources.
const (
	ResAccount  = "account"
	ResBucket   = "bucket"
	ResDatabase = "database"
	ResTable    = "table"
	ResServer   = "server"
	ResFirewall = "firewall"
	ResDisk     = "disk"
	ResSnapshot = "snapshot"
	ResKey      = "key"
	ResVault    = "vault"
	ResSecret   = "secret"
	ResCluster  = "cluster"
	ResFunction = "function"
	ResNetwork  = "network"
	ResRepo     = "repository"
)

// Port is a range of ports that is open to everyone on the internet.
type Port struct {
	From  int    `json:"from"`
	To    int    `json:"to"`
	Proto string `json:"proto"`
	// Source is the address range it is open to.
	Source string `json:"source"`
}

// Resource is one thing in an account.
type Resource struct {
	ID     string            `json:"id"`
	Kind   string            `json:"kind"`
	Name   string            `json:"name"`
	Region string            `json:"region,omitempty"`
	Tags   map[string]string `json:"tags,omitempty"`
	Owner  string            `json:"owner,omitempty"`
	// Critical marks a system the company cannot do without.
	Critical bool `json:"critical,omitempty"`
	// Public is read or write when anyone can use it without signing in.
	Public    string `json:"public,omitempty"`
	PublicWhy string `json:"public_why,omitempty"`
	// Ports open to the internet.
	Ports []Port `json:"ports,omitempty"`
	// Flags are yes/no facts that were read. A fact that could not be read is
	// absent, so that nothing is reported about it.
	Flags map[string]bool `json:"flags,omitempty"`
	// Attrs are other facts (host names, versions).
	Attrs map[string]string `json:"attrs,omitempty"`
}

func (r *Resource) flag(name string, v bool) {
	if r.Flags == nil {
		r.Flags = map[string]bool{}
	}
	r.Flags[name] = v
}

func (r *Resource) attr(name, v string) {
	if v == "" {
		return
	}
	if r.Attrs == nil {
		r.Attrs = map[string]string{}
	}
	r.Attrs[name] = v
}

// is and isNot answer only for facts that were read.
func (r *Resource) is(name string) bool    { v, ok := r.Flags[name]; return ok && v }
func (r *Resource) isNot(name string) bool { v, ok := r.Flags[name]; return ok && !v }

// Kinds of identities.
const (
	IDHuman   = "person"
	IDService = "service"
	IDApp     = "app"
	IDAgent   = "agent"
	IDRole    = "role"
	IDGroup   = "group"
	IDGuest   = "guest"
)

// Second steps at sign-in.
const (
	MFAUnknown = ""
	MFANone    = "none"
	MFAWeak    = "weak"   // codes by text message, app codes, push
	MFAStrong  = "strong" // security keys and passkeys: cannot be phished
	MFASome    = "some"   // there is one, but the vendor does not say which kind
)

// Key is a long-lived credential of an identity.
type Key struct {
	ID       string    `json:"id"` // never the secret part
	Kind     string    `json:"kind"`
	Created  time.Time `json:"created,omitzero"`
	LastUsed time.Time `json:"last_used,omitzero"`
	Expires  time.Time `json:"expires,omitzero"`
	// NeverUsed is set when the vendor says so.
	NeverUsed bool `json:"never_used,omitempty"`
	Active    bool `json:"active"`
	// Weak says why the key itself is weak (for example too short).
	Weak string `json:"weak,omitempty"`
}

// short is the id as people see it in a finding. The number of an AWS key is no
// secret, but tools that look for keys take it for one, so only its end is
// shown.
func (k Key) short() string {
	if len(k.ID) == 20 && (strings.HasPrefix(k.ID, "AKIA") || strings.HasPrefix(k.ID, "ASIA")) {
		return "ending in " + k.ID[14:]
	}
	return k.ID
}

// Identity is a person, a program or a role that can do things.
type Identity struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
	// Active is false for a disabled or suspended account.
	Active bool `json:"active"`
	Admin  bool `json:"admin,omitempty"`
	// AdminVia are the roles or policies that give the rights.
	AdminVia []string `json:"admin_via,omitempty"`
	// Standing is true for rights that are always on, not only when asked for.
	Standing bool `json:"standing,omitempty"`
	// Escalate names the rights that let it make itself an administrator.
	Escalate   []string  `json:"escalate,omitempty"`
	Root       bool      `json:"root,omitempty"`
	Password   bool      `json:"password,omitempty"`
	MFA        string    `json:"mfa,omitempty"`
	Created    time.Time `json:"created,omitzero"`
	LastActive time.Time `json:"last_active,omitzero"`
	// ActivityKnown is true when the vendor reports the last use, so that an
	// empty LastActive means never.
	ActivityKnown bool   `json:"activity_known,omitempty"`
	Keys          []Key  `json:"keys,omitempty"`
	Owner         string `json:"owner,omitempty"`
	// Trust says who else may act as a role.
	Trust string            `json:"trust,omitempty"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

func (i *Identity) setAttr(k, v string) {
	if v == "" {
		return
	}
	if i.Attrs == nil {
		i.Attrs = map[string]string{}
	}
	i.Attrs[k] = v
}

// Levels of access.
const (
	LevelRead    = "read"
	LevelWrite   = "write"
	LevelAdmin   = "admin"
	LevelAssume  = "act_as"
	LevelRunsAs  = "runs_as"
	LevelNetwork = "network"
	LevelMember  = "member"
	LevelHolds   = "holds"
)

// Access is one way from one identity or resource to another.
type Access struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Level string `json:"level"`
	Why   string `json:"why"`
}

// Internet is the id of everyone on the internet in Access.
const Internet = "internet"

// Grant is access that another company or its app has.
type Grant struct {
	// Key identifies the grant inside the account.
	Key      string    `json:"key"`
	Supplier string    `json:"supplier"`
	App      string    `json:"app"`
	Kind     string    `json:"kind"` // app, consent, token, role, installation, webhook, guest
	Scopes   []string  `json:"scopes,omitempty"`
	Level    string    `json:"level"`
	Who      []string  `json:"who,omitempty"` // people who agreed, or empty for the whole company
	Admin    bool      `json:"admin,omitempty"`
	Created  time.Time `json:"created,omitzero"`
	LastUsed time.Time `json:"last_used,omitzero"`
	Expires  time.Time `json:"expires,omitzero"`
	// CanExpire is false for kinds of access that have no end date.
	CanExpire bool     `json:"can_expire,omitempty"`
	Verified  *bool    `json:"verified,omitempty"` // the vendor checked who the publisher is
	Domains   []string `json:"domains,omitempty"`
	Reaches   []string `json:"reaches,omitempty"` // ids of resources
	Revoke    string   `json:"revoke"`
	Note      string   `json:"note,omitempty"`
}

// Kinds of events.
const (
	EvSignIn     = "sign_in"
	EvSignInFail = "sign_in_failed"
	EvPush       = "push_sent"
	EvPushDenied = "push_denied"
	EvPushOK     = "push_approved"
	EvAdminGrant = "admin_grant"
	EvUse        = "use"
)

// Event is one entry of a sign-in or change log.
type Event struct {
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`
	Identity string    `json:"identity"` // id, or the name when no id is known
	Name     string    `json:"name"`
	IP       string    `json:"ip,omitempty"`
	Country  string    `json:"country,omitempty"`
	City     string    `json:"city,omitempty"`
	Lat      float64   `json:"lat,omitempty"`
	Lon      float64   `json:"lon,omitempty"`
	HasPlace bool      `json:"has_place,omitempty"`
	Session  string    `json:"session,omitempty"`
	Client   string    `json:"client,omitempty"`
	Network  string    `json:"network,omitempty"`
	Actor    string    `json:"actor,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// Gap says what could not be read, so that silence is never taken for safety.
type Gap struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

// Snapshot is what one check of an account saw.
type Snapshot struct {
	AccountID  string            `json:"account_id"`
	Provider   Provider          `json:"provider"`
	Ref        string            `json:"ref"`
	Name       string            `json:"name"`
	TakenAt    time.Time         `json:"taken_at"`
	Resources  []Resource        `json:"resources"`
	Identities []Identity        `json:"identities"`
	Grants     []Grant           `json:"grants"`
	Access     []Access          `json:"access"`
	Events     []Event           `json:"events"`
	Gaps       []Gap             `json:"gaps"`
	Facts      map[string]string `json:"facts,omitempty"`
	// Read lists the areas that were read completely. Findings of an area
	// close by themselves only when it was.
	Read map[string]bool `json:"read,omitempty"`
	// Calls is how many reads were made.
	Calls int `json:"calls"`
	// Data is where sensitive data was found, Issues is what is wrong.
	Data   []DataHit `json:"data,omitempty"`
	Issues []Issue   `json:"issues,omitempty"`
}

func newSnapshot(a Account, now time.Time) *Snapshot {
	return &Snapshot{AccountID: a.ID, Provider: a.Provider, Ref: a.Ref, Name: a.Name, TakenAt: now.UTC(),
		Facts: map[string]string{}, Read: map[string]bool{}}
}

func (s *Snapshot) gap(what string, err error) {
	why := "it could not be read"
	if err != nil {
		why = plainError(err)
	}
	for _, g := range s.Gaps {
		if g.What == what && g.Why == why {
			return
		}
	}
	s.Gaps = append(s.Gaps, Gap{What: what, Why: why})
}

// done records that an area was read, or why not.
func (s *Snapshot) done(area, what string, err error) bool {
	if err != nil {
		s.gap(what, err)
		s.Read[area] = false
		return false
	}
	if _, seen := s.Read[area]; !seen {
		s.Read[area] = true
	}
	return true
}

func (s *Snapshot) access(from, to, level, why string) {
	if from == "" || to == "" || from == to {
		return
	}
	s.Access = append(s.Access, Access{From: from, To: to, Level: level, Why: why})
}

// AccountNode is the id of the account itself, which administrators control.
func (s *Snapshot) AccountNode() string { return string(s.Provider) + "://" + s.Ref }

func (s *Snapshot) resource(id string) *Resource {
	for i := range s.Resources {
		if s.Resources[i].ID == id {
			return &s.Resources[i]
		}
	}
	return nil
}

func (s *Snapshot) identity(id string) *Identity {
	for i := range s.Identities {
		if s.Identities[i].ID == id {
			return &s.Identities[i]
		}
	}
	return nil
}

// NameOf gives a readable name for an id of the snapshot.
func (s *Snapshot) NameOf(id string) string {
	if id == Internet {
		return "Anyone on the internet"
	}
	if id == s.AccountNode() {
		return s.Provider.Label() + " account " + orElse(s.Name, s.Ref)
	}
	if r := s.resource(id); r != nil {
		return r.Name
	}
	if i := s.identity(id); i != nil {
		return orElse(i.Name, i.Email)
	}
	return id
}

// tidy puts everything in a stable order and marks the critical systems.
func (s *Snapshot) tidy(a Account) {
	crit := lowerSet(a.Config.Critical)
	for i := range s.Resources {
		r := &s.Resources[i]
		if r.Owner == "" {
			r.Owner = ownerOf(r.Tags)
		}
		if crit[strings.ToLower(r.ID)] || crit[strings.ToLower(r.Name)] || criticalTag(r.Tags) {
			r.Critical = true
		}
	}
	sort.SliceStable(s.Resources, func(i, j int) bool { return s.Resources[i].ID < s.Resources[j].ID })
	agents := lowerSet(a.Config.Agents)
	for i := range s.Identities {
		id := &s.Identities[i]
		if agents[strings.ToLower(id.ID)] || agents[strings.ToLower(id.Name)] || id.Email != "" && agents[strings.ToLower(id.Email)] {
			// A person's account that an agent uses stays a person's
			// account: that is the weakness to report.
			id.setAttr("agent", "yes")
			if id.Kind == IDService || id.Kind == IDApp {
				id.Kind = IDAgent
			}
		}
	}
	sort.SliceStable(s.Identities, func(i, j int) bool { return s.Identities[i].ID < s.Identities[j].ID })
	seen := map[Access]bool{}
	out := s.Access[:0]
	for _, e := range s.Access {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	s.Access = out
	sort.SliceStable(s.Access, func(i, j int) bool {
		x, y := s.Access[i], s.Access[j]
		if x.From != y.From {
			return x.From < y.From
		}
		if x.To != y.To {
			return x.To < y.To
		}
		return x.Level < y.Level
	})
	sort.SliceStable(s.Grants, func(i, j int) bool { return s.Grants[i].Key < s.Grants[j].Key })
	sort.SliceStable(s.Events, func(i, j int) bool { return s.Events[i].At.Before(s.Events[j].At) })
}

func lowerSet(l []string) map[string]bool {
	m := map[string]bool{}
	for _, v := range l {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			m[v] = true
		}
	}
	return m
}

// ownerTags are the tag names companies use for the owner of a resource.
var ownerTags = []string{"owner", "owner-email", "owneremail", "contact", "team", "service-owner", "maintainer", "responsible", "cost-owner"}

func ownerOf(tags map[string]string) string {
	low := map[string]string{}
	for k, v := range tags {
		low[strings.ToLower(strings.NewReplacer("_", "-", " ", "-", ":", "-").Replace(k))] = strings.TrimSpace(v)
	}
	for _, t := range ownerTags {
		if v := low[t]; v != "" {
			return v
		}
	}
	return ""
}

func criticalTag(tags map[string]string) bool {
	for k, v := range tags {
		k, v = strings.ToLower(k), strings.ToLower(strings.TrimSpace(v))
		switch k {
		case "critical", "crown-jewel", "crown_jewel":
			if v == "" || v == "true" || v == "yes" || v == "1" {
				return true
			}
		case "criticality", "business-criticality", "business_criticality", "tier":
			if v == "critical" || v == "high" || v == "tier-0" || v == "tier0" || v == "0" {
				return true
			}
		}
	}
	return false
}

func orElse(s, other string) string {
	if strings.TrimSpace(s) == "" {
		return other
	}
	return s
}
