// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/ti"
)

// Keys is the key store that holds the sign-ins of the accounts.
type Keys interface {
	Set(name, secret string) error
	Delete(name string) error
	Lookup(name string, env ...string) (secret, source string, err error)
}

// Setting is what Open needs to know about this computer.
type Setting struct {
	DB       *store.DB
	Findings *findings.Store
	// Home is the folder of Kestiro.
	Home  string
	Actor string
	Keys  Keys
	// GitHubToken is the GitHub sign-in a person already connected; nil when
	// there is none.
	GitHubToken func(ctx context.Context) (string, error)
	HTTP        *http.Client
	Now         func() time.Time
	Progress    func(string)
}

// Open puts the engine together the same way for the command line and the
// console.
func Open(s Setting) *Engine {
	return &Engine{
		Store: &Store{DB: s.DB, Now: s.Now}, Findings: s.Findings, Dir: s.Home, Actor: s.Actor, Progress: s.Progress, keys: s.Keys,
		Signer: func(context.Context) (*evidence.Signer, error) {
			return evidence.LoadOrCreateSigner(filepath.Join(s.Home, "keys"))
		},
		Options: Options{HTTP: s.HTTP, Now: s.Now, GitHubToken: s.GitHubToken, AgentLogins: AgentLoginsFrom(s.DB.DB), Secret: func(_ context.Context, name string) (string, error) {
			if s.Keys == nil {
				return "", nil
			}
			v, _, err := s.Keys.Lookup(name)
			if errors.Is(err, keys.ErrNotFound) {
				return "", nil
			}
			return v, err
		}},
	}
}

// Ownership is the proof of ownership through the connected accounts.
func (e *Engine) Ownership() *CloudProof {
	return &CloudProof{Store: e.Store, Options: e.Options, Verified: func(ctx context.Context) ([]assets.Asset, error) {
		l, err := assets.New(e.Store.DB).List(ctx)
		if err != nil {
			return nil, err
		}
		mid, err := assets.MachineID()
		if err != nil {
			return nil, err
		}
		var out []assets.Asset
		for _, a := range l {
			if a.Kind == assets.KindCloudAccount && a.StatusAt(e.Store.now(), mid) == assets.StatusVerified {
				out = append(out, a)
			}
		}
		return out, nil
	}}
}

// Scoped allows only accounts whose ownership is proven right now.
func Scoped(db *store.DB, opts ...assets.Option) Scope {
	return func(ctx context.Context, target string) error {
		_, err := assets.New(db).ScopeCheck(ctx, target, append([]assets.Option{assets.WithRecheck()}, opts...)...)
		return err
	}
}

// ConnectWithKey connects an account and keeps its sign-in in the key store.
func (e *Engine) ConnectWithKey(ctx context.Context, a Account, secret string) (Account, error) {
	return e.Connect(ctx, a, secret, func(_ context.Context, name, value string) error {
		if e.keys == nil {
			return errors.New("there is no key store to keep the sign-in in")
		}
		return e.keys.Set(name, value)
	})
}

// Disconnect forgets an account, what was read from it, and its sign-in. The
// findings stay, because they are still true until somebody repairs them.
func (e *Engine) Disconnect(ctx context.Context, ref string) (Account, error) {
	a, err := e.Store.Account(ctx, ref)
	if err != nil {
		return a, err
	}
	if !e.lock(a.ID) {
		return a, ErrBusy
	}
	defer e.unlock(a.ID)
	if e.keys != nil {
		if err := e.keys.Delete(a.SecretName()); err != nil && !errors.Is(err, keys.ErrNotFound) {
			return a, err
		}
	}
	if err := e.Store.DeleteAccount(ctx, a.ID); err != nil {
		return a, err
	}
	// The records say what the account looked like, so they go too. A proof
	// that belongs to a finding stays with the finding.
	records, _ := filepath.Glob(filepath.Join(e.proofDir(a), "check-*"))
	for _, d := range records {
		if err := os.RemoveAll(d); err != nil {
			return a, err
		}
	}
	_ = os.Remove(e.proofDir(a)) // only when it is empty now
	return a, nil
}

// OfFinding returns the account a finding is about, or false.
func (e *Engine) OfFinding(ctx context.Context, f *findings.Finding) (Account, bool, error) {
	if f == nil || f.Kind != "config" || !strings.Contains(f.Location.File, "://") {
		return Account{}, false, nil
	}
	accs, err := e.Store.Accounts(ctx)
	if err != nil {
		return Account{}, false, err
	}
	for _, a := range accs {
		root := string(a.Provider) + "://" + a.Ref
		if l := f.Location.File; l == root || strings.HasPrefix(l, root+"/") || strings.HasPrefix(l, root+"#") {
			return a, true, nil
		}
	}
	return Account{}, false, nil
}

// Problem turns the errors of this package into ones with an exit code.
func Problem(err error) error {
	if errors.Is(err, ErrNoAccount) || errors.Is(err, ErrBusy) || errors.Is(err, ErrNoBreach) || errors.Is(err, ErrNotInCode) {
		return core.Usage("%v", err)
	}
	return err
}

// GitHubSignIn finds the GitHub token that is already there: the one connected
// in Kestiro, or the one in the environment that GitHub's own tool uses.
func GitHubSignIn(getenv func(string) string, connected func(context.Context, codehost.Kind) (codehost.Account, bool)) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if a, ok := connected(ctx, codehost.GitHub); ok && a.Token != "" {
			return a.Token, nil
		}
		for _, n := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
			if v := strings.TrimSpace(getenv(n)); v != "" {
				return v, nil
			}
		}
		return "", nil
	}
}

// Breach records a break-in at a supplier, and makes a finding of every right
// that the supplier still has.
func (e *Engine) Breach(ctx context.Context, b Breach) (Breach, error) {
	nb, err := e.Store.AddBreach(ctx, b)
	if err != nil {
		return nb, err
	}
	return nb, e.breachesChanged(ctx)
}

// CloseBreach says that a break-in was dealt with, and closes its findings.
func (e *Engine) CloseBreach(ctx context.Context, id string) error {
	if err := e.Store.CloseBreach(ctx, id, e.Actor); err != nil {
		return err
	}
	return e.breachesChanged(ctx)
}

// News reads the public list of break-ins and keeps what is about suppliers
// that have access.
func (e *Engine) News(ctx context.Context, feed string) ([]Breach, error) {
	l, err := e.Store.UpdateBreaches(ctx, e.Options, feed)
	if len(l) > 0 {
		err = errors.Join(err, e.breachesChanged(ctx))
	}
	return l, err
}

func (e *Engine) breachesChanged(ctx context.Context) error {
	bs, err := e.Store.Breaches(ctx, false)
	if err != nil {
		return err
	}
	snaps, err := e.Store.Snapshots(ctx)
	if err != nil {
		return err
	}
	for _, sn := range snaps {
		a, err := e.Store.Account(ctx, sn.AccountID)
		if err != nil {
			return err
		}
		var keep []Issue
		for _, i := range sn.Issues {
			if i.Check != "supplier-breach" {
				keep = append(keep, i)
			}
		}
		now := breachIssues(sn, a, bs)
		if len(now) == 0 && len(keep) == len(sn.Issues) {
			continue
		}
		// A check that runs now sees the change by itself.
		if !e.lock(a.ID) {
			continue
		}
		sn.Issues = append(keep, now...)
		err = e.record(ctx, a, sn, nil)
		e.unlock(a.ID)
		if err != nil {
			return err
		}
	}
	return nil
}

// Unsearched is an account whose stored data Kestiro may not look at, or could
// not look at completely.
type Unsearched struct {
	AccountID string   `json:"account_id"`
	Provider  Provider `json:"provider"`
	Name      string   `json:"name"`
	Ref       string   `json:"ref"`
	// Why is set when the search is on but did not see everything.
	Why string `json:"why"`
}

// sampleGap is why the search for sensitive data is not complete, or "".
func sampleGap(sn *Snapshot) string {
	if sn == nil {
		return "the account was not checked yet"
	}
	read, tried := sn.Read["data"]
	if read {
		return ""
	}
	for _, g := range sn.Gaps {
		if strings.HasPrefix(g.What, "Samples of ") {
			return g.Why
		}
	}
	if !tried {
		return "the account was not checked since the search was turned on"
	}
	return "it could not be read"
}

// DataPlaces lists where sensitive data was found in all accounts, places that
// are open to everyone first, and the accounts that were not searched.
func (e *Engine) DataPlaces(ctx context.Context) ([]DataPlace, []Unsearched, error) {
	accs, err := e.Store.Accounts(ctx)
	if err != nil {
		return nil, nil, err
	}
	snaps, err := e.Store.Snapshots(ctx)
	if err != nil {
		return nil, nil, err
	}
	places, off := []DataPlace{}, []Unsearched{}
	last := map[string]*Snapshot{}
	for _, sn := range snaps {
		places = append(places, Places(sn)...)
		last[sn.AccountID] = sn
	}
	for _, a := range accs {
		if !a.Provider.HoldsData() {
			continue
		}
		why := ""
		if a.Config.SampleData {
			if why = sampleGap(last[a.ID]); why == "" {
				continue
			}
		}
		off = append(off, Unsearched{a.ID, a.Provider, a.Name, a.Ref, why})
	}
	slices.SortStableFunc(places, func(a, b DataPlace) int {
		if a.Public != b.Public {
			if a.Public {
				return -1
			}
			return 1
		}
		return cmp.Compare(len(b.Readers), len(a.Readers))
	})
	return places, off, nil
}

// PackSecret brings a secret into the form that is kept in the key store.
func PackSecret(p Provider, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw != "" && p == AWS {
		// The two halves come as KEY_ID|SECRET_KEY, on two lines, or as the
		// file that AWS offers for download.
		w := strings.FieldsFunc(strings.TrimPrefix(raw, "\ufeff"), func(r rune) bool { return strings.ContainsRune("|, \t\r\n", r) })
		if n := len(w); n > 2 && strings.EqualFold(strings.Join(w[:n-2], " "), "Access key ID Secret access key") {
			w = w[n-2:]
		}
		if len(w) != 2 {
			return "", errors.New("give the key ID and the secret key with a | between them")
		}
		return w[0] + "|" + w[1], nil
	}
	if raw == "" || p != GCP && p != Workspace {
		return raw, nil
	}
	s, _, err := PackGoogleKey([]byte(raw))
	return s, err
}

// Command is the name of the provider on the command line.
func (p Provider) Command() string {
	if p == Workspace {
		return "google-workspace"
	}
	return string(p)
}

// Family is the kind of check that a rule belongs to (cloud, identity, signal,
// supplier or data), or "" for a rule of another part of Kestiro.
func Family(rule string) string {
	family, rest, _ := strings.Cut(rule, ".")
	p, name, _ := strings.Cut(rest, ".")
	if k, ok := checks[name]; !ok || k.family != family || !slices.Contains(Providers, Provider(p)) {
		return ""
	}
	return family
}

// Unused reports whether the vendor says that nobody used an identity for a
// long time.
func (i Identity) Unused(now time.Time) bool {
	if !i.ActivityKnown || !i.Active {
		return false
	}
	if i.LastActive.IsZero() { // never, unless it is new
		return i.Created.IsZero() || now.Sub(i.Created) > DormantAdmin
	}
	return now.Sub(i.LastActive) > DormantAdmin
}

// IsAgent reports whether a software agent works with an identity.
func (s *Snapshot) IsAgent(a Account, id Identity) bool {
	return id.Kind == IDAgent || id.Attrs["agent"] == "yes" || slices.ContainsFunc(a.Config.Agents, func(n string) bool {
		return strings.EqualFold(n, id.ID) || strings.EqualFold(n, id.Name) || id.Email != "" && strings.EqualFold(n, id.Email)
	})
}

// BreachSource is the name of the public list of break-ins among the sources
// of threat information, where it can be turned off.
const BreachSource = "breaches"

func init() {
	if err := ti.RegisterSource(ti.Source{Name: BreachSource, Title: "Have I Been Pwned, known break-ins", Kind: ti.KindPublicIncidentList, Tier: "A", URL: BreachFeed,
		Sends: "Nothing but the download request", Receives: "The list of companies that were broken into, with dates; compared with your suppliers on this computer", Default: true}); err != nil {
		panic(err)
	}
}

// HoldsData reports whether accounts of this kind store files or tables.
func (p Provider) HoldsData() bool {
	return p == AWS || p == GCP || p == Azure || p == Database
}

// LookUp finds the addresses of a host name, for the live map.
func LookUp(ctx context.Context, host string) []string {
	if net.ParseIP(host) != nil {
		return []string{host}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	l, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil
	}
	return l
}
