// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/ti"
	"github.com/codefreex/kestiro/pkg/verify"
)

// PostureAccount is a connected account as the console shows it.
type PostureAccount struct {
	posture.Account
	// Checking is true while a check runs.
	Checking bool `json:"checking"`
	// Target is how the account is registered under Assets, and Owned whether
	// its ownership is proven right now. Both are for cloud accounts.
	Target string `json:"target"`
	Owned  bool   `json:"owned"`
}

// PostureAccountInput connects an account or changes its settings.
type PostureAccountInput struct {
	Provider   string         `json:"provider"`
	Ref        string         `json:"ref"`
	Name       string         `json:"name"`
	Owner      string         `json:"owner"`
	Code       string         `json:"code"`
	EveryHours int            `json:"every_hours"`
	Config     posture.Config `json:"config"`
	// Secret goes to the key store; empty keeps the one that is there.
	Secret string `json:"secret"`
}

// PostureAccountDetail is what the last check of an account saw.
type PostureAccountDetail struct {
	Account    PostureAccount  `json:"account"`
	TakenAt    *time.Time      `json:"taken_at"`
	Resources  int             `json:"resources"`
	Identities int             `json:"identities"`
	Rights     int             `json:"supplier_rights"`
	Reads      int             `json:"reads"`
	Issues     []posture.Issue `json:"issues"`
	NotRead    []posture.Gap   `json:"not_read"`
	Checks     []posture.Check `json:"checks"`
	// CanTry are the ids of the findings that Kestiro can try from outside
	// without a risk.
	CanTry []string `json:"can_try"`
}

// PostureFinding says which connected account a finding is about.
type PostureFinding struct {
	Account PostureAccount `json:"account"`
	// Issue is what the last check saw; nil when it did not see it any more.
	Issue *posture.Issue `json:"issue"`
	// CanTry is set when Kestiro can try it from outside without a risk.
	CanTry bool `json:"can_try"`
}

// PostureIdentity is one person or program in one account.
type PostureIdentity struct {
	ID          string           `json:"id"`
	AccountID   string           `json:"account_id"`
	AccountName string           `json:"account_name"`
	Provider    posture.Provider `json:"provider"`
	Kind        string           `json:"kind"`
	Name        string           `json:"name"`
	Email       string           `json:"email"`
	Active      bool             `json:"active"`
	Admin       bool             `json:"admin"`
	Standing    bool             `json:"standing"`
	AdminVia    []string         `json:"admin_via"`
	MFA         string           `json:"mfa"`
	LastActive  *time.Time       `json:"last_active"`
	// Unused is true when the vendor says that it was not used for 60 days.
	Unused bool `json:"unused"`
	Keys   int  `json:"keys"`
	// OldestKey is when the oldest working key was made.
	OldestKey *time.Time      `json:"oldest_key"`
	Owner     string          `json:"owner"`
	Agent     bool            `json:"agent"`
	Issues    []posture.Issue `json:"issues"`
}

// PostureIdentityPage is a page of identities with the counts for the filters.
type PostureIdentityPage struct {
	Page[PostureIdentity]
	Counts map[string]int `json:"counts"`
}

// PostureSuppliers is the access of other companies.
type PostureSuppliers struct {
	Suppliers []posture.Supplier    `json:"suppliers"`
	Changes   []posture.GrantChange `json:"changes"`
	Breaches  []posture.Breach      `json:"breaches"`
	// NewsOn is whether the public list of break-ins is read, and NewsSource
	// where it comes from.
	NewsOn     bool   `json:"news_on"`
	NewsSource string `json:"news_source"`
}

// PostureData is where sensitive data is.
type PostureData struct {
	Places      []posture.DataPlace  `json:"places"`
	NotSearched []posture.Unsearched `json:"not_searched"`
}

// PostureBreachInput records a break-in at a supplier.
type PostureBreachInput struct {
	Supplier string `json:"supplier"`
	Domain   string `json:"domain"`
	Title    string `json:"title"`
	Happened string `json:"happened"`
	URL      string `json:"url"`
	Detail   string `json:"detail"`
}

// OutsideTestInput asks to try a finding from outside.
type OutsideTestInput struct {
	// OwnProduction is the person's word that they own this production system.
	OwnProduction bool `json:"i_own_this_production_system,omitempty"`
}

// postureEvery is how often the console looks for accounts whose time has
// come. Tests shorten it.
var postureEvery = time.Minute

// postureNews is how often the public list of break-ins is read.
const postureNews = 24 * time.Hour

type postureAPI struct {
	s *Server
	e *posture.Engine
	// feed replaces the public list of break-ins in tests.
	feed string
}

// mountPosture registers the checks of cloud accounts, sign-in directories,
// GitHub organizations and databases, and runs the due ones while the console
// is open. The contract is docs/api/fragments/posture.openapi.yaml.
func (s *Server) mountPosture(mux *http.ServeMux) {
	keys := lazyKeys{s}
	conns := &connectors.Store{DB: s.o.DB, Keys: keys, Now: s.o.Now}
	p := &postureAPI{s: s, e: posture.Open(posture.Setting{DB: s.o.DB, Findings: s.fnd, Home: s.o.Home, Actor: s.o.Actor, Keys: keys, Now: s.o.Now,
		GitHubToken: posture.GitHubSignIn(os.Getenv, conns.CodeHostAccount)})}
	s.posture = p
	assets.RegisterVerifier(assets.KindCloudAccount, p.e.Ownership())

	const v = "/api/v1"
	h := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, fn) }
	person := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(fn)) }
	h("GET "+v+"/posture/setup/{posture_provider}", p.hSetup)
	h("GET "+v+"/posture/accounts", p.hAccounts)
	person("POST "+v+"/posture/accounts", p.hConnect)
	h("GET "+v+"/posture/accounts/{posture_account_id}", p.hAccount)
	person("PUT "+v+"/posture/accounts/{posture_account_id}", p.hChange)
	person("DELETE "+v+"/posture/accounts/{posture_account_id}", p.hDisconnect)
	h("POST "+v+"/posture/accounts/{posture_account_id}/check", p.hCheck)
	h("GET "+v+"/posture/identities", p.hIdentities)
	h("GET "+v+"/posture/suppliers", p.hSuppliers)
	person("POST "+v+"/posture/suppliers/names", p.hNameSupplier)
	person("POST "+v+"/posture/breaches", p.hAddBreach)
	h("POST "+v+"/posture/breaches/news", p.hNews)
	person("POST "+v+"/posture/breaches/{breach_id}/close", p.hCloseBreach)
	h("GET "+v+"/posture/data", p.hData)
	h("GET "+v+"/posture/map", p.hMap)
	h("GET "+v+"/posture/findings/{finding_id}", p.hFinding)
	person("POST "+v+"/posture/findings/{finding_id}/prove", p.hProve)

	s.wg.Add(1)
	go func() { defer s.wg.Done(); p.loop(s.runCtx) }()
}

// loop checks the accounts whose time has come.
func (p *postureAPI) loop(ctx context.Context) {
	t := time.NewTicker(postureEvery)
	defer t.Stop()
	var news time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, on := p.s.kill.Stopped("", ""); on || p.s.o.Alerts.Offline {
			continue
		}
		p.due(ctx)
		if p.s.now().Sub(news) >= postureNews {
			news = p.s.now()
			if _, err := p.news(ctx, true); err != nil {
				p.s.logf("list of known break-ins: %v", err)
			}
		}
	}
}

func (p *postureAPI) due(ctx context.Context) {
	run, end := p.stoppable(ctx)
	defer end()
	accs, err := p.e.Store.Accounts(run)
	if err != nil {
		p.s.logf("connected accounts: %v", err)
		return
	}
	for _, a := range accs {
		if run.Err() != nil {
			return
		}
		if a.Due(p.s.now()) && !p.e.Busy(a.ID) {
			p.check(run, a, "kestiro", "Kestiro")
		}
	}
}

// stoppable is a context that Stop agents ends.
func (p *postureAPI) stoppable(ctx context.Context) (context.Context, func()) {
	run, cancel := context.WithCancelCause(ctx)
	ch, unsub := p.s.kill.Subscribe()
	stop := context.AfterFunc(p.s.runCtx, func() { cancel(context.Canceled) })
	go func() {
		for {
			select {
			case <-run.Done():
				return
			case ev, ok := <-ch:
				if !ok {
					return
				}
				if ev.Action == "stop" && ev.Everyone {
					cancel(fmt.Errorf("%w: %s", verify.ErrAgentsStopped, ev.Entry.Reason))
					return
				}
			}
		}
	}()
	return run, func() { stop(); cancel(nil); unsub() }
}

// check runs one check and announces what it found.
func (p *postureAPI) check(ctx context.Context, a posture.Account, kind, who string) error {
	name := a.Provider.Label() + " " + a.Name
	subj := &SubjectRef{Type: "account", ID: a.ID, Label: name}
	r, err := p.e.Check(ctx, a.ID)
	if err != nil {
		if errors.Is(context.Cause(ctx), verify.ErrAgentsStopped) {
			err = problemf("conflict", "Stop agents ended this check.")
		}
		p.s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "account.check_failed", ActorKind: kind, ActorName: who, Title: "Could not check " + name, Summary: plainJobError(err), Subject: subj})
		return err
	}
	sum := countWord(len(r.Issues), "open finding", "open findings")
	if r.Check.Created > 0 {
		sum += ", " + countWord(r.Check.Created, "new one", "new ones")
	}
	if r.Check.Fixed > 0 {
		sum += ", " + countWord(r.Check.Fixed, "repaired", "repaired")
	}
	if len(r.Gaps) > 0 {
		sum += ". " + countWord(len(r.Gaps), "part could not be read", "parts could not be read")
	}
	p.s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "account.checked", ActorKind: kind, ActorName: who, Title: "Checked " + name, Summary: sum + ".", Subject: subj})
	return nil
}

func (p *postureAPI) newsOn(ctx context.Context) bool {
	on, err := ti.Open(p.s.o.DB).SourceEnabled(ctx, posture.BreachSource)
	return err == nil && on && !p.s.o.Alerts.Offline
}

// news compares the public list of break-ins with the suppliers. byItself
// skips it when it is switched off or no other company has access.
func (p *postureAPI) news(ctx context.Context, byItself bool) ([]posture.Breach, error) {
	if byItself {
		if !p.newsOn(ctx) {
			return nil, nil
		}
		l, err := p.e.Store.Suppliers(ctx)
		if err != nil || len(l) == 0 {
			return nil, err
		}
	}
	l, err := p.e.News(ctx, p.feed)
	for _, b := range l {
		p.s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "supplier.breach", Severity: "high", ActorKind: "kestiro", ActorName: "Kestiro", Title: b.Title,
			Summary: "This company has access to your accounts. Every right to take away is in the findings.", Subject: &SubjectRef{Type: "supplier", ID: b.ID, Label: b.Supplier}})
	}
	return l, err
}

// liveMap builds the protection graph from what is known now.
func (p *postureAPI) liveMap(ctx context.Context) (*posture.Map, error) {
	cf, err := p.s.controls()
	if err != nil {
		return nil, err
	}
	keys, err := trustedProofKeys(p.s.o.Home)
	if err != nil {
		return nil, err
	}
	o := posture.MapOptions{Trusted: keys, Runs: filepath.Join(p.s.o.Home, "pentest"), Critical: cf.CriticalSystems}
	if !p.s.o.Alerts.Offline {
		o.Resolve = posture.LookUp
	}
	m, _, err := p.e.Map(ctx, o)
	return m, err
}

// domainOf is the protection area of a finding from a connected account, by
// its rule; "" for the rules of other checks.
func domainOf(rule string) string { return postureDomains[posture.Family(rule)] }

var postureDomains = map[string]string{"cloud": "cloud_kubernetes", "identity": "identity", "signal": "identity", "supplier": "third_parties", "data": "data_saas"}

// postureLayers says what the connected accounts watch, for the coverage page.
func (s *Server) postureLayers(ctx context.Context, now time.Time) []dome.Control {
	if s.posture == nil {
		return nil
	}
	accs, err := s.posture.e.Store.Accounts(ctx)
	if err != nil {
		return nil
	}
	n := map[string]int{}
	at := map[string]time.Time{}
	add := func(d string, a posture.Account) {
		n[d]++
		if at[d].IsZero() || a.LastCheckAt.Before(at[d]) {
			at[d] = a.LastCheckAt
		}
	}
	for _, a := range accs {
		// A check that failed or is too old protects nothing.
		if (a.Status != posture.StatusOK && a.Status != posture.StatusPartial) || now.Sub(a.LastCheckAt) > 7*24*time.Hour {
			continue
		}
		switch a.Provider.Area() {
		case "cloud":
			add("cloud", a)
		case "identity":
			add("identity", a)
		}
		if a.Provider != posture.Database {
			add("third_parties", a)
		}
		if a.Config.SampleData {
			add("data", a)
		}
	}
	healthy := true
	var out []dome.Control
	for _, d := range []struct{ domain, name, text string }{
		{"cloud", "Cloud account checks", "Kestiro reads %s and reports mistakes in the settings. It changes nothing."},
		{"identity", "Sign-in checks", "Kestiro reads %s and reports weak sign-ins, unused administrators and suspicious sign-ins. It changes nothing."},
		{"third_parties", "Access of other companies", "Kestiro lists what other companies may do in %s, and warns when one of them was broken into."},
		{"data", "Search for personal data", "Kestiro looks at samples in %s and reports personal data that too many can reach."},
	} {
		if n[d.domain] > 0 {
			out = append(out, dome.Control{Name: d.name, Domain: d.domain, Mode: dome.ModeWatched, Vendor: layerVendor, Healthy: &healthy, VerifiedAt: at[d.domain],
				Note: fmt.Sprintf(d.text, countWord(n[d.domain], "connected account", "connected accounts"))})
		}
	}
	return out
}
