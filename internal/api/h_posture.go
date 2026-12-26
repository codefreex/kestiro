// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
)

func (p *postureAPI) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, posture.ErrNoAccount):
		writeProblem(w, r, problemf("not_found", "There is no such connected account."))
	case errors.Is(err, posture.ErrNoBreach):
		writeProblem(w, r, problemf("not_found", "There is no such open break-in."))
	case errors.Is(err, posture.ErrBusy):
		writeProblem(w, r, problemf("conflict", "This account is being checked right now."))
	default:
		p.s.fail(w, r, err)
	}
}

// stopped refuses work while Stop agents is on.
func (p *postureAPI) stopped(w http.ResponseWriter, r *http.Request) bool {
	e, on := p.s.kill.Stopped("", "")
	if on {
		writeProblem(w, r, problemf("conflict", "Stop agents is on (%s), so nothing is run. Let agents work again first.", e.Reason))
	}
	return on
}

func (p *postureAPI) offline(w http.ResponseWriter, r *http.Request) bool {
	if p.s.o.Alerts.Offline {
		writeProblem(w, r, problemf("conflict", "Kestiro was started with --offline, so it cannot reach your accounts."))
	}
	return p.s.o.Alerts.Offline
}

// view adds what the page needs to know about an account.
func (p *postureAPI) view(ctx context.Context, a posture.Account) PostureAccount {
	out := PostureAccount{Account: a, Checking: p.e.Busy(a.ID)}
	if a.Provider.Area() != "cloud" {
		return out
	}
	out.Target = a.Target()
	if x, err := p.s.assets.Get(ctx, out.Target); err == nil {
		mid, _ := assets.MachineID()
		out.Owned = x.StatusAt(p.s.now(), mid) == assets.StatusVerified
	}
	return out
}

// GET /posture/setup/{posture_provider}
func (p *postureAPI) hSetup(w http.ResponseWriter, r *http.Request) {
	pv, ok := posture.ParseProvider(r.PathValue("posture_provider"))
	if !ok {
		writeProblem(w, r, problemf("not_found", "Kestiro cannot check this kind of account."))
		return
	}
	q := r.URL.Query()
	in := posture.SetupInput{Provider: pv, Ref: strings.TrimSpace(q.Get("ref")), ExternalID: strings.TrimSpace(q.Get("external_id")), Samples: q.Get("samples") == "true", Engine: q.Get("engine")}
	if pv == posture.AWS && in.ExternalID == "" {
		in.ExternalID = posture.NewExternalID()
	}
	if len(in.Ref) > 200 || len(in.ExternalID) > 200 {
		writeProblem(w, r, invalidField("ref", "This is too long."))
		return
	}
	if in.Ref != "" {
		if a, err := p.s.assets.Get(r.Context(), (posture.Account{Provider: pv, Ref: in.Ref}).Target()); err == nil {
			in.Token = a.Token
		}
	}
	writeJSON(w, http.StatusOK, posture.SetupFor(in))
}

// GET /posture/accounts
func (p *postureAPI) hAccounts(w http.ResponseWriter, r *http.Request) {
	l, err := p.e.Store.Accounts(r.Context())
	if err != nil {
		p.fail(w, r, err)
		return
	}
	out := []PostureAccount{}
	for _, a := range l {
		out = append(out, p.view(r.Context(), a))
	}
	listPage(w, r, out, true)
}

func (p *postureAPI) save(w http.ResponseWriter, r *http.Request, a posture.Account, in PostureAccountInput, status int) {
	if p.offline(w, r) {
		return
	}
	secret, err := posture.PackSecret(a.Provider, in.Secret)
	if err != nil {
		writeProblem(w, r, invalidField("secret", sentence(err.Error())))
		return
	}
	a.Name, a.Owner, a.Code, a.EveryHours, a.Config = strings.TrimSpace(in.Name), strings.TrimSpace(in.Owner), strings.TrimSpace(in.Code), in.EveryHours, in.Config
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	a, err = p.e.ConnectWithKey(ctx, a, secret)
	if err != nil {
		p.fail(w, r, err)
		return
	}
	verb, action := "Connected ", "account.connected"
	if status == http.StatusOK {
		verb, action = "Changed the settings of ", "account.changed"
	}
	p.s.audit(r, action, verb+a.Provider.Label()+" "+a.Name, map[string]any{"provider": a.Provider, "ref": a.Ref, "samples": a.Config.SampleData})
	p.s.bus.Publish(RuntimeEvent{Source: "asset", Kind: action, ActorKind: "human", ActorName: p.s.o.Actor, Title: verb + a.Provider.Label() + " " + a.Name, Subject: &SubjectRef{Type: "account", ID: a.ID, Label: a.Name}})
	writeJSON(w, status, p.view(r.Context(), a))
}

// POST /posture/accounts
func (p *postureAPI) hConnect(w http.ResponseWriter, r *http.Request) {
	var in PostureAccountInput
	if pr := decode(r, &in, false); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	pv, ok := posture.ParseProvider(in.Provider)
	if !ok {
		writeProblem(w, r, invalidField("provider", "Choose what kind of account this is."))
		return
	}
	a := posture.Account{Provider: pv, Ref: strings.TrimSpace(in.Ref)}
	known, err := p.e.Known(r.Context(), a)
	if err != nil {
		p.fail(w, r, err)
		return
	}
	if known {
		writeProblem(w, r, problemf("conflict", "This account is connected already. Change its settings on its own page."))
		return
	}
	p.save(w, r, a, in, http.StatusCreated)
}

func (p *postureAPI) account(w http.ResponseWriter, r *http.Request) (posture.Account, bool) {
	a, err := p.e.Store.Account(r.Context(), r.PathValue("posture_account_id"))
	if err != nil {
		p.fail(w, r, err)
	}
	return a, err == nil
}

// PUT /posture/accounts/{posture_account_id}
func (p *postureAPI) hChange(w http.ResponseWriter, r *http.Request) {
	a, ok := p.account(w, r)
	if !ok {
		return
	}
	var in PostureAccountInput
	if pr := decode(r, &in, false); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	p.save(w, r, a, in, http.StatusOK)
}

// DELETE /posture/accounts/{posture_account_id}
func (p *postureAPI) hDisconnect(w http.ResponseWriter, r *http.Request) {
	a, err := p.e.Disconnect(r.Context(), r.PathValue("posture_account_id"))
	if err != nil {
		p.fail(w, r, err)
		return
	}
	p.s.audit(r, "account.disconnected", "Disconnected "+a.Provider.Label()+" "+a.Name, nil)
	p.s.bus.Publish(RuntimeEvent{Source: "asset", Kind: "account.disconnected", ActorKind: "human", ActorName: p.s.o.Actor, Title: "Disconnected " + a.Provider.Label() + " " + a.Name})
	w.WriteHeader(http.StatusNoContent)
}

// GET /posture/accounts/{posture_account_id}
func (p *postureAPI) hAccount(w http.ResponseWriter, r *http.Request) {
	a, ok := p.account(w, r)
	if !ok {
		return
	}
	out := PostureAccountDetail{Account: p.view(r.Context(), a), Issues: []posture.Issue{}, NotRead: []posture.Gap{}, CanTry: []string{}}
	var err error
	if out.Checks, err = p.e.Store.Checks(r.Context(), a.ID, 20); err != nil {
		p.fail(w, r, err)
		return
	}
	sn, err := p.e.Store.Snapshot(r.Context(), a.ID)
	if err != nil {
		p.fail(w, r, err)
		return
	}
	if sn != nil {
		out.TakenAt, out.Resources, out.Identities, out.Rights, out.Reads = timePtr(sn.TakenAt), len(sn.Resources), len(sn.Identities), len(sn.Grants), sn.Calls
		out.Issues, out.NotRead = append(out.Issues, sn.Issues...), append(out.NotRead, sn.Gaps...)
		posture.SortIssues(out.Issues)
		for _, i := range out.Issues {
			if i.FindingUID != "" && a.Target() != "" && len(posture.ProbesFor(sn, a, i)) > 0 {
				out.CanTry = append(out.CanTry, i.FindingUID)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /posture/accounts/{posture_account_id}/check
func (p *postureAPI) hCheck(w http.ResponseWriter, r *http.Request) {
	a, ok := p.account(w, r)
	if !ok || p.stopped(w, r) || p.offline(w, r) {
		return
	}
	if p.e.Busy(a.ID) {
		p.fail(w, r, posture.ErrBusy)
		return
	}
	p.s.audit(r, "account.checked", "Checked "+a.Provider.Label()+" "+a.Name, nil)
	job := p.s.jobs.start("check_account", &SubjectRef{Type: "account", ID: a.ID, Label: a.Name}, func(ctx context.Context, _ func(float64)) error {
		run, end := p.stoppable(ctx)
		defer end()
		return p.check(run, a, "human", p.s.o.Actor)
	}, nil)
	writeJSON(w, http.StatusAccepted, job)
}

// identityFilters are the questions people ask about identities.
var identityFilters = map[string]func(PostureIdentity) bool{
	"all":            func(PostureIdentity) bool { return true },
	"admins":         func(i PostureIdentity) bool { return i.Admin && i.Active },
	"no_second_step": func(i PostureIdentity) bool { return i.Active && i.MFA == posture.MFANone },
	"unused":         func(i PostureIdentity) bool { return i.Unused },
	"keys":           func(i PostureIdentity) bool { return i.Keys > 0 },
	"agents":         func(i PostureIdentity) bool { return i.Agent },
	"with_findings":  func(i PostureIdentity) bool { return len(i.Issues) > 0 },
}

// GET /posture/identities
func (p *postureAPI) hIdentities(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	show := q.Get("show")
	if show == "" {
		show = "all"
	}
	match, ok := identityFilters[show]
	if !ok {
		writeProblem(w, r, invalidField("show", "Show must be all, admins, no_second_step, unused, keys, agents or with_findings."))
		return
	}
	off, lim, pr := pageParams(r)
	if pr != nil {
		writeProblem(w, r, pr)
		return
	}
	snaps, err := p.e.Store.Snapshots(r.Context())
	if err != nil {
		p.fail(w, r, err)
		return
	}
	accs, err := p.e.Store.Accounts(r.Context())
	if err != nil {
		p.fail(w, r, err)
		return
	}
	of := map[string]posture.Account{}
	for _, a := range accs {
		of[a.ID] = a
	}
	word := strings.ToLower(strings.TrimSpace(q.Get("q")))
	out := PostureIdentityPage{Counts: map[string]int{}}
	for k := range identityFilters {
		out.Counts[k] = 0
	}
	var rows []PostureIdentity
	for _, sn := range snaps {
		for _, i := range p.identities(sn, of[sn.AccountID]) {
			if word != "" && !strings.Contains(strings.ToLower(i.Name+"\n"+i.Email+"\n"+i.AccountName), word) {
				continue
			}
			for k, f := range identityFilters {
				if f(i) {
					out.Counts[k]++
				}
			}
			if match(i) {
				rows = append(rows, i)
			}
		}
	}
	slices.SortStableFunc(rows, func(a, b PostureIdentity) int {
		if x := worst(b.Issues) - worst(a.Issues); x != 0 {
			return x
		}
		if a.Admin != b.Admin {
			if a.Admin {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	out.Page = paginate(rows, off, lim, true)
	writeJSON(w, http.StatusOK, out)
}

func worst(l []posture.Issue) int {
	n := 0
	for _, i := range l {
		n = max(n, i.Severity.Rank())
	}
	return n
}

func (p *postureAPI) identities(sn *posture.Snapshot, a posture.Account) []PostureIdentity {
	known := map[string]bool{}
	for _, id := range sn.Identities {
		known[id.ID] = true
	}
	issues := map[string][]posture.Issue{}
	for _, i := range sn.Issues {
		on := i.On
		// A finding about one key, or about one event, has more behind the
		// identity it belongs to: ID#KEY and ID@TIME.
		for _, sep := range []string{"#", "@"} {
			if n := strings.LastIndex(on, sep); !known[on] && n > 0 && known[on[:n]] {
				on = on[:n]
			}
		}
		issues[on] = append(issues[on], i)
	}
	var out []PostureIdentity
	for _, id := range sn.Identities {
		if id.Kind == posture.IDGroup {
			continue // its members are listed
		}
		x := PostureIdentity{ID: id.ID, AccountID: sn.AccountID, AccountName: a.Name, Provider: sn.Provider, Kind: id.Kind, Name: id.Name, Email: id.Email,
			Active: id.Active, Admin: id.Admin, Standing: id.Standing, AdminVia: append([]string{}, id.AdminVia...), MFA: id.MFA, LastActive: timePtr(id.LastActive),
			Unused: id.Unused(sn.TakenAt), Owner: id.Owner, Agent: sn.IsAgent(a, id), Issues: append([]posture.Issue{}, issues[id.ID]...)}
		posture.SortIssues(x.Issues)
		for _, k := range id.Keys {
			if !k.Active {
				continue
			}
			x.Keys++
			if !k.Created.IsZero() && (x.OldestKey == nil || k.Created.Before(*x.OldestKey)) {
				x.OldestKey = timePtr(k.Created)
			}
		}
		out = append(out, x)
	}
	return out
}

// GET /posture/suppliers
func (p *postureAPI) hSuppliers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := PostureSuppliers{NewsOn: p.newsOn(ctx), NewsSource: posture.BreachFeedCredit}
	var err error
	if out.Suppliers, err = p.e.Store.Suppliers(ctx); err == nil {
		if out.Changes, err = p.e.Store.Changes(ctx, 100); err == nil {
			out.Breaches, err = p.e.Store.Breaches(ctx, true)
		}
	}
	if err != nil {
		p.fail(w, r, err)
		return
	}
	if out.Suppliers == nil {
		out.Suppliers = []posture.Supplier{}
	}
	if out.Changes == nil {
		out.Changes = []posture.GrantChange{}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /posture/suppliers/names
func (p *postureAPI) hNameSupplier(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Was  string `json:"was"`
		Name string `json:"name"`
	}
	if pr := decode(r, &in, false); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	if err := p.e.Store.NameSupplier(r.Context(), in.Was, in.Name); err != nil {
		p.fail(w, r, err)
		return
	}
	p.s.audit(r, "supplier.named", in.Was+" is "+in.Name, nil)
	p.hSuppliers(w, r)
}

// POST /posture/breaches
func (p *postureAPI) hAddBreach(w http.ResponseWriter, r *http.Request) {
	var in PostureBreachInput
	if pr := decode(r, &in, false); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	b := posture.Breach{Supplier: in.Supplier, Domain: strings.TrimSpace(in.Domain), Title: in.Title, URL: strings.TrimSpace(in.URL), Detail: in.Detail, AddedBy: p.s.o.Actor}
	if in.Happened != "" {
		t, err := time.Parse("2006-01-02", in.Happened)
		if err != nil {
			writeProblem(w, r, invalidField("happened", "Give the date as 2026-12-01."))
			return
		}
		b.Happened = t
	}
	nb, err := p.e.Breach(r.Context(), b)
	if err != nil {
		p.fail(w, r, err)
		return
	}
	p.s.audit(r, "supplier.breach_added", nb.Title, nil)
	writeJSON(w, http.StatusCreated, nb)
}

// POST /posture/breaches/{breach_id}/close
func (p *postureAPI) hCloseBreach(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("breach_id")
	if err := p.e.CloseBreach(r.Context(), id); err != nil {
		p.fail(w, r, err)
		return
	}
	p.s.audit(r, "supplier.breach_closed", "Closed the break-in "+id, nil)
	w.WriteHeader(http.StatusNoContent)
}

// POST /posture/breaches/news
func (p *postureAPI) hNews(w http.ResponseWriter, r *http.Request) {
	if p.offline(w, r) {
		return
	}
	if !p.newsOn(r.Context()) {
		writeProblem(w, r, problemf("conflict", "This source is turned off. Turn it on with: kestiro coverage intel sources enable %s", posture.BreachSource))
		return
	}
	l, err := p.news(r.Context(), false)
	if err != nil {
		writeProblem(w, r, problemf("conflict", "The public list could not be read: %s", plainJobError(err)))
		return
	}
	writeJSON(w, http.StatusOK, ItemList[posture.Breach]{Items: append([]posture.Breach{}, l...)})
}

// GET /posture/data
func (p *postureAPI) hData(w http.ResponseWriter, r *http.Request) {
	l, off, err := p.e.DataPlaces(r.Context())
	if err != nil {
		p.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, PostureData{Places: l, NotSearched: off})
}

// GET /posture/map
func (p *postureAPI) hMap(w http.ResponseWriter, r *http.Request) {
	m, err := p.liveMap(r.Context())
	if err != nil {
		p.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

// GET /posture/findings/{finding_id}
func (p *postureAPI) hFinding(w http.ResponseWriter, r *http.Request) {
	f, err := p.s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		p.fail(w, r, err)
		return
	}
	a, ok, err := p.e.OfFinding(r.Context(), f)
	if err != nil {
		p.fail(w, r, err)
		return
	}
	if !ok {
		writeProblem(w, r, problemf("not_found", "%s is not about a connected account.", f.ID))
		return
	}
	sn, err := p.e.Store.Snapshot(r.Context(), a.ID)
	if err != nil {
		p.fail(w, r, err)
		return
	}
	out := PostureFinding{Account: p.view(r.Context(), a)}
	if sn != nil {
		for i := range sn.Issues {
			if sn.Issues[i].FindingUID == f.UID {
				out.Issue = &sn.Issues[i]
				out.CanTry = a.Target() != "" && len(posture.ProbesFor(sn, a, sn.Issues[i])) > 0
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// refuseVerify answers POST /findings/{finding_id}/verify for findings of
// connected accounts: there is no code to run, so they are tried from outside.
func (p *postureAPI) refuseVerify(w http.ResponseWriter, r *http.Request, f *findings.Finding) bool {
	_, ok, err := p.e.OfFinding(r.Context(), f)
	if err != nil {
		p.fail(w, r, err)
		return true
	}
	if ok {
		writeProblem(w, r, problemf("conflict", "%s is about a connected account, not about code that can be run. Use Try from outside on the page of the finding.", f.ID))
	}
	return ok
}

// POST /posture/findings/{finding_id}/prove
func (p *postureAPI) hProve(w http.ResponseWriter, r *http.Request) {
	f, err := p.s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		p.fail(w, r, err)
		return
	}
	var in OutsideTestInput
	if pr := decode(r, &in, true); pr != nil {
		writeProblem(w, r, pr)
		return
	}
	var opts []assets.Option
	if in.OwnProduction {
		opts = append(opts, assets.WithProductionConfirmed())
	}
	a, ok, err := p.e.OfFinding(r.Context(), f)
	if err != nil {
		p.fail(w, r, err)
		return
	}
	if !ok {
		writeProblem(w, r, problemf("conflict", "%s is not about a connected account.", f.ID))
		return
	}
	if p.stopped(w, r) || p.offline(w, r) {
		return
	}
	run, end := p.stoppable(r.Context())
	defer end()
	o, err := p.e.Prove(run, a.ID, f.ID, posture.Scoped(p.s.o.DB, opts...))
	if ref, is := assets.AsRefusal(err); is && ref.Reason == assets.ReasonProductionConfirm {
		err = problemf("conflict", "This account is in production. Confirm that you own it, then Kestiro tries this from outside.")
	}
	if err != nil {
		if errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
			err = problemf("conflict", "Stop agents ended this test.")
		}
		p.fail(w, r, err)
		return
	}
	p.s.audit(r, "finding.tried", "Tried "+f.ID+" from outside", map[string]any{"confirmed": o.Confirmed})
	if o.Confirmed {
		p.s.bus.Publish(RuntimeEvent{Source: "scan", Kind: "finding.verified", Severity: string(f.Severity), ActorKind: "human", ActorName: p.s.o.Actor, Title: "Confirmed " + f.ID + ": " + f.Title,
			Subject: &SubjectRef{Type: "finding", ID: f.UID, Label: f.ID + " " + f.Title}})
	}
	writeJSON(w, http.StatusOK, o)
}

// fixInCode repairs a finding of a connected account in the Terraform code
// that manages the account. It needs no model. ok is false when the finding is
// about something else.
func (p *postureAPI) fixInCode(ctx context.Context, f *findings.Finding) (root string, make func(context.Context) (*fix.Result, error), ok bool, err error) {
	a, ok, err := p.e.OfFinding(ctx, f)
	if err != nil || !ok {
		return "", nil, false, err
	}
	if a.Code == "" {
		return "", nil, true, problemf("conflict", "This account is not linked to code, so there is no code to change. Follow the steps in the finding, or link the Terraform folder on the page of the account.")
	}
	// Say at once when the code does not manage the resource.
	if _, err := p.e.PlanCode(ctx, f); err != nil {
		return "", nil, true, err
	}
	sb := &verify.Sandbox{Runners: sandbox.DefaultRunners(), Preference: sandbox.PreferAuto, DB: p.s.o.DB}
	return a.Code, func(ctx context.Context) (*fix.Result, error) {
		run, end := p.stoppable(ctx)
		defer end()
		return p.e.FixCode(run, f, posture.CodeOptions{Protected: p.s.protectedBranches(a.Code), Actor: p.s.o.Actor, Now: p.s.o.Now,
			Validate: func(ctx context.Context, dir, module string) (bool, string, error) {
				return fix.CheckTerraform(ctx, sb, p.s.o.Alerts.Offline, dir, module)
			}})
	}, true, nil
}

// startCodeFix answers POST /findings/{finding_id}/fix for findings of
// connected accounts, and reports whether it did.
func (p *postureAPI) startCodeFix(w http.ResponseWriter, r *http.Request, f *findings.Finding) bool {
	root, run, ok, err := p.fixInCode(r.Context(), f)
	if err != nil {
		p.fail(w, r, err)
		return true
	}
	if !ok {
		return false
	}
	if p.stopped(w, r) {
		return true
	}
	s := p.s
	id := core.NewID("fix")
	began, failed := make(chan *deliver.Record, 1), make(chan error, 1)
	s.jobs.start("fix", &SubjectRef{Type: "fix", ID: id, Label: "Fix for " + f.ID}, func(ctx context.Context, _ func(float64)) error {
		_, _, err := s.fixes.svc.Make(ctx, deliver.MakeRun{ID: id, Finding: f, Origin: deliver.OriginPerson, By: s.o.Actor, Root: root, Protected: s.protectedBranches(root),
			Began: func(r *deliver.Record) { began <- r }, Run: run})
		failed <- err
		return err
	}, nil)
	select {
	case rec := <-began:
		s.audit(r, "fix.started", "Started a fix for "+f.ID, nil)
		writeJSON(w, http.StatusAccepted, s.fixDoc(rec, nil))
	case err := <-failed:
		if err == nil {
			err = problemf("conflict", "There is nothing to fix in %s.", f.ID)
		}
		s.fail(w, r, fixError(err))
	}
	return true
}
