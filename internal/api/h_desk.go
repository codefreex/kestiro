// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
	"github.com/codefreex/kestiro/pkg/pentest"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// The Disclosure pages (docs/api/fragments/desk.openapi.yaml). Everything
// that leaves this computer goes through hSubmit, hCVE, hOfferFix, hPublish
// or, for a report, through the answer on the Approvals page: one person, one
// item, confirmed on that person's device in the same request. There is no
// route for several items, no scheduled job and no key that opens one
// (DSK-005, GAP-047).

// Disclosure is what the Disclosure pages need from the program.
type Disclosure struct {
	Service *desk.Service
	// Engine works on a local copy, within budgetUSD when it is given.
	Engine func(budgetUSD *float64) desk.Engine
	// Live tests an address that a programme allows.
	Live desk.LiveTester
	// MailChannels lists the mail channels that can carry a report.
	MailChannels func(ctx context.Context) ([]DisclosureMailChannel, error)
}

// DisclosureMailChannel is a mail channel of the notification settings.
type DisclosureMailChannel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type deskAPI struct {
	s *Server
	d *Disclosure

	mu      sync.Mutex
	running map[string]context.CancelCauseFunc
	// notSent holds why an approved report did not go out, by its approval.
	notSent sync.Map
}

// deskTick is how often programmes, answers and deadlines are looked at.
const deskTick = time.Hour

// mountDesk registers the Disclosure routes.
func (s *Server) mountDesk(mux *http.ServeMux) {
	a := &deskAPI{s: s, d: s.o.Disclosure, running: map[string]context.CancelCauseFunc{}}
	s.desk = a
	const v = "/api/v1/disclosure"
	h := func(pattern string, f deskHandler) { mux.HandleFunc(pattern, a.handle(f)) }
	person := func(pattern, what string, f deskHandler) { mux.HandleFunc(pattern, a.person(what, a.handle(f))) }

	h("GET "+v, a.overview)
	h("POST "+v+"/off", a.turnOff)
	person("POST "+v+"/on", "turn disclosure on", a.turnOn)
	h("GET "+v+"/log", a.log)
	h("GET "+v+"/pages", a.pages)
	person("PUT "+v+"/mail", "choose the mail channel", a.mail)
	h("POST "+v+"/pauses", a.pause)
	person("POST "+v+"/pauses/{pause_id}/lift", "end a pause", a.lift)
	person("PUT "+v+"/platforms/{platform}/limit", "change a daily limit", a.limit)
	person("PUT "+v+"/platforms/{platform}/key", "store a key", a.key)

	mux.HandleFunc("GET "+v+"/programmes", a.programmes)
	person("POST "+v+"/programmes", "add a programme", a.addProgramme)
	h("GET "+v+"/programmes/{programme_id}", a.programme)
	person("DELETE "+v+"/programmes/{programme_id}", "remove a programme", a.removeProgramme)
	person("PUT "+v+"/programmes/{programme_id}/rules", "write down rules", a.rules)
	person("POST "+v+"/programmes/{programme_id}/allow", "allow testing", a.allow)
	h("POST "+v+"/programmes/{programme_id}/revoke", a.revoke)
	person("POST "+v+"/programmes/{programme_id}/accept-change", "accept a changed scope", a.acceptChange)
	person("POST "+v+"/programmes/{programme_id}/sync", "read a programme again", a.syncProgramme)
	h("POST "+v+"/programmes/{programme_id}/check", a.check)

	mux.HandleFunc("GET "+v+"/research", a.research)
	person("POST "+v+"/research", "start research", a.startResearch)
	person("POST "+v+"/tests", "start a live test", a.startTest)
	h("POST "+v+"/research/{copy_id}/stop", a.stopResearch)
	person("DELETE "+v+"/research/{copy_id}", "remove a copy", a.removeCopy)

	mux.HandleFunc("GET "+v+"/reports", a.reports)
	h("GET "+v+"/reports/{report_id}", a.report)
	h("GET "+v+"/reports/{report_id}/proof", a.proof)
	h("GET "+v+"/reports/{report_id}/preview", a.preview)
	person("PATCH "+v+"/reports/{report_id}", "change a report", a.edit)
	person("POST "+v+"/reports/{report_id}/read", "mark a report as read", a.read)
	person("POST "+v+"/reports/{report_id}/submit", "send a report", a.submit)
	person("POST "+v+"/reports/{report_id}/drop", "put a report away", a.drop)
	person("POST "+v+"/reports/{report_id}/restore", "take a report back", a.restore)
	person("POST "+v+"/reports/{report_id}/not-duplicate", "say that a report is new", a.notDuplicate)
	person("POST "+v+"/reports/{report_id}/duplicate-check", "look for duplicates", a.duplicateCheck)
	person("POST "+v+"/reports/{report_id}/submitted", "note a submission", a.submitted)
	person("POST "+v+"/reports/{report_id}/not-submitted", "take a report back", a.notSubmitted)
	person("POST "+v+"/reports/{report_id}/outcome", "write down an answer", a.outcome)
	person("POST "+v+"/reports/{report_id}/answer", "read the answer", a.readAnswer)
	person("POST "+v+"/reports/{report_id}/fixed", "write down a fix", a.fixed)
	person("POST "+v+"/reports/{report_id}/extend", "move a deadline", a.extend)
	person("POST "+v+"/reports/{report_id}/cve", "request a CVE number", a.cve)
	person("POST "+v+"/reports/{report_id}/offer-fix", "offer a fix", a.offerFix)
	person("POST "+v+"/reports/{report_id}/publish", "publish a page", a.publish)
	person("DELETE "+v+"/reports/{report_id}/publish", "remove a page", a.unpublish)

	if a.ready() {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); a.watch(s.runCtx) }()
	}
}

func (a *deskAPI) ready() bool { return a.d != nil && a.d.Service != nil }

// watch reads programmes, answers and deadlines. It never sends a report.
func (a *deskAPI) watch(ctx context.Context) {
	t := time.NewTicker(deskTick)
	defer t.Stop()
	for {
		if err := a.d.Service.Tick(ctx); err != nil && ctx.Err() == nil {
			a.s.logf("Disclosure could not look at its deadlines: %s", redact.String(err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// deskHandler answers with a value for a 200, deskStarted for a 202 or an
// error.
type deskHandler func(r *http.Request, s *desk.Service) (any, error)

type deskStarted struct{ v any }

type deskGone struct{}

func (a *deskAPI) handle(f deskHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.ready() {
			a.closed(w, r)
			return
		}
		v, err := f(r, a.d.Service)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		switch x := v.(type) {
		case deskStarted:
			writeJSON(w, http.StatusAccepted, x.v)
		case deskGone:
			w.WriteHeader(http.StatusNoContent)
		default:
			writeJSON(w, http.StatusOK, v)
		}
	}
}

func (a *deskAPI) closed(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, r, problemf("engine_unavailable", "Disclosure could not be opened on this computer. The terminal that runs kestiro ui says why."))
}

// person lets only the person at the console through, and writes every other
// attempt to the log of Disclosure and to the person's alerts (DSK-001).
func (a *deskAPI) person(what string, f http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ok := false
		a.s.personOnly(func(w http.ResponseWriter, r *http.Request) { ok = true; f(w, r) })(w, r)
		if !ok && a.ready() {
			a.d.Service.Refused(context.WithoutCancel(r.Context()), "a program", what, "it did not come from a person at the console page")
		}
	}
}

type deskDoorKey struct{}

// deskDoor puts the checks of every request (middleware) in front of next,
// and tells the person when they turn somebody away from Disclosure: another
// address, another site, or a change by a program that is not signed in
// (DSK-001). A page whose sign-in ran out only reads, so it is not reported.
func (s *Server) deskDoor(next http.Handler) http.Handler {
	door := s.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if in, ok := r.Context().Value(deskDoorKey{}).(*bool); ok {
			*in = true
		}
		next.ServeHTTP(w, r)
	}))
	var mu sync.Mutex
	told := map[string]time.Time{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; p != "/api/v1/disclosure" && !strings.HasPrefix(p, "/api/v1/disclosure/") {
			door.ServeHTTP(w, r)
			return
		}
		in := false
		door.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), deskDoorKey{}, &in)))
		if in || !s.desk.ready() {
			return
		}
		what, why := "change something from outside the console", "it was not signed in, or did not come from the console page"
		switch {
		case !s.hostAllowed(r.Host):
			what, why = "open Disclosure at another address", "it is only served at the address that kestiro ui prints, on this computer"
		case !isWrite(r.Method) && r.Method != http.MethodOptions:
			return
		}
		// Anybody who reaches the port can cause this, so once a minute is
		// enough for the log.
		mu.Lock()
		now := time.Now()
		quiet := now.Sub(told[what]) < time.Minute
		if !quiet {
			told[what] = now
		}
		mu.Unlock()
		if !quiet {
			s.desk.d.Service.Refused(context.WithoutCancel(r.Context()), "unknown", what, why)
		}
	})
}

func (a *deskAPI) fail(w http.ResponseWriter, r *http.Request, err error) {
	writeProblem(w, r, a.problem(r, err))
}

func (a *deskAPI) problem(r *http.Request, err error) *Problem {
	if errors.Is(err, desk.ErrNotFound) {
		return problemf("not_found", "There is no such entry in Disclosure.")
	}
	if text, ok := desk.OutsideError(err); ok {
		p := problemf("conflict", "%s.", strings.TrimSuffix(text, "."))
		p.Title = "That did not work"
		return p
	}
	var p *Problem
	var need *approvals.NeedsDevice
	var ee *core.ExitError
	if !errors.As(err, &p) && !errors.As(err, &need) && errors.As(err, &ee) && ee.Code == core.ExitRefused {
		p := problemf("conflict", "%s", sentence(plainJobError(ee.Err)))
		p.Title = "Kestiro did not do this"
		return p
	}
	return a.s.toProblem(r, err)
}

func (a *deskAPI) actor() string { return a.s.o.Actor }

func body[T any](r *http.Request, optional bool) (T, error) {
	var v T
	if p := decode(r, &v, optional); p != nil {
		return v, p
	}
	return v, nil
}

// ---------------------------------------------------------------- the whole

// DisclosureOverview is the state of Disclosure and what the pages need to
// know about this computer.
type DisclosureOverview struct {
	*desk.Overview
	// MailChannel is the channel that reports to vendors go out through;
	// empty when they are saved as messages.
	MailChannel  string                  `json:"mail_channel"`
	MailChannels []DisclosureMailChannel `json:"mail_channels"`
	// PublicFolder holds the prepared pages.
	PublicFolder string `json:"public_folder"`
}

func (a *deskAPI) overview(r *http.Request, s *desk.Service) (any, error) {
	o, err := s.Overview(r.Context())
	if err != nil {
		return nil, err
	}
	ch, err := s.MailChannel(r.Context())
	if err != nil {
		return nil, err
	}
	chs := []DisclosureMailChannel{}
	if a.d.MailChannels != nil {
		l, err := a.d.MailChannels(r.Context())
		if err != nil {
			return nil, err
		}
		chs = append(chs, l...)
	}
	return DisclosureOverview{Overview: o, MailChannel: ch, MailChannels: chs, PublicFolder: s.PublicDir()}, nil
}

func (a *deskAPI) turn(r *http.Request, s *desk.Service, on bool) (any, error) {
	if err := s.SetOn(r.Context(), on, a.actor()); err != nil {
		return nil, err
	}
	a.s.audit(r, "disclosure.switched", map[bool]string{true: "on", false: "off"}[on], nil)
	return a.overview(r, s)
}

func (a *deskAPI) turnOn(r *http.Request, s *desk.Service) (any, error) { return a.turn(r, s, true) }

func (a *deskAPI) turnOff(r *http.Request, s *desk.Service) (any, error) {
	a.stopAll("Disclosure was turned off")
	return a.turn(r, s, false)
}

// DisclosureLog is the log and whether it is complete.
type DisclosureLog struct {
	Entries []desk.LogEntry `json:"entries"`
	Checked int64           `json:"checked"`
	// Broken is the first entry that was changed or removed, 0 when none was.
	Broken int64 `json:"broken"`
}

func (a *deskAPI) log(r *http.Request, s *desk.Service) (any, error) {
	es, err := s.Log(r.Context(), r.URL.Query().Get("subject"), 200)
	if err != nil {
		return nil, err
	}
	n, broken, err := s.CheckLog(r.Context())
	if err != nil {
		return nil, err
	}
	if es == nil {
		es = []desk.LogEntry{}
	}
	return DisclosureLog{Entries: es, Checked: n, Broken: broken}, nil
}

func (a *deskAPI) pages(_ *http.Request, s *desk.Service) (any, error) { return s.Published() }

type DisclosureMailRequest struct {
	ChannelID string `json:"channel_id"`
}

func (a *deskAPI) mail(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[DisclosureMailRequest](r, false)
	if err != nil {
		return nil, err
	}
	if b.ChannelID != "" && a.d.MailChannels != nil {
		l, err := a.d.MailChannels(r.Context())
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(l, func(c DisclosureMailChannel) bool { return c.ID == b.ChannelID }) {
			return nil, invalidField("channel_id", "Choose one of the mail channels in your notification settings that is on.")
		}
	}
	if err := s.SetMailChannel(r.Context(), b.ChannelID, a.actor()); err != nil {
		return nil, err
	}
	return a.overview(r, s)
}

type DisclosurePauseRequest struct {
	Platform string `json:"platform"` // empty for all
	Reason   string `json:"reason"`
}

func (a *deskAPI) pause(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[DisclosurePauseRequest](r, false)
	if err != nil {
		return nil, err
	}
	var p desk.Platform
	if b.Platform != "" {
		if p, err = platformOf(b.Platform); err != nil {
			return nil, err
		}
	}
	return s.PauseBy(r.Context(), p, b.Reason, a.actor())
}

type DisclosureReasonRequest struct {
	Reason     string `json:"reason"`
	ApprovalID string `json:"approval_id,omitempty"`
}

func (a *deskAPI) lift(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[DisclosureReasonRequest](r, false)
	if err != nil {
		return nil, err
	}
	return s.Lift(r.Context(), r.PathValue("pause_id"), b.Reason, b.ApprovalID, a.actor())
}

func platformOf(v string) (desk.Platform, error) {
	p, ok := desk.ParsePlatform(v)
	if !ok {
		return "", invalidField("platform", "Kestiro does not know this platform.")
	}
	return p, nil
}

type DisclosureLimitRequest struct {
	Limit int `json:"limit"`
}

func (a *deskAPI) limit(r *http.Request, s *desk.Service) (any, error) {
	p, err := platformOf(r.PathValue("platform"))
	if err != nil {
		return nil, err
	}
	b, err := body[DisclosureLimitRequest](r, false)
	if err != nil {
		return nil, err
	}
	return s.SetCap(r.Context(), p, b.Limit, a.actor())
}

type DisclosureKeyRequest struct {
	Key string `json:"key"`
}

// key stores the person's own key of a platform. It is never sent back.
func (a *deskAPI) key(r *http.Request, s *desk.Service) (any, error) {
	p, err := platformOf(r.PathValue("platform"))
	if err != nil {
		return nil, err
	}
	b, err := body[DisclosureKeyRequest](r, false)
	if err != nil {
		return nil, err
	}
	name, secret := desk.KeyName(p), strings.TrimSpace(b.Key)
	switch {
	case name == "":
		return nil, invalidField("platform", desk.PlatformName(p)+" has no interface that Kestiro uses, so it needs no key.")
	case secret == "" || strings.ContainsAny(secret, " \r\n\t"):
		return nil, invalidField("key", "That does not look like a key. Paste only the key.")
	case p == desk.HackerOne && !strings.Contains(secret, ":"):
		return nil, invalidField("key", "Write it as identifier:token.")
	}
	cfg, err := config.Load(a.s.o.ConfigPath)
	if err != nil {
		return nil, err
	}
	ks, err := a.s.keyStore(r.Context(), cfg)
	if err == nil {
		err = ks.Set(name, secret)
	}
	if err != nil {
		a.s.logf("store the key of %s: the key store refused it", p)
		return nil, problemf("engine_unavailable", "Kestiro could not store the key on this computer. Use a terminal instead: kestiro disclose connect %s.", p)
	}
	a.s.audit(r, "disclosure.key", "Stored a key for "+desk.PlatformName(p), map[string]any{"platform": p})
	return a.overview(r, s)
}

// ---------------------------------------------------------------- programmes

func (a *deskAPI) programmes(w http.ResponseWriter, r *http.Request) {
	if !a.ready() {
		a.closed(w, r)
		return
	}
	ps, err := a.d.Service.Programs(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	listPage(w, r, ps, true)
}

func (a *deskAPI) programme(r *http.Request, s *desk.Service) (any, error) {
	return s.Program(r.Context(), r.PathValue("programme_id"))
}

// AddProgrammeRequest reads a programme from its platform, from a file the
// person saved, from a vendor's security.txt, or takes what they wrote down.
type AddProgrammeRequest struct {
	From     string `json:"from"` // platform, file, security_txt or manual
	Platform string `json:"platform,omitempty"`
	Handle   string `json:"handle,omitempty"`
	File     string `json:"file,omitempty"`
	Host     string `json:"host,omitempty"`
	Name     string `json:"name,omitempty"`
	URL      string `json:"url,omitempty"`
	Email    string `json:"email,omitempty"`
	// Addresses the written policy allows and does not allow.
	InScope    []string `json:"in_scope,omitempty"`
	OutOfScope []string `json:"out_of_scope,omitempty"`
}

func (a *deskAPI) addProgramme(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[AddProgrammeRequest](r, false)
	if err != nil {
		return nil, err
	}
	if b.From == "security_txt" {
		return s.ImportSecurityTxt(r.Context(), b.Host, a.actor())
	}
	p, err := platformOf(b.Platform)
	if err != nil {
		return nil, err
	}
	switch b.From {
	case "platform":
		return s.ImportFromPlatform(r.Context(), p, b.Handle, a.actor())
	case "file":
		return s.ImportFromFile(r.Context(), p, b.Handle, []byte(b.File), a.actor())
	case "manual":
		n := desk.Program{Platform: p, Handle: b.Handle, Name: b.Name, URL: b.URL}
		if b.Email != "" {
			n.Contacts = []desk.Contact{{Kind: "email", Value: b.Email, Source: "typed by " + a.actor()}}
		}
		for i, list := range [][]string{b.InScope, b.OutOfScope} {
			for _, v := range list {
				n.Scope = append(n.Scope, desk.ScopeItem{Value: v, InScope: i == 0})
			}
		}
		return s.AddProgram(r.Context(), n, a.actor())
	}
	return nil, invalidField("from", "Choose platform, file, security_txt or manual.")
}

func (a *deskAPI) removeProgramme(r *http.Request, s *desk.Service) (any, error) {
	return deskGone{}, s.RemoveProgram(r.Context(), r.PathValue("programme_id"), a.actor())
}

func (a *deskAPI) rules(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[desk.RulesEdit](r, false)
	if err != nil {
		return nil, err
	}
	return s.SetRules(r.Context(), r.PathValue("programme_id"), b, a.actor())
}

type AllowTestingRequest struct {
	desk.AuthorizeRequest
	ApprovalID string `json:"approval_id,omitempty"`
}

func (a *deskAPI) allow(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[AllowTestingRequest](r, false)
	if err != nil {
		return nil, err
	}
	return s.Authorize(r.Context(), r.PathValue("programme_id"), b.AuthorizeRequest, b.ApprovalID, a.actor())
}

func (a *deskAPI) revoke(r *http.Request, s *desk.Service) (any, error) {
	return s.Revoke(r.Context(), r.PathValue("programme_id"), a.actor())
}

func (a *deskAPI) acceptChange(r *http.Request, s *desk.Service) (any, error) {
	return s.AcceptChange(r.Context(), r.PathValue("programme_id"), a.actor())
}

// SyncProgrammeRequest reads a programme again. Kestiro cannot read one that
// was written down or came from a file; there the person compares it with
// the programme's page and says that it still holds.
type SyncProgrammeRequest struct {
	StillHolds bool `json:"still_holds,omitempty"`
}

func (a *deskAPI) syncProgramme(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[SyncProgrammeRequest](r, true)
	if err != nil {
		return nil, err
	}
	if b.StillHolds {
		return s.Recheck(r.Context(), r.PathValue("programme_id"), a.actor())
	}
	return s.Sync(r.Context(), r.PathValue("programme_id"), a.actor())
}

type CheckTargetRequest struct {
	Target string `json:"target"`
}

func (a *deskAPI) check(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[CheckTargetRequest](r, false)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(b.Target) == "" {
		return nil, invalidField("target", "Type the address you want to test.")
	}
	return s.ExplainTarget(r.Context(), r.PathValue("programme_id"), b.Target)
}

// ---------------------------------------------------------------- research

func (a *deskAPI) research(w http.ResponseWriter, r *http.Request) {
	if !a.ready() {
		a.closed(w, r)
		return
	}
	cs, err := a.d.Service.Copies(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	listPage(w, r, cs, true)
}

type StartResearchRequest struct {
	desk.ResearchRequest
	BudgetUSD *float64 `json:"budget_usd,omitempty"`
}

func (a *deskAPI) startResearch(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[StartResearchRequest](r, false)
	if err != nil {
		return nil, err
	}
	if b.BudgetUSD != nil && *b.BudgetUSD <= 0 {
		return nil, invalidField("budget_usd", "Give an amount above zero, or leave it empty.")
	}
	if a.d.Engine == nil {
		return nil, problemf("engine_unavailable", "Research is not available in this console.")
	}
	c, err := s.StartResearch(r.Context(), b.ResearchRequest, a.actor())
	if err != nil {
		return nil, err
	}
	a.run(c, func(ctx context.Context) error {
		_, err := s.RunResearch(ctx, c.ID, a.d.Engine(b.BudgetUSD), nil)
		return err
	})
	return deskStarted{c}, nil
}

type StartTestRequest struct {
	ProgrammeID string `json:"programme_id"`
	Target      string `json:"target"`
}

func (a *deskAPI) startTest(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[StartTestRequest](r, false)
	if err != nil {
		return nil, err
	}
	if a.d.Live == nil {
		return nil, problemf("engine_unavailable", "Live tests are not available in this console.")
	}
	c, err := s.StartLive(r.Context(), b.ProgrammeID, b.Target, a.actor())
	if err != nil {
		return nil, err
	}
	a.run(c, func(ctx context.Context) error { _, err := s.RunTest(ctx, c.ID, a.d.Live, nil); return err })
	return deskStarted{c}, nil
}

// run works in the background until it is done, a person stops it, Stop
// agents is turned on or the console closes.
func (a *deskAPI) run(c *desk.Copy, f func(context.Context) error) {
	ctx, cancel := context.WithCancelCause(a.s.runCtx)
	a.mu.Lock()
	a.running[c.ID] = cancel
	a.mu.Unlock()
	a.s.wg.Add(1)
	go func() {
		defer a.s.wg.Done()
		defer func() {
			a.mu.Lock()
			delete(a.running, c.ID)
			a.mu.Unlock()
			cancel(nil)
		}()
		// How it ended is written to the copy; the page shows it.
		if err := f(ctx); err != nil && core.CodeOf(err) != core.ExitRefused && ctx.Err() == nil {
			a.s.logf("research on %s ended with an error: %s", c.Key, redact.String(err.Error()))
		}
	}()
}

func (a *deskAPI) stopAll(why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, cancel := range a.running {
		cancel(core.Refused("%s", why))
	}
}

func (a *deskAPI) stopResearch(r *http.Request, s *desk.Service) (any, error) {
	c, err := s.Copy(r.Context(), r.PathValue("copy_id"))
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	cancel := a.running[c.ID]
	a.mu.Unlock()
	if cancel == nil {
		return nil, problemf("conflict", "This does not run in this console.")
	}
	cancel(core.Refused("Stopped by %s", a.actor()))
	a.s.audit(r, "disclosure.stopped", c.Key, map[string]any{"copy_id": c.ID})
	return deskStarted{c}, nil
}

func (a *deskAPI) removeCopy(r *http.Request, s *desk.Service) (any, error) {
	return deskGone{}, s.RemoveCopy(r.Context(), r.PathValue("copy_id"), a.actor())
}

// ---------------------------------------------------------------- reports

// slim leaves out the file contents of a change; the diff shows them.
func slim(r *desk.Report) *desk.Report {
	if r == nil || r.Patch == nil {
		return r
	}
	c, p := *r, *r.Patch
	p.Files = nil
	c.Patch = &p
	return &c
}

func (a *deskAPI) reports(w http.ResponseWriter, r *http.Request) {
	if !a.ready() {
		a.closed(w, r)
		return
	}
	f := desk.ReportFilter{State: r.URL.Query().Get("state")}
	if v := r.URL.Query().Get("platform"); v != "" {
		p, err := platformOf(v)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		f.Platform = p
	}
	rs, err := a.d.Service.Reports(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	for i := range rs {
		rs[i] = *slim(&rs[i])
	}
	listPage(w, r, rs, true)
}

func (a *deskAPI) id(r *http.Request) string { return r.PathValue("report_id") }

// report answers with everything a decision needs. Opening it in the console
// starts the review time.
func (a *deskAPI) report(r *http.Request, s *desk.Service) (any, error) {
	if r.URL.Query().Get("open") == "true" {
		s.Opened(r.Context(), a.id(r), a.actor())
	}
	return a.view(r, s)
}

func (a *deskAPI) view(r *http.Request, s *desk.Service) (any, error) {
	v, err := s.View(r.Context(), a.id(r))
	if err != nil {
		return nil, err
	}
	v.Report = slim(v.Report)
	return v, nil
}

// changed answers a change of a report with the new view.
func (a *deskAPI) changed(r *http.Request, s *desk.Service, _ *desk.Report, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return a.view(r, s)
}

// proof plays the signed proof of a report step by step, in the form of the
// Live tests page.
func (a *deskAPI) proof(r *http.Request, s *desk.Service) (any, error) {
	rep, e, why, err := s.Proof(r.Context(), a.id(r))
	if err != nil {
		return nil, err
	}
	out := PentestProof{RuleID: rep.RuleID, Title: rep.Draft.Title, Label: core.LabelVerified, Proof: "valid", Steps: []PentestProofStep{}}
	if why != "" {
		out.Label, out.Proof = core.LabelLikely, "invalid"
		return out, nil
	}
	if rep.Kind == desk.KindLive {
		return liveProof(rep, e.Folder, out), nil
	}
	add := func(title, text string) {
		if strings.TrimSpace(text) != "" {
			out.Steps = append(out.Steps, PentestProofStep{N: len(out.Steps) + 1, Title: title, ResponseExcerpt: redact.String(text)})
		}
	}
	add("The test that shows the flaw", e.Test)
	add("What it printed with the code as it is", strings.TrimSpace(e.Command+"\n\n"+e.Output))
	if p := rep.Patch; p != nil && p.FailedBefore && p.PassedAfter {
		add("The test that keeps the fix", p.TestPath+"\n\nIt fails without the fix and passes with it.")
	}
	return out, nil
}

func liveProof(rep *desk.Report, folder string, out PentestProof) PentestProof {
	b, err := os.ReadFile(filepath.Join(folder, "pentest-run.json"))
	if err != nil {
		return out
	}
	var run pentest.Report
	if json.Unmarshal(b, &run) != nil {
		return out
	}
	// The report was made from one of these results, in the same order.
	var best *pentest.Result
	for i, in := range pentest.FindingInputs(&run, folder) {
		if in.RuleID == rep.RuleID && in.Location.File == rep.File {
			best = &run.Results[i]
			break
		}
	}
	if best == nil {
		return out
	}
	p := toProof(&run, best, out.Proof)
	p.Title = out.Title
	return p
}

// DisclosurePreview is the public page as it would be now.
type DisclosurePreview struct {
	HTML string `json:"html"`
}

func (a *deskAPI) preview(r *http.Request, s *desk.Service) (any, error) {
	b, err := s.Preview(r.Context(), a.id(r))
	if err != nil {
		return nil, err
	}
	return DisclosurePreview{HTML: string(b)}, nil
}

func (a *deskAPI) edit(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[desk.ReportEdit](r, false)
	if err != nil {
		return nil, err
	}
	rep, err := s.EditReport(r.Context(), a.id(r), b, a.actor())
	return a.changed(r, s, rep, err)
}

type ReportReadRequest struct {
	Digest string `json:"digest"`
}

func (a *deskAPI) read(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[ReportReadRequest](r, false)
	if err != nil {
		return nil, err
	}
	rep, err := s.MarkReviewed(r.Context(), a.id(r), b.Digest, a.actor())
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) drop(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[DisclosureReasonRequest](r, false)
	if err != nil {
		return nil, err
	}
	rep, err := s.Drop(r.Context(), a.id(r), b.Reason, a.actor())
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) restore(r *http.Request, s *desk.Service) (any, error) {
	rep, err := s.Restore(r.Context(), a.id(r), a.actor())
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) notDuplicate(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[DisclosureReasonRequest](r, false)
	if err != nil {
		return nil, err
	}
	rep, err := s.OverrideDuplicate(r.Context(), a.id(r), b.Reason, a.actor())
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) duplicateCheck(r *http.Request, s *desk.Service) (any, error) {
	rep, err := s.RecheckDuplicate(r.Context(), a.id(r), a.actor())
	return a.changed(r, s, rep, err)
}

type ReportSubmittedRequest struct {
	Reference string `json:"reference,omitempty"`
	URL       string `json:"url,omitempty"`
}

func (a *deskAPI) submitted(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[ReportSubmittedRequest](r, true)
	if err != nil {
		return nil, err
	}
	rep, err := s.Submitted(r.Context(), a.id(r), b.Reference, b.URL, a.actor())
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) notSubmitted(r *http.Request, s *desk.Service) (any, error) {
	rep, err := s.NotSubmitted(r.Context(), a.id(r), a.actor())
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) outcome(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[desk.OutcomeEdit](r, false)
	if err != nil {
		return nil, err
	}
	rep, err := s.RecordOutcome(r.Context(), a.id(r), b, a.actor())
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) readAnswer(r *http.Request, s *desk.Service) (any, error) {
	rep, err := s.ReadAnswer(r.Context(), a.id(r), a.actor())
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) fixed(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[desk.FixEdit](r, true)
	if err != nil {
		return nil, err
	}
	rep, err := s.RecordFix(r.Context(), a.id(r), b, a.actor())
	return a.changed(r, s, rep, err)
}

type ExtendDeadlineRequest struct {
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

func (a *deskAPI) extend(r *http.Request, s *desk.Service) (any, error) {
	b, err := body[ExtendDeadlineRequest](r, false)
	if err != nil {
		return nil, err
	}
	rep, err := s.Extend(r.Context(), a.id(r), b.Until, b.Reason, a.actor())
	return a.changed(r, s, rep, err)
}

// ---------------------------------------------------------------- the clicks that let something out

// ReleaseRequest carries the request that the person confirmed on their
// device. The first call goes without one and is answered with it.
type ReleaseRequest struct {
	ApprovalID string `json:"approval_id,omitempty"`
	// ViaGitHub asks GitHub for the CVE number.
	ViaGitHub bool `json:"via_github,omitempty"`
}

func (a *deskAPI) click(r *http.Request) (ReleaseRequest, desk.Click, error) {
	b, err := body[ReleaseRequest](r, true)
	return b, desk.Click{By: a.actor(), ApprovalID: b.ApprovalID}, err
}

// submit sends one report.
func (a *deskAPI) submit(r *http.Request, s *desk.Service) (any, error) {
	b, c, err := a.click(r)
	if err != nil {
		return nil, err
	}
	// The confirmation itself sends the report (hDecideApproval), and the
	// page asks again with the same request afterwards.
	if b.ApprovalID != "" {
		if rep, err := s.Report(r.Context(), a.id(r)); err != nil {
			return nil, err
		} else if rep.Sent != nil && rep.Sent.ApprovalID == b.ApprovalID {
			return a.view(r, s)
		}
		// The same goes for a send that failed: it is no second attempt.
		if p, ok := a.notSent.Load(b.ApprovalID + " " + a.id(r)); ok {
			return nil, p.(*Problem)
		}
	}
	rep, err := s.ReleaseReport(r.Context(), a.id(r), c)
	a.released(r, "report", err)
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) released(r *http.Request, what string, err error) {
	if err == nil {
		a.s.audit(r, "disclosure.released", what+" "+a.id(r), nil)
	}
}

// answered sends a report whose request a person approved, with their device,
// on the Approvals page of this console. It is the same click: one person,
// one item, in the same request (UI-005). Answers from a phone or another
// program do not come here; the person sends such a report from its page.
func (a *deskAPI) answered(r *http.Request, rec approvals.Record) *Problem {
	id, _ := rec.Data["report_id"].(string)
	if rec.Source != approvals.SourceDisclosure || rec.Kind != "report" || id == "" || !a.ready() {
		return nil
	}
	if !rec.Approved() {
		// Back to the review list, with the reason.
		if err := a.d.Service.Settle(r.Context()); err != nil {
			a.s.logf("a denied report could not be put back: %s", redact.String(err.Error()))
		}
		return nil
	}
	if _, err := a.d.Service.ReleaseReport(r.Context(), id, desk.Click{By: a.actor(), ApprovalID: rec.ID}); err != nil {
		p := a.problem(r, err)
		p.Title = "Approved, but not sent"
		a.notSent.Store(rec.ID+" "+id, p)
		return p
	}
	a.s.audit(r, "disclosure.released", "report "+id, nil)
	return nil
}

func (a *deskAPI) cve(r *http.Request, s *desk.Service) (any, error) {
	b, c, err := a.click(r)
	if err != nil {
		return nil, err
	}
	rep, err := s.ReleaseCVE(r.Context(), a.id(r), b.ViaGitHub, c)
	a.released(r, "CVE request", err)
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) offerFix(r *http.Request, s *desk.Service) (any, error) {
	_, c, err := a.click(r)
	if err != nil {
		return nil, err
	}
	rep, err := s.ReleaseFix(r.Context(), a.id(r), c)
	a.released(r, "fix", err)
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) publish(r *http.Request, s *desk.Service) (any, error) {
	_, c, err := a.click(r)
	if err != nil {
		return nil, err
	}
	rep, err := s.ReleasePage(r.Context(), a.id(r), c)
	a.released(r, "page", err)
	return a.changed(r, s, rep, err)
}

func (a *deskAPI) unpublish(r *http.Request, s *desk.Service) (any, error) {
	rep, err := s.Unpublish(r.Context(), a.id(r), a.actor())
	return a.changed(r, s, rep, err)
}
