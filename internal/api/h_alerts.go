// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/alerts"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/slackapp"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/ti"
)

// AlertOptions tune how the console sends alerts.
type AlertOptions struct {
	// Advisories asks the enabled sources for new advisories. Nil uses only
	// what is on this computer.
	Advisories func() *ti.Fetcher
	// Offline sends nothing over the network.
	Offline bool
	// CloudLink is the page of Kestiro Cloud where held actions can be
	// answered, or empty.
	CloudLink func(ctx context.Context) string
}

// alertState is the server's part in sending alerts.
type alertState struct {
	once sync.Once
	hub  *alerts.Hub
	addr string // guarded by Server.mu
}

// AlertChannels reads the channels: those a person set up and the one named
// in the settings file.
func AlertChannels(db *notify.ChannelStore, cfg *config.Config) *notify.ChannelStore {
	if cfg != nil && cfg.Notify.SlackWebhookEnv != "" {
		db.Fallback = []notify.Channel{{ID: "slack", Kind: notify.KindSlack, Enabled: true,
			Settings: notify.ChannelSettings{Env: map[string]string{"url": cfg.Notify.SlackWebhookEnv}}}}
	}
	return db
}

// SlackListener answers the buttons of one Slack app channel.
func SlackListener(ch notify.Channel, st *notify.ChannelStore, appr *approvals.Service, kill *killswitch.Switch, logf func(string, ...any)) (*slackapp.Listener, error) {
	l := &slackapp.Listener{Approvals: appr, API: ch.Settings.SlackAPI, Client: st.Client, Logf: logf,
		Stop: func(ctx context.Context, by, reason string) error {
			_, err := kill.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: reason, Actor: by, Source: "slack"})
			var sig *killswitch.SignalError
			if errors.As(err, &sig) {
				err = nil // stored; other programs see it at their next look
			}
			return err
		}}
	var err error
	for name, into := range map[string]*string{"app_token": &l.AppToken, "bot_token": &l.BotToken, "signing_secret": &l.SigningSecret} {
		if *into, err = st.Secret(ch, name); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// alertHub is the hub that reads what happens and sends the alerts.
func (s *Server) alertHub() *alerts.Hub {
	s.alerts.once.Do(func() {
		cfg, err := s.loadConfig()
		if err != nil {
			cfg = nil
		}
		st := AlertChannels(&notify.ChannelStore{DB: s.o.DB, Keys: lazyKeys{s}, Now: s.o.Now, Getenv: os.Getenv, Offline: s.o.Alerts.Offline}, cfg)
		h := &alerts.Hub{DB: s.o.DB, Channels: st, Approvals: s.appr, CloudLink: s.o.Alerts.CloudLink, Now: s.o.Now, Logf: s.logf,
			Advisories: &alerts.AdvisoryWatch{DB: s.o.DB, Findings: s.fnd, Fetcher: s.o.Alerts.Advisories, Now: s.o.Now, Logf: s.logf},
			Listen: func(ctx context.Context, ch notify.Channel) error {
				l, err := SlackListener(ch, st, s.appr, s.kill, s.logf)
				if err != nil {
					return err
				}
				return l.Run(ctx)
			}}
		s.alerts.hub = h
	})
	return s.alerts.hub
}

// mountAlerts registers the alert settings and sends alerts while the
// console is open.
func (s *Server) mountAlerts(mux *http.ServeMux) {
	const v = "/api/v1"
	h := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, f) }
	person := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(f)) }
	h("GET "+v+"/alerts", s.hAlerts)
	person("PUT "+v+"/alerts/rules", s.hPutAlertRules)
	person("POST "+v+"/alerts/channels", s.hAddAlertChannel)
	person("PATCH "+v+"/alerts/channels/{alert_channel_id}", s.hChangeAlertChannel)
	person("DELETE "+v+"/alerts/channels/{alert_channel_id}", s.hRemoveAlertChannel)
	person("POST "+v+"/alerts/channels/{alert_channel_id}/test", s.hTestAlertChannel)
	h("GET "+v+"/alerts/sent", s.hAlertsSent)
	person("PUT "+v+"/alerts/people/{approver_name}", s.hPutApprover)
	person("DELETE "+v+"/alerts/people/{approver_name}", s.hRemoveApprover)

	hub := s.alertHub()
	s.wg.Add(2)
	go func() { defer s.wg.Done(); _ = hub.Run(s.runCtx) }()
	go func() { defer s.wg.Done(); s.sayWhereConsoleIs(s.runCtx) }()
}

// sayWhereConsoleIs lets alerts link to this console while it is open.
func (s *Server) sayWhereConsoleIs(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	said, at := "", time.Time{}
	for {
		s.mu.RLock()
		addr := s.alerts.addr
		s.mu.RUnlock()
		if addr != "" && (addr != said || time.Since(at) > 45*time.Second) {
			if err := alerts.ConsoleAt(ctx, s.alertHub().Channels, "http://"+addr, s.now()); err == nil {
				said, at = addr, time.Now()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) alertErr(w http.ResponseWriter, r *http.Request, field string, err error) {
	switch {
	case errors.Is(err, notify.ErrNoChannel):
		writeProblem(w, r, problemf("not_found", "There is no such alert channel."))
	case errors.Is(err, notify.ErrBadChannel):
		writeProblem(w, r, invalidField(field, upperFirst(strings.TrimPrefix(redact.String(err.Error()), notify.ErrBadChannel.Error()+": "))+"."))
	case errors.Is(err, approvals.ErrNoPerson):
		writeProblem(w, r, problemf("not_found", "There is no such approver."))
	default:
		s.fail(w, r, err)
	}
}

func (s *Server) channelOut(ctx context.Context, c notify.Channel, last map[string]notify.Delivery) AlertChannelView {
	out := AlertChannelView{ID: c.ID, Kind: c.Kind, KindLabel: notify.KindLabel(c.Kind), Name: c.Name(), Enabled: c.Enabled, IgnoreQuiet: c.IgnoreQuiet, FromFile: c.FromFile, Categories: []string{},
		Settings: AlertChannelSettings{Label: c.Settings.Label, Host: c.Settings.Host, Port: c.Settings.Port, Security: c.Settings.Security, Username: c.Settings.Username,
			From: c.Settings.From, To: c.Settings.To, URL: c.Settings.URL, SlackChannel: c.Settings.SlackChannel, Env: c.Settings.Env}}
	for _, cat := range c.Categories {
		out.Categories = append(out.Categories, string(cat))
	}
	n, err := s.alertHub().Channels.Notifier(c)
	if err == nil {
		if ck, ok := n.(interface{ Check() error }); ok {
			err = ck.Check()
		}
	}
	if err != nil {
		out.Problem = upperFirst(strings.TrimPrefix(redact.String(err.Error()), notify.ErrBadChannel.Error()+": ")) + "."
	} else if why := alerts.ListenProblem(ctx, s.alertHub().Channels, c); why != "" {
		out.Problem = why + "."
	}
	if d, ok := last[c.ID]; ok {
		out.LastDelivery = &AlertDelivery{EventType: d.EventType, OK: d.OK, Error: d.Error, At: d.CreatedAt}
	}
	return out
}

func (s *Server) lastDeliveries(ctx context.Context) map[string]notify.Delivery {
	out := map[string]notify.Delivery{}
	list, err := (&notify.DeliveryLog{DB: s.o.DB.DB}).Recent(ctx, 200)
	if err != nil {
		return out
	}
	for _, d := range list {
		if _, ok := out[d.Channel]; !ok {
			out[d.Channel] = d
		}
	}
	return out
}

func rulesOut(set notify.Settings) AlertRules {
	return AlertRules{Quiet: AlertQuietHours{Enabled: set.Quiet.Enabled, From: set.Quiet.From, To: set.Quiet.To, Zone: set.Quiet.Zone, HoldUrgent: set.Quiet.HoldUrgent},
		GroupSeconds: set.GroupSeconds, MaxPerMinute: set.MaxPerMinute, ReminderMinutes: set.ReminderMinutes, ConsoleURL: set.ConsoleURL,
		DueDays: AlertDueDays{Critical: set.Due.Critical, High: set.Due.High, Medium: set.Due.Medium, Low: set.Due.Low}}
}

func approverOut(p approvals.Person) ApproverView {
	return ApproverView{Name: p.Name, Email: p.Email, SlackTeam: p.SlackTeam, SlackUser: p.SlackUser, Roles: nonNilStrings(p.Roles)}
}

// GET /alerts
func (s *Server) hAlerts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hub := s.alertHub()
	list, err := hub.Channels.List(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	set, err := hub.Center().Settings(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	people, err := s.appr.People(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := AlertsView{Channels: []AlertChannelView{}, Rules: rulesOut(set), Categories: []AlertCategoryView{}, People: []ApproverView{}}
	last := s.lastDeliveries(ctx)
	for _, c := range list {
		out.Channels = append(out.Channels, s.channelOut(ctx, c, last))
	}
	for _, c := range notify.Categories {
		out.Categories = append(out.Categories, AlertCategoryView{ID: string(c.ID), Label: c.Label, About: c.About, Default: c.Default})
	}
	for _, p := range people {
		out.People = append(out.People, approverOut(p))
	}
	out.Waiting, _, _ = hub.Center().Waiting(ctx)
	writeJSON(w, http.StatusOK, out)
}

// PUT /alerts/rules
func (s *Server) hPutAlertRules(w http.ResponseWriter, r *http.Request) {
	var b AlertRules
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	set := notify.Settings{Quiet: notify.Quiet{Enabled: b.Quiet.Enabled, From: b.Quiet.From, To: b.Quiet.To, Zone: strings.TrimSpace(b.Quiet.Zone), HoldUrgent: b.Quiet.HoldUrgent},
		GroupSeconds: b.GroupSeconds, MaxPerMinute: b.MaxPerMinute, ReminderMinutes: b.ReminderMinutes, ConsoleURL: strings.TrimSpace(b.ConsoleURL),
		Due: notify.DueDays{Critical: b.DueDays.Critical, High: b.DueDays.High, Medium: b.DueDays.Medium, Low: b.DueDays.Low}}
	if err := set.Validate(); err != nil {
		writeProblem(w, r, invalidField("rules", upperFirst(err.Error())+"."))
		return
	}
	if err := s.alertHub().Center().SaveSettings(r.Context(), set, s.o.Actor); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "alerts.rules", "Changed when alerts are sent", b)
	writeJSON(w, http.StatusOK, rulesOut(set))
}

func (s *Server) saveAlertChannel(w http.ResponseWriter, r *http.Request, c notify.Channel, in AlertChannelInput, fresh bool) {
	if in.Enabled != nil {
		c.Enabled = *in.Enabled
	}
	if in.IgnoreQuiet != nil {
		c.IgnoreQuiet = *in.IgnoreQuiet
	}
	if in.Categories != nil {
		c.Categories = []notify.Category{}
		for _, id := range *in.Categories {
			c.Categories = append(c.Categories, notify.Category(id))
		}
	}
	if b := in.Settings; b != nil {
		c.Settings = notify.ChannelSettings{Label: strings.TrimSpace(b.Label), Host: strings.TrimSpace(b.Host), Port: b.Port, Security: b.Security, Username: strings.TrimSpace(b.Username),
			From: strings.TrimSpace(b.From), To: b.To, URL: strings.TrimSpace(b.URL), SlackChannel: strings.TrimSpace(b.SlackChannel), Env: b.Env, SlackAPI: c.Settings.SlackAPI}
	}
	ctx := r.Context()
	st := s.alertHub().Channels
	for name := range in.Secrets {
		if !slices.Contains(notify.SecretNames(c.Kind), name) {
			writeProblem(w, r, invalidField("secrets", "This kind of channel takes no secret with the name you gave. Nothing was saved."))
			return
		}
	}
	secrets, shown := in.Secrets, ""
	if fresh && c.Kind == notify.KindWebhook && strings.TrimSpace(secrets["secret"]) == "" && c.Settings.Env["secret"] == "" {
		sec, err := notify.NewSecret()
		if err != nil {
			s.fail(w, r, err)
			return
		}
		secrets, shown = map[string]string{"secret": sec}, sec
	}
	before, err := st.List(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	saved, err := st.Save(ctx, c, secrets, s.o.Actor)
	if err != nil {
		s.alertErr(w, r, "settings", err)
		return
	}
	if len(before) == 0 {
		// The first channel gets news, not history.
		if err := s.alertHub().Prime(ctx); err != nil {
			s.logf("alerts: %v", err)
		}
	}
	status, verb := http.StatusOK, "Changed"
	if fresh {
		status, verb = http.StatusCreated, "Added"
	}
	s.audit(r, "alerts.channel", verb+" alert channel "+saved.Name(), map[string]any{"channel": saved.ID, "kind": saved.Kind, "enabled": saved.Enabled, "categories": saved.Categories})
	writeJSON(w, status, AlertChannelSaved{Channel: s.channelOut(ctx, saved, s.lastDeliveries(ctx)), SigningSecret: shown})
}

// POST /alerts/channels
func (s *Server) hAddAlertChannel(w http.ResponseWriter, r *http.Request) {
	var in AlertChannelInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	label := ""
	if in.Settings != nil {
		label = in.Settings.Label
	}
	c := notify.Channel{Kind: in.Kind, Enabled: true, ID: notify.ChannelID(in.Kind, label)}
	if old, err := s.alertHub().Channels.Get(r.Context(), c.ID); err == nil && !old.FromFile {
		writeProblem(w, r, invalidField("settings.label", "There is a channel with this name already. Give this one another name."))
		return
	}
	s.saveAlertChannel(w, r, c, in, true)
}

// PATCH /alerts/channels/{alert_channel_id}
func (s *Server) hChangeAlertChannel(w http.ResponseWriter, r *http.Request) {
	var in AlertChannelInput
	if p := decode(r, &in, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	c, err := s.alertHub().Channels.Get(r.Context(), r.PathValue("alert_channel_id"))
	if err != nil {
		s.alertErr(w, r, "", err)
		return
	}
	if in.Kind != "" && in.Kind != c.Kind {
		writeProblem(w, r, invalidField("kind", "A channel keeps its kind. Remove it and add another one."))
		return
	}
	s.saveAlertChannel(w, r, c, in, false)
}

// DELETE /alerts/channels/{alert_channel_id}
func (s *Server) hRemoveAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("alert_channel_id")
	c, err := s.alertHub().Channels.Get(r.Context(), id)
	if err != nil {
		s.alertErr(w, r, "", err)
		return
	}
	if c.FromFile {
		writeProblem(w, r, problemf("conflict", "This channel is named in the Kestiro settings file. Remove notify.slack_webhook_env there, or turn the channel off here."))
		return
	}
	if err := s.alertHub().Channels.Remove(r.Context(), id); err != nil {
		s.alertErr(w, r, "", err)
		return
	}
	s.audit(r, "alerts.channel.remove", "Removed alert channel "+c.Name(), map[string]any{"channel": id})
	w.WriteHeader(http.StatusNoContent)
}

// POST /alerts/channels/{alert_channel_id}/test
func (s *Server) hTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("alert_channel_id")
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	res, err := s.alertHub().Channels.Test(ctx, id)
	if err != nil {
		s.alertErr(w, r, "", err)
		return
	}
	out := AlertTestResult{OK: res.OK, Message: "The test alert was accepted. Check that it arrived."}
	if !res.OK {
		out.Message = "The test alert was not accepted: " + redact.String(res.Error)
	}
	s.audit(r, "alerts.channel.test", "Tested alert channel "+id, map[string]any{"ok": res.OK})
	writeJSON(w, http.StatusOK, out)
}

// GET /alerts/sent: the last messages, or everything about one approval.
func (s *Server) hAlertsSent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	names := map[string]string{}
	if all, err := s.alertHub().Channels.List(ctx); err == nil {
		for _, c := range all {
			names[c.ID] = c.Name()
		}
	}
	name := func(id string) string {
		if n := names[id]; n != "" {
			return n
		}
		return id
	}
	out := []AlertSentView{}
	if id := r.URL.Query().Get("approval_id"); id != "" {
		list, err := s.alertHub().Center().About(ctx, "approval:"+id+":")
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, o := range list {
			if o.State == "dropped" {
				continue
			}
			out = append(out, AlertSentView{Channel: o.Channel, ChannelName: name(o.Channel), EventType: o.Type, Title: o.Title, OK: o.State == "sent",
				Waiting: o.State == "waiting" || o.State == "sending", Attempts: o.Tries, Error: o.Error, At: o.At})
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": out})
		return
	}
	list, err := (&notify.DeliveryLog{DB: s.o.DB.DB}).Recent(ctx, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range list {
		out = append(out, AlertSentView{Channel: d.Channel, ChannelName: name(d.Channel), EventType: d.EventType, OK: d.OK, Attempts: d.Attempts, Error: d.Error, At: d.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// PUT /alerts/people/{approver_name}
func (s *Server) hPutApprover(w http.ResponseWriter, r *http.Request) {
	var b ApproverBody
	if p := decode(r, &b, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	p, err := s.appr.SavePerson(r.Context(), approvals.Person{Name: r.PathValue("approver_name"), Email: b.Email, SlackTeam: b.SlackTeam, SlackUser: b.SlackUser, Roles: b.Roles}, s.o.Actor)
	if err != nil {
		writeProblem(w, r, invalidField("name", upperFirst(redact.String(err.Error()))+"."))
		return
	}
	s.audit(r, "alerts.people", "Saved approver "+p.Name, p)
	writeJSON(w, http.StatusOK, approverOut(p))
}

// DELETE /alerts/people/{approver_name}
func (s *Server) hRemoveApprover(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("approver_name")
	if err := s.appr.RemovePerson(r.Context(), name, s.o.Actor); err != nil {
		s.alertErr(w, r, "", err)
		return
	}
	s.audit(r, "alerts.people.remove", "Removed approver "+name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// restoreFailed tells people that a recovery failed or no longer holds, and
// starts the jobs that wait for that. The recovery of a store is on record on
// this computer and the alerts read it there, so it is not told twice.
func (s *Server) restoreFailed(ctx context.Context, id, title string, why []string, st *recoveryState) {
	if st != nil {
		for _, own := range st.IDs {
			var n int
			if err := s.o.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM rewind_store_recoveries WHERE id=? AND status='failed'`, own).Scan(&n); err == nil && n > 0 {
				return
			}
		}
	}
	if err := s.alertHub().RestoreFailed(ctx, id, title, strings.Join(why, "; ")); err != nil {
		s.logf("alerts: %v", err)
	}
}
