// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"os"
	"strings"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/alerts"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/ti"
)

// alertChannels are the alert channels of this computer.
func alertChannels(app *App, db *store.DB) *notify.ChannelStore {
	cfg, err := loadUserConfig(app)
	if err != nil {
		cfg = nil
	}
	return api.AlertChannels(&notify.ChannelStore{DB: db, Keys: &fixKeys{app: app}, Getenv: os.Getenv, Offline: app.Offline}, cfg)
}

// alertHub reads what happens on this computer and sends the alerts. It is
// what `kestiro alerts run` runs; short commands use alertTeller.
func alertHub(ctx context.Context, app *App, db *store.DB) (*alerts.Hub, error) {
	gp, err := guard.DefaultPaths()
	if err != nil {
		return nil, err
	}
	kill, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: gp.KillSignal})
	if err != nil {
		return nil, err
	}
	keys, err := fndTrustedKeys(nil, true)
	if err != nil {
		return nil, err
	}
	st := alertChannels(app, db)
	appr := approvals.New(db, approvals.Options{})
	h := &alerts.Hub{DB: db, Channels: st, Approvals: appr, CloudLink: alertCloudLink(app), Logf: app.Infof,
		Advisories: &alerts.AdvisoryWatch{DB: db, Findings: findings.New(db, findings.Options{Trusted: keys}), Logf: app.Infof},
		Listen: func(ctx context.Context, ch notify.Channel) error {
			l, err := api.SlackListener(ch, st, appr, kill, app.Infof)
			if err != nil {
				return err
			}
			return l.Run(ctx)
		}}
	if !app.Offline {
		h.Advisories.Fetcher = func() *ti.Fetcher { return intelFetcher(app) }
	} else {
		h.Listen = nil
	}
	return h, nil
}

// alertTeller lets a short command tell people something: the message is
// queued, and a Kestiro program that is running, or a small helper started
// for it, sends it.
func alertTeller(app *App, db *store.DB) *alerts.Teller {
	home, _ := store.Home()
	exe, _ := os.Executable()
	var args []string
	if app.ConfigPath != "" {
		args = append(args, "--config", app.ConfigPath)
	}
	if app.Offline {
		args = append(args, "--offline")
	}
	return &alerts.Teller{Hub: &alerts.Hub{DB: db, Channels: alertChannels(app, db), CloudLink: alertCloudLink(app)}, Home: home, Exe: exe, Args: args}
}

// tellPeople sends an alert to the channels that want it.
func tellPeople(ctx context.Context, app *App, ev notify.Event) error {
	db, err := app.DB(ctx)
	if err != nil {
		return err
	}
	if ev.Severity == "" {
		ev.Severity = core.SevInfo
	}
	_, err = alertTeller(app, db).Tell(context.WithoutCancel(ctx), alerts.KeyOf(ev), ev)
	return err
}

// advisoryAlert says that a new advisory needs someone now.
func advisoryAlert(a ti.Alert) notify.Event {
	return alerts.AdvisoryEvent(a.ID, a.Priority, a.Title, a.Reason)
}

// tellApprovers has every request that waits for a person announced, from
// whichever command, gateway or hook made it.
func tellApprovers(app *App) {
	approvals.SetDefaultNotifier(func(db *store.DB) approvals.Notifier { return alertTeller(app, db) })
}

// alertCloudLink is the page of Kestiro Cloud where held actions can be
// answered, when this computer is linked.
func alertCloudLink(app *App) func(context.Context) string {
	return func(context.Context) string {
		if app.Offline {
			return ""
		}
		l := cloudWebAddress()
		if l == "" {
			return ""
		}
		return strings.TrimRight(l, "/") + "/approvals"
	}
}
