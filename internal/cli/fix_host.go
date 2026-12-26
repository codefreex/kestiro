// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/store"
)

// fixAccounts are the code host accounts of this person: the ones in the
// environment and the ones connected in the console. The command line uses the
// environment first, as the hosts' own tools do; the console the connected one.
func fixAccounts(db *store.DB, ks connectors.Keys, savedFirst bool) codehost.Accounts {
	return codehost.Accounts{Getenv: os.Getenv, SavedFirst: savedFirst, Connected: (&connectors.Store{DB: db, Keys: ks}).CodeHostAccount}
}

// fixKeys opens the key store when a token is needed, and not before.
type fixKeys struct {
	app  *App
	once sync.Once
	ks   connectors.Keys
	err  error
}

func (k *fixKeys) open() (connectors.Keys, error) {
	k.once.Do(func() {
		cfg, err := loadUserConfig(k.app)
		if err != nil {
			k.err = err
			return
		}
		ks, err := openKeyStore(context.Background(), cfg)
		if err != nil {
			k.err = err
			return
		}
		k.ks = ks
	})
	return k.ks, k.err
}

func (k *fixKeys) Set(name, secret string) error {
	ks, err := k.open()
	if err != nil {
		return err
	}
	return ks.Set(name, secret)
}

func (k *fixKeys) Delete(name string) error {
	ks, err := k.open()
	if err != nil {
		return err
	}
	return ks.Delete(name)
}

func (k *fixKeys) Lookup(name string, env ...string) (string, string, error) {
	ks, err := k.open()
	if err != nil {
		return "", "", err
	}
	return ks.Lookup(name, env...)
}

// fixService keeps the fixes of this computer: the same ones for the command
// line, the console and the watchers.
func fixService(ctx context.Context, app *App, db *store.DB, st *findings.Store, savedFirst bool) (*deliver.Service, error) {
	ap, err := grdApprovals(ctx, app)
	if err != nil {
		return nil, err
	}
	rec, err := grdRecorder(ctx, app)
	if err != nil {
		return nil, err
	}
	kill, err := grdKill(ctx, app)
	if err != nil {
		return nil, err
	}
	return &deliver.Service{DB: db, Findings: st, Accounts: fixAccounts(db, &fixKeys{app: app}, savedFirst), Approvals: ap, Recorder: rec,
		Automation: func(ctx context.Context) (deliver.Levels, error) { return api.FixLevels(ctx, db) },
		Stopped: func(context.Context) (string, bool) {
			e, on := kill.Stopped("", "")
			return e.Reason, on
		},
		Tell:    func(ctx context.Context, r *deliver.Record, e deliver.Event) { fixTell(ctx, app, r, e) },
		Checked: func(ctx context.Context, c *deliver.DeployCheck) { fixChecked(ctx, app, c) },
	}, nil
}

// fixAdvisories checks that a new version has no known flaw of its own.
// Tests replace it.
var fixAdvisories = func(app *App) deps.Source {
	if app.Offline {
		return nil
	}
	return &deps.OSV{CacheDir: scan.DefaultCacheDir()}
}

// fixTell sends what Kestiro did by itself to the team's channel.
func fixTell(ctx context.Context, app *App, r *deliver.Record, e deliver.Event) {
	kind := map[string]string{"pr_opened": notify.EventFixPROpened, "merged": notify.EventFixMerged}[e.Kind]
	if kind == "" || r.Pull == nil {
		return
	}
	fixAlert(ctx, app, notify.Event{ID: r.ID + ":" + e.Kind, Type: kind, Time: e.At, Severity: core.SevInfo, Title: e.Text, Summary: r.FindingTitle, Link: r.Pull.URL})
}

// fixChecked tells people about a flaw that is still there after a deploy.
func fixChecked(ctx context.Context, app *App, c *deliver.DeployCheck) {
	if c.Alarming() {
		fixAlert(ctx, app, notify.Event{ID: c.ID, Type: notify.EventMonitorAlert, Time: c.At, Severity: core.SevHigh, Title: c.Label + ": " + c.FindingID + " " + c.FindingTitle, Summary: c.Detail})
	}
}

func fixAlert(ctx context.Context, app *App, ev notify.Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	c := &cobra.Command{}
	c.SetContext(context.WithoutCancel(ctx))
	if err := domeSendAlert(c, app, ev); err != nil {
		app.Infof("Warning: the alert was not delivered: %v", err)
	}
}
