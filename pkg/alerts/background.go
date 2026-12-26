// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package alerts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/notify"
)

const (
	// LogFile is the background helper's log inside the Kestiro folder.
	LogFile    = "alerts.log"
	maxLog     = 1 << 20
	startAgain = 10 * time.Second // at most one start in this time
)

// errTemporary means this program cannot start itself in the background,
// because it is a test or a temporary build.
var errTemporary = errors.New("sending alerts in the background needs an installed kestiro program, not a temporary build")

func temporaryBuild(exe string) bool {
	p := filepath.ToSlash(exe)
	return exe == "" || strings.Contains(p, "/go-build") || strings.HasSuffix(strings.TrimSuffix(filepath.Base(exe), ".exe"), ".test")
}

// Teller is how a short program (a hook, a command, a gateway) tells people
// something: it leaves the message in the queue and makes sure that some
// Kestiro program sends it, without waiting for that.
type Teller struct {
	Hub *Hub
	// Home is the Kestiro folder and Exe the kestiro program to start.
	Home, Exe string
	// Args come before the helper's own arguments (--config, --offline).
	Args []string
	// started replaces how the helper is started. Only tests set it.
	started func(cmd *exec.Cmd) error
}

// Name implements approvals.Notifier.
func (t *Teller) Name() string { return "alerts" }

// NotifyApproval implements approvals.Notifier.
func (t *Teller) NotifyApproval(ctx context.Context, r approvals.Record) error {
	t.Hub.init()
	if err := t.Hub.appr.NotifyApproval(ctx, r); err != nil {
		return err
	}
	return t.send(ctx)
}

// Tell queues an alert and has it sent. It returns how many channels get it.
func (t *Teller) Tell(ctx context.Context, key string, e notify.Event) (int, error) {
	n, err := t.Hub.Center().Publish(ctx, key, e)
	if err != nil || n == 0 {
		return n, err
	}
	return n, t.send(ctx)
}

// Wake makes sure that some Kestiro program reads the sources now, for a
// command that just recorded something people may want to know.
func (t *Teller) Wake(ctx context.Context) error {
	t.Hub.init()
	all, err := t.Hub.Channels.List(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(all, t.Hub.Channels.Sends) || WorkerAlive(ctx, t.Hub.Channels, t.Hub.now()) {
		return nil
	}
	err = t.background(ctx)
	if errors.Is(err, errTemporary) {
		_, err = t.Hub.Step(ctx)
	}
	return err
}

func (t *Teller) send(ctx context.Context) error {
	n, _, err := t.Hub.Center().Waiting(ctx)
	if err != nil || n == 0 {
		return err
	}
	if WorkerAlive(ctx, t.Hub.Channels, t.Hub.now()) {
		return nil
	}
	err = t.background(ctx)
	if errors.Is(err, errTemporary) {
		// Nothing can be started: send now, in this program.
		_, err = t.Hub.Center().Deliver(ctx)
	}
	return err
}

// background starts `kestiro alerts run --until-idle` unless another program
// just did.
func (t *Teller) background(ctx context.Context) error {
	start := t.started
	if start == nil {
		if temporaryBuild(t.Exe) {
			return errTemporary
		}
		start = startDetached
	}
	now := t.Hub.now()
	res, err := t.Hub.DB.ExecContext(ctx, `INSERT INTO notify_marks(name,value,at) VALUES(?,?,?)
		ON CONFLICT(name) DO UPDATE SET value=excluded.value, at=excluded.at WHERE CAST(notify_marks.value AS INTEGER)<?`,
		startedMark, fmt.Sprint(now.UnixMilli()), now.Format(time.RFC3339Nano), now.Add(-startAgain).UnixMilli())
	if err != nil {
		return fmt.Errorf("start the alert helper: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	path := filepath.Join(t.Home, LogFile)
	if st, err := os.Stat(path); err == nil && st.Size() > maxLog {
		_ = os.Rename(path, path+".old")
	}
	lf, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open the log of the alert helper: %w", err)
	}
	defer lf.Close()
	cmd := exec.Command(t.Exe, append(slices.Clone(t.Args), "alerts", "run", "--until-idle")...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = t.Home, lf, lf
	cmd.Env = append(os.Environ(), "KESTIRO_HOME="+t.Home)
	if err := start(cmd); err != nil {
		return fmt.Errorf("start the alert helper: %w", err)
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}
