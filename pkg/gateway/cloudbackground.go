// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/store"
)

// The background program (`kestiro cloud follow`) keeps a linked computer in
// step with Kestiro Cloud while no gateway or console runs. Coding agents
// that use only hooks need it: a hook is a short program per action and
// cannot wait for a stop. It is started by kestiro cloud link and, should
// it have ended (a restart of the computer), by the next hook call.

// FollowLog is the background program's log inside the Kestiro folder.
const FollowLog = "cloud-follow.log"

const (
	factStarted   = "background_started"
	startAgain    = 10 * time.Second // at most one start in this time
	maxFollowLog  = 1 << 20
	hookStopCheck = 1500 * time.Millisecond
)

// ErrTemporaryBuild means this program cannot start itself in the
// background because it is a test or a temporary build.
var ErrTemporaryBuild = errors.New("the background program needs an installed kestiro program, not a temporary build")

func temporaryBuild(exe string) bool {
	p := filepath.ToSlash(exe)
	base := strings.TrimSuffix(filepath.Base(exe), ".exe")
	return strings.Contains(p, "/go-build") || strings.HasSuffix(base, ".test")
}

// StartBackground starts the background program unless one runs already.
// It returns whether it started one.
func StartBackground(ctx context.Context, db *store.DB, home, exe string) (bool, error) {
	if temporaryBuild(exe) {
		return false, ErrTemporaryBuild
	}
	fs, err := CloudFollowers(ctx, db)
	if err != nil {
		return false, err
	}
	for _, f := range fs {
		if f.Always {
			return false, nil
		}
	}
	// Two hooks at the same moment must not start two programs.
	now := time.Now().UTC()
	res, err := db.ExecContext(ctx, `INSERT INTO cloud_facts(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value WHERE value<?`,
		factStarted, now.Format(cloudTime), now.Add(-startAgain).Format(cloudTime))
	if err != nil {
		return false, fmt.Errorf("start the background program: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	logPath := filepath.Join(home, FollowLog)
	if st, err := os.Stat(logPath); err == nil && st.Size() > maxFollowLog {
		_ = os.Rename(logPath, logPath+".old")
	}
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return false, fmt.Errorf("open the log of the background program: %w", err)
	}
	defer lf.Close()
	cmd := exec.Command(exe, "cloud", "follow")
	cmd.Dir, cmd.Stdout, cmd.Stderr = home, lf, lf
	cmd.Env = append(os.Environ(), "KESTIRO_HOME="+home)
	if err := startDetached(cmd); err != nil {
		return false, fmt.Errorf("start the background program: %w", err)
	}
	_ = cmd.Process.Release()
	return true, nil
}

// HookLink is what a hook call needs to act on stops from Kestiro Cloud.
type HookLink struct {
	Home string
	// Exe is the kestiro program to start in the background.
	Exe string
	// Link opens this machine's link; it is called only when nothing on
	// this computer follows Cloud, because reading the credential takes
	// time.
	Link func(ctx context.Context) (*CloudLink, error)
}

// BeforeHook makes sure stops from Cloud count for this hook call. When a
// program follows Cloud, the stops are already here. Otherwise it starts
// the background program and asks Cloud once itself, for at most 1.5
// seconds; without a connection the local stops still count.
func (h HookLink) BeforeHook(ctx context.Context, db *store.DB, ks *killswitch.Switch) error {
	p, err := cloudclient.LoadProfile(h.Home)
	if err != nil || p.MachineID == "" {
		return err
	}
	fs, err := CloudFollowers(ctx, db)
	if err != nil || len(fs) > 0 {
		return err
	}
	share, err := LoadSharing(h.Home)
	if err != nil || share.Background {
		if _, err := StartBackground(ctx, db, h.Home, h.Exe); err != nil && !errors.Is(err, ErrTemporaryBuild) {
			return err
		}
	}
	link, err := h.Link(ctx)
	if err != nil || link == nil {
		return err
	}
	hctx, cancel := context.WithTimeout(ctx, hookStopCheck)
	defer cancel()
	if _, err := SyncCloudStops(hctx, db, ks, *link); err != nil {
		return fmt.Errorf("ask Kestiro Cloud for stops: %w", err)
	}
	return nil
}

// Answerable reports whether somebody can answer a held action of this
// computer from elsewhere now: Cloud is followed and gets held actions. A
// background program that was started a moment ago counts (the first action
// after linking or after the computer started): it sends what waits as soon
// as it runs. Whether it did is what ReachedCloud says.
func Answerable(ctx context.Context, db *store.DB, home string) bool {
	s, err := LoadSharing(home)
	if err != nil || !s.Approvals {
		return false
	}
	if fs, err := CloudFollowers(ctx, db); err != nil || len(fs) > 0 {
		return err == nil
	}
	if p, err := cloudclient.LoadProfile(home); err != nil || p.MachineID == "" || !s.Background {
		return false
	}
	v, err := getFact(ctx, db, factStarted)
	if err != nil || v == "" {
		return false
	}
	at, err := time.Parse(cloudTime, v)
	return err == nil && time.Since(at) < startAgain
}

// ReachedCloud reports whether Kestiro Cloud has this computer's held
// action, so somebody can see and answer it there.
func ReachedCloud(ctx context.Context, db *store.DB, approvalID string) bool {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_approvals WHERE local_id=? AND cloud_id<>''`, approvalID).Scan(&n)
	return err == nil && n > 0
}

// outdated ends the background program when it is not wanted any more: a
// person turned it off, the computer was disconnected, or an older one runs.
func (w *CloudWorker) outdated(ctx context.Context) (bool, error) {
	if s, err := LoadSharing(w.Home); err == nil && !s.Background {
		return true, nil
	}
	if _, err := w.profile(); err != nil {
		return true, err
	}
	var older int
	err := w.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_workers o, cloud_workers me WHERE me.holder=? AND o.holder<>me.holder AND o.always=1
		AND o.seen_at>? AND (o.started_at<me.started_at OR (o.started_at=me.started_at AND o.holder<me.holder))`,
		w.holder, time.Now().UTC().Add(-workerFresh).Format(cloudTime)).Scan(&older)
	return err == nil && older > 0, nil
}
