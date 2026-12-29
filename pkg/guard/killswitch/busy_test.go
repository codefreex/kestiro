// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package killswitch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
	_ "modernc.org/sqlite"
)

// holdDB keeps the database locked for writing until release is called, as a
// long write transaction from another program would.
func holdDB(t *testing.T, signalPath string) (release func()) {
	t.Helper()
	dir := filepath.Dir(filepath.Dir(signalPath))
	dbPath := filepath.Join(dir, "kestiro.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO guard_kill_machine(id,team,changed_at) VALUES(1,'hold','x')
		ON CONFLICT(id) DO UPDATE SET team=excluded.team`); err != nil {
		_ = tx.Rollback()
		db.Close()
		t.Fatal(err)
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			_ = tx.Rollback()
			_ = db.Close()
		})
	}
	t.Cleanup(release)
	return release
}

// A database that is busy writing for seconds must not delay a stop: not in
// the program that stops, not in a gateway beside it. The limit is 1 second.
func TestREQ_GRD007_StopDoesNotWaitForABusyDatabase(t *testing.T) {
	cli, gw := openPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gw.Watch(ctx, 0)

	release := holdDB(t, cli.Path())
	done := make(chan error, 1)
	go func() {
		_, err := cli.Stop(context.Background(), Request{Scope: ScopeAgent, Target: "refund-bot", Reason: "refund loop"})
		done <- err
	}()

	start := time.Now()
	deadline := start.Add(time.Second)
	for {
		if _, stopped := gw.Stopped("refund-bot", ""); stopped {
			if took := time.Since(start); took >= time.Second {
				t.Fatalf("gateway saw the stop after %v", took)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("gateway did not see the stop within 1 second while the database was busy")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-done:
		t.Fatalf("Stop returned before the database took the change: %v", err)
	default:
	}
	// Reads of the old state must not lift it meanwhile.
	_ = gw.Reload(ctx)
	if _, stopped := gw.Stopped("refund-bot", ""); !stopped {
		t.Fatal("reload of the busy database lifted an announced stop")
	}
	if _, stopped := cli.Stopped("refund-bot", ""); !stopped {
		t.Fatal("the program that stopped lost the stop while the database was busy")
	}

	release()
	select {
	case err := <-done:
		if err != nil {
			var unsaved *UnsavedError
			if !errors.As(err, &unsaved) {
				t.Fatal(err)
			}
		}
	case <-time.After(8 * time.Second):
		t.Fatal("Stop did not finish after the database was released")
	}

	fresh, err := Open(ctx, cli.db, Options{SignalPath: filepath.Join(t.TempDir(), "other")})
	if err != nil {
		t.Fatal(err)
	}
	if _, stopped := fresh.Stopped("refund-bot", ""); !stopped {
		t.Fatal("a new program reading the database did not see the stored stop")
	}
}

// Under load a stop still reaches a gateway in another process within 1 s.
func TestREQ_GRD007_StopWithin1sUnderLoad(t *testing.T) {
	cli, gw := openPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gw.Watch(ctx, 0)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	n := runtime.NumCPU()
	for i := 0; i < n*2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x := 1
			for {
				select {
				case <-stop:
					return
				default:
					x = x*1103515245 + 12345
				}
			}
		}()
	}
	dir := filepath.Dir(filepath.Dir(gw.Path()))
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			db, err := store.Open(context.Background(), filepath.Join(dir, "kestiro.db"))
			if err != nil {
				return
			}
			defer db.Close()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = db.Exec(`INSERT INTO guard_kill_machine(id,team,changed_at) VALUES(1,?,?)
						ON CONFLICT(id) DO UPDATE SET team=excluded.team, changed_at=excluded.changed_at`,
						fmt.Sprintf("load-%d-%d", i, rand.Int()), time.Now().UTC().Format(time.RFC3339Nano))
				}
			}
		}(i)
	}
	defer func() { close(stop); wg.Wait() }()

	time.Sleep(200 * time.Millisecond)
	ch, unsub := gw.Subscribe()
	defer unsub()

	for i := 1; i <= 5; i++ {
		target := fmt.Sprintf("bot-%d", i)
		if _, err := cli.Stop(context.Background(), Request{Scope: ScopeAgent, Target: target, Reason: "load"}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for {
			if _, stopped := gw.Stopped(target, ""); stopped {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("stop %d did not reach the gateway within 1 second", i)
			}
			select {
			case <-ch:
			case <-time.After(2 * time.Millisecond):
			}
		}
		if _, err := cli.Resume(context.Background(), Request{Scope: ScopeAgent, Target: target, Reason: "load done"}); err != nil {
			t.Fatal(err)
		}
		deadline = time.Now().Add(time.Second)
		for {
			if _, stopped := gw.Stopped(target, ""); !stopped {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("resume %d did not reach the gateway within 1 second", i)
			}
			select {
			case <-ch:
			case <-time.After(2 * time.Millisecond):
			}
		}
	}
}

// A stop that is announced in the signal file is seen, also by a program that
// reads the file while another one replaces it.
func TestREQ_GRD007_SignalIsReadWhileItIsReplaced(t *testing.T) {
	sw, _ := openPair(t)
	data, err := os.ReadFile(sw.path)
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := os.WriteFile(sw.path+".new", data, 0o600); err != nil {
				t.Error(err)
				return
			}
			if err := core.ReplaceFile(sw.path+".new", sw.path); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for start := time.Now(); time.Since(start) < time.Second; {
		if _, _, ok := sw.readSignal(); !ok {
			t.Error("the signal file could not be read")
			break
		}
	}
	close(stop)
	<-done
}
