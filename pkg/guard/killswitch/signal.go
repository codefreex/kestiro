// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package killswitch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

const signalFormat = "kestiro-kill-state/v1"

// DefaultPollInterval is how often Watch reads the signal file. Fifty reads a
// second of a file under 1 KB costs nothing and keeps stops well under 1 s
// even when the machine is busy.
const DefaultPollInterval = 20 * time.Millisecond

// dbBackstop is how often Watch also re-reads the database, in case the
// signal file was deleted or replaced by hand.
const dbBackstop = 5 * time.Second

type signalDoc struct {
	Format  string  `json:"format"`
	Gen     int64   `json:"gen"`
	Entries []Entry `json:"entries"`
	// MachineTeam is the team this computer belongs to.
	MachineTeam string `json:"machine_team,omitempty"`
	// Pending are the stops among Entries that are announced but not known to
	// be in the database.
	Pending []Entry `json:"pending,omitempty"`
}

// writeSignal writes the current state to the signal file. The database is
// the record of truth; this file is the doorbell other programs watch. It is
// not fsynced: a stop must reach those programs at once, and a lost doorbell
// is recovered from the database.
func (s *Switch) writeSignal(_ bool) error {
	s.sigMu.Lock()
	defer s.sigMu.Unlock()
	// Keep what another program announced and has not stored yet.
	if b, err := core.ReadFile(s.path); err == nil {
		var old signalDoc
		if json.Unmarshal(b, &old) == nil && old.Format == signalFormat && len(old.Pending) > 0 {
			defer s.broadcastAll(s.adopt(old.Pending, nil))
		}
	}
	s.stateMu.Lock()
	snap := s.state.Load()
	doc := signalDoc{Format: signalFormat, Gen: snap.gen, Entries: snap.entries(), MachineTeam: snap.machine}
	for _, e := range doc.Entries {
		if p, ok := s.pending[entryKey(e)]; ok && p.ChangedAt.Equal(e.ChangedAt) {
			doc.Pending = append(doc.Pending, e)
		}
	}
	s.stateMu.Unlock()
	if doc.Entries == nil {
		doc.Entries = []Entry{}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".kill-*.tmp")
	if err != nil {
		return fmt.Errorf("write kill switch signal: %w", err)
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("write kill switch signal: %w", err)
	}
	tmp.Close()
	_ = os.Chmod(name, 0o600)
	// On Windows a reader holding the file open can make the rename fail
	// for a moment; retry briefly.
	for i := 0; ; i++ {
		err = os.Rename(name, s.path)
		if err == nil || i >= 40 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err != nil {
		os.Remove(name)
		return fmt.Errorf("write kill switch signal: %w", err)
	}
	s.mu.Lock()
	s.last = b
	s.mu.Unlock()
	pulseWake(s.wake)
	return nil
}

// readSignal parses the signal file. ok is false when the file is missing,
// unreadable or damaged; the caller then keeps its cached state.
func (s *Switch) readSignal() (doc *signalDoc, changed, ok bool) {
	b, err := core.ReadFile(s.path)
	if err != nil {
		return nil, false, false
	}
	s.mu.Lock()
	same := bytes.Equal(b, s.last)
	s.mu.Unlock()
	if same {
		return nil, false, true
	}
	doc = &signalDoc{}
	if err := json.Unmarshal(b, doc); err != nil || doc.Format != signalFormat {
		return nil, false, false
	}
	s.mu.Lock()
	s.last = b
	s.mu.Unlock()
	return doc, true, true
}

// ring reads the signal file once and puts new stops in it in force at once,
// before the database is asked. A readable newer file that no longer lists a
// stop lifts that stop at once, so a resume is not left waiting on a busy
// database. An unreadable file lifts nothing. It reports whether the file changed.
func (s *Switch) ring() bool {
	doc, changed, ok := s.readSignal()
	if !ok || !changed {
		return false
	}
	evs := s.adopt(append(doc.Entries, doc.Pending...), &doc.MachineTeam)
	evs = append(evs, s.liftMissing(doc)...)
	s.broadcastAll(evs)
	return true
}

// liftMissing lifts stops that a readable, current signal file no longer
// lists. The database remains the record of truth; this only makes a resume
// visible while that record is busy.
func (s *Switch) liftMissing(doc *signalDoc) []Event {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if doc.Gen != 0 && s.fileGen != 0 && doc.Gen < s.fileGen {
		return nil
	}
	if doc.Gen > s.fileGen {
		s.fileGen = doc.Gen
	}
	present := map[string]bool{}
	for _, e := range append(append([]Entry{}, doc.Entries...), doc.Pending...) {
		present[entryKey(e)] = true
	}
	cur := s.state.Load()
	var keep []Entry
	n := 0
	for _, e := range cur.entries() {
		k := entryKey(e)
		if present[k] {
			keep = append(keep, e)
			continue
		}
		// A stop this process announced and has not stored yet stays until
		// the file catches up or the database answers.
		if _, ok := s.local[k]; ok {
			keep = append(keep, e)
			continue
		}
		delete(s.pending, k)
		n++
	}
	if n == 0 {
		return nil
	}
	return s.apply(buildSnapshot(cur.gen, keep, cur.machine), true)
}

// refresh re-reads the database. When that fails nothing is lifted: the
// switch fails closed, with the stops of the signal file already in force.
func (s *Switch) refresh(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = s.Reload(rctx)
}

// Poll checks the signal file once. When it changed, its new stops are in
// force at once and the state is re-read from the database. If the database
// cannot be read, nothing is lifted. Poll reports whether the file changed.
func (s *Switch) Poll(ctx context.Context) bool {
	if !s.ring() {
		return false
	}
	s.refresh(ctx)
	return true
}

// Watch keeps the in-memory state in step with stops made by other
// processes until ctx ends. interval <= 0 uses DefaultPollInterval. Run it
// in its own goroutine in every long-running gateway.
func (s *Switch) Watch(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	// The database is read beside the loop that watches the file, so a slow
	// read never delays the next stop.
	due := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-due:
				s.refresh(ctx)
				s.settle(ctx)
			}
		}
	}()
	refresh := func() {
		select {
		case due <- struct{}{}:
		default:
		}
	}
	dirWake := make(chan struct{}, 1)
	go watchSignalDir(ctx, s.path, dirWake)
	// A dedicated OS thread keeps the file poll moving when every processor
	// is busy. The 1 second stop limit does not wait on the Go scheduler.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	lastDB := time.Now()
	poll := func() {
		if s.ring() {
			refresh()
		}
		if time.Since(lastDB) >= dbBackstop {
			lastDB = time.Now()
			refresh()
		}
	}
	poll()
	for {
		if ctx.Err() != nil {
			return
		}
		// The named event is rung when another program writes the signal
		// file, so a stop is not left waiting for the next poll.
		waitWake(s.wake, interval)
		select {
		case <-dirWake:
		default:
		}
		poll()
	}
}
