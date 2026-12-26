// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// A long run is cut into slices. After each slice the inputs the fuzzer
// built up, the crash inputs, the counts and the time used are saved, so a
// run that is killed or stopped goes on from the last slice.

func init() {
	store.Register("fuzz", 2, `
CREATE TABLE fuzz_progress(
	run_id     TEXT PRIMARY KEY,
	doc        TEXT NOT NULL,
	corpus     BLOB,
	updated_at TEXT NOT NULL
);
CREATE TABLE fuzz_alive(
	run_id  TEXT PRIMARY KEY,
	seen_at TEXT NOT NULL
);
`)
}

const (
	minSlice = 15 * time.Second
	maxSlice = 10 * time.Minute
	// maxCorpusBytes caps the packed inputs kept between slices.
	maxCorpusBytes = 4 << 20
	// aliveEvery is how often a running fuzz run says it is alive, and
	// aliveFor how long that counts.
	aliveEvery = 15 * time.Second
	aliveFor   = time.Minute
)

// sliceFor is how long one slice runs: a fifth of the whole, between 15
// seconds and ten minutes, so a run that is killed loses little even when it
// is short. A short remainder joins the slice before it.
func sliceFor(total, left time.Duration) time.Duration {
	s := min(max(total/5, minSlice), maxSlice).Round(time.Second)
	if left < s+max(minSlice/2, s/10) {
		return left
	}
	return s
}

// Progress is what a fuzz run keeps between slices.
type Progress struct {
	// Spent is the fuzzing time used so far.
	Spent  time.Duration `json:"spent"`
	Slices int           `json:"slices"`
	Execs  int64         `json:"execs"`
	Edges  int64         `json:"edges"`
	// FuzzingDone is true when only replays are left.
	FuzzingDone bool `json:"fuzzing_done,omitempty"`
	// Inputs are crash inputs waiting to be replayed.
	Inputs []SavedInput `json:"inputs,omitempty"`
	// Crashes were replayed already.
	Crashes []*Crash `json:"crashes,omitempty"`
	// Outputs is what each replayed crash printed, by input hash.
	Outputs map[string]string `json:"outputs,omitempty"`
	Notes   []string          `json:"notes,omitempty"`
	Log     string            `json:"log,omitempty"`
	// Code is a hash of the target's folder, to say when it changed.
	Code string `json:"code,omitempty"`
	// Corpus is the packed inputs of the fuzzer. It was written by
	// untrusted code: it is never unpacked on this machine, only inside the
	// next isolated run.
	Corpus []byte `json:"-"`
}

// SavedInput is a crash input that came back from a run.
type SavedInput struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// Settings are the choices a run was started with, kept to continue it.
type Settings struct {
	DurationS int    `json:"duration_s"`
	Seeds     string `json:"seeds,omitempty"`
	Image     string `json:"image,omitempty"`
	Build     string `json:"build,omitempty"`
	Sandbox   string `json:"sandbox,omitempty"`
}

// codeHash is a hash of the files in the target's folder.
func codeHash(root string, t Target) string {
	dir := filepath.Join(root, filepath.FromSlash(t.Dir))
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	h := sha256.New()
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		fmt.Fprintf(h, "%s\x00", e.Name())
		_, _ = io.Copy(h, io.LimitReader(f, 4<<20))
		_ = f.Close()
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// addInputs keeps crash inputs that are new, up to the usual limit.
func (p *Progress) addInputs(arts []artifact) {
	have := map[string]bool{}
	for _, in := range p.Inputs {
		have[string(in.Data)] = true
	}
	for _, a := range arts {
		if len(p.Inputs) >= maxArtifacts {
			return
		}
		if !have[string(a.Data)] {
			have[string(a.Data)] = true
			p.Inputs = append(p.Inputs, SavedInput(a))
		}
	}
}

// sortedInputs returns the crash inputs, smallest first.
func (p *Progress) sortedInputs() []artifact {
	out := make([]artifact, 0, len(p.Inputs))
	for _, in := range p.Inputs {
		out = append(out, artifact(in))
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Data) < len(out[j].Data) })
	return out
}

// SaveProgress stores where a run is.
func (s *Store) SaveProgress(ctx context.Context, runID string, p *Progress) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO fuzz_progress(run_id,doc,corpus,updated_at) VALUES(?,?,?,?)
		ON CONFLICT(run_id) DO UPDATE SET doc=excluded.doc, corpus=excluded.corpus, updated_at=excluded.updated_at`,
		runID, string(b), p.Corpus, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("save fuzz progress: %w", err)
	}
	return nil
}

// LoadProgress reads where a run is; nil when nothing was saved yet.
func (s *Store) LoadProgress(ctx context.Context, runID string) (*Progress, error) {
	var doc string
	var corpus []byte
	err := s.db.QueryRowContext(ctx, `SELECT doc, corpus FROM fuzz_progress WHERE run_id=?`, runID).Scan(&doc, &corpus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read fuzz progress: %w", err)
	}
	p := &Progress{}
	if err := json.Unmarshal([]byte(doc), p); err != nil {
		return nil, fmt.Errorf("read fuzz progress: %w", err)
	}
	p.Corpus = corpus
	return p, nil
}

// end stores the result of a run and takes away its sign of life in one step,
// so it never looks interrupted in between. Progress is kept only for a run
// that can continue.
func (s *Store) end(ctx context.Context, r *Record) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("save fuzz run: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := putRun(ctx, tx, r); err != nil {
		return err
	}
	if !r.CanContinue {
		if _, err := tx.ExecContext(ctx, `DELETE FROM fuzz_progress WHERE run_id=?`, r.ID); err != nil {
			return fmt.Errorf("save fuzz run: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM fuzz_alive WHERE run_id=?`, r.ID); err != nil {
		return fmt.Errorf("save fuzz run: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("save fuzz run: %w", err)
	}
	return nil
}

func (s *Store) beat(ctx context.Context, runID string) {
	_, _ = s.db.ExecContext(ctx, `INSERT INTO fuzz_alive(run_id,seen_at) VALUES(?,?) ON CONFLICT(run_id) DO UPDATE SET seen_at=excluded.seen_at`,
		runID, time.Now().UTC().Format(time.RFC3339Nano))
}

// Claim takes a run for this process before Do, so two processes never work
// on the same one. It is refused while another process shows it is alive.
func (s *Store) Claim(ctx context.Context, runID string) error {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `INSERT INTO fuzz_alive(run_id,seen_at) VALUES(?,?)
		ON CONFLICT(run_id) DO UPDATE SET seen_at=excluded.seen_at WHERE fuzz_alive.seen_at < ?`,
		runID, now.Format(time.RFC3339Nano), now.Add(-aliveFor).Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("claim fuzz run: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return core.Refused("this fuzz run is still going, or ended less than a minute ago; try again in a minute")
	}
	return nil
}

func alive(seen string) bool {
	t, err := time.Parse(time.RFC3339Nano, seen)
	return err == nil && time.Since(t) < aliveFor
}

// settle corrects a run whose process died: it is stopped, not running. seen
// is its last sign of life.
func (r *Record) settle(seen string) {
	switch r.Status {
	case StatusQueued, StatusRunning, StatusReplaying:
		if !alive(seen) {
			r.Status, r.Error = StatusStopped, "Kestiro stopped before this run finished."
			if r.Settings == nil {
				r.Status = StatusFailed // started before runs could continue
			}
		}
	}
	r.CanContinue = r.Status == StatusStopped && r.Settings != nil
}

// JobOptions run or continue one stored fuzz run.
type JobOptions struct {
	Runs   *Store
	Runner *Runner
	Record *Record
	// Root is the project folder.
	Root string
	// Prove records and signs the crashes.
	Prove func(ctx context.Context, res *Result) error
	// Message turns an error into the text kept with the run.
	Message func(error) string
	Now     func() time.Time
}

// Do runs a stored fuzz run to its end, from the start or from its last
// saved slice, and keeps the record up to date. Claim the run first.
func Do(ctx context.Context, o JobOptions) error {
	rec, keep := o.Record, context.WithoutCancel(ctx)
	if rec.Settings == nil {
		return core.Usage("this fuzz run was started by an older version of Kestiro and cannot continue; start a new one")
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	stopBeat := func() {}
	finish := func(err error) error {
		t := now().UTC()
		rec.Finished = &t
		rec.Status, rec.Error = StatusFailed, err.Error()
		if o.Message != nil {
			rec.Error = o.Message(err)
		}
		rec.CanContinue = false
		stopBeat()
		_ = o.Runs.end(keep, rec)
		return err
	}
	target, err := FindTarget(o.Root, rec.Target)
	if err != nil {
		return finish(core.Usage("%v", err))
	}
	prog, err := o.Runs.LoadProgress(ctx, rec.ID)
	if err != nil {
		return err
	}
	if prog != nil && rec.Result != nil {
		// Crashes recorded before the interruption carry their finding and proof.
		for i, c := range prog.Crashes {
			for _, d := range rec.Result.Crashes {
				if d.InputSHA256 == c.InputSHA256 {
					prog.Crashes[i] = d
				}
			}
		}
	}
	rec.Status, rec.Error, rec.Finished, rec.CanContinue = StatusRunning, "", nil, false
	if err := o.Runs.Put(ctx, rec); err != nil {
		return err
	}
	beat, cancelBeat := context.WithCancel(keep)
	beaten := make(chan struct{})
	stopBeat = func() { cancelBeat(); <-beaten } // no late sign of life
	defer stopBeat()
	go func() {
		defer close(beaten)
		t := time.NewTicker(aliveEvery)
		defer t.Stop()
		for {
			select {
			case <-beat.Done():
				return
			case <-t.C:
				o.Runs.beat(beat, rec.ID)
			}
		}
	}()
	r := *o.Runner
	r.Preference = rec.Settings.Sandbox
	r.Progress = prog
	r.Save = func(p *Progress) error { return o.Runs.SaveProgress(keep, rec.ID, p) }
	r.Replaying = func() {
		rec.Status = StatusReplaying
		_ = o.Runs.Put(keep, rec)
	}
	set := rec.Settings
	res, err := r.Fuzz(ctx, Spec{Root: o.Root, Target: target, Engine: rec.Engine, Duration: time.Duration(set.DurationS) * time.Second,
		Seeds: set.Seeds, Image: set.Image, Build: set.Build})
	if res != nil {
		rec.Result, rec.Engine = res, res.Engine
	}
	if err == nil && o.Prove != nil {
		err = o.Prove(keep, res)
	}
	if err != nil {
		return finish(err)
	}
	t := now().UTC()
	rec.Finished, rec.Status = &t, StatusDone
	if res.Stopped {
		rec.Status, rec.CanContinue = StatusStopped, true
	}
	stopBeat()
	return o.Runs.end(keep, rec)
}
