// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
)

// Journal swaps agent MCP config files for the length of a guard run and
// puts them back afterwards. Every swap is written to journal.json before
// the file is touched, so a run that crashes is undone by the next run (or
// by `kestiro guard run --restore`).
type Journal struct {
	Dir string // ~/.kestiro/guard/run
	// PID is the owning process (default os.Getpid()).
	PID int
	// Alive reports whether a process still runs (default processAlive).
	Alive func(pid int) bool
}

// SwapEntry is one swapped file.
type SwapEntry struct {
	ID      string    `json:"id"`
	Path    string    `json:"path"`
	Backup  string    `json:"backup"`
	Wrote   string    `json:"wrote"` // copy of what Kestiro wrote
	WroteSH string    `json:"wrote_sha256"`
	PID     int       `json:"pid"`
	Started time.Time `json:"started"`
}

// RestoreResult says how a file was put back.
type RestoreResult struct {
	Path string `json:"path"`
	// Exact: the original bytes are back.
	Exact bool `json:"exact"`
	// Merged: the file changed during the run (for example a server was
	// added); Kestiro put back the original entries of the servers it had
	// routed and kept the other changes. KeptCopy has the file as it was.
	Merged   bool   `json:"merged,omitempty"`
	KeptCopy string `json:"kept_copy,omitempty"`
	Problem  string `json:"problem,omitempty"`
}

func (j *Journal) pid() int {
	if j.PID != 0 {
		return j.PID
	}
	return os.Getpid()
}

func (j *Journal) alive(pid int) bool {
	if j.Alive != nil {
		return j.Alive(pid)
	}
	return processAlive(pid)
}

func (j *Journal) path() string { return filepath.Join(j.Dir, "journal.json") }

// lock takes the journal lock file for the duration of fn.
func (j *Journal) lock(fn func() error) error {
	if err := os.MkdirAll(filepath.Join(j.Dir, "backups"), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", j.Dir, err)
	}
	lp := filepath.Join(j.Dir, "journal.lock")
	deadline := time.Now().Add(10 * time.Second)
	for {
		f, err := os.OpenFile(lp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d", j.pid())
			f.Close()
			break
		}
		if st, serr := os.Stat(lp); serr == nil && time.Since(st.ModTime()) > 30*time.Second {
			_ = os.Remove(lp) // left by a crashed process
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("another kestiro guard run is updating agent configs; try again")
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer os.Remove(lp)
	return fn()
}

func (j *Journal) read() ([]SwapEntry, error) {
	b, err := os.ReadFile(j.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the run journal: %w", err)
	}
	var es []SwapEntry
	if err := json.Unmarshal(b, &es); err != nil {
		return nil, fmt.Errorf("read the run journal: %w", err)
	}
	return es, nil
}

func (j *Journal) write(es []SwapEntry) error {
	b, _ := json.MarshalIndent(es, "", "  ")
	return writeFileAtomic(j.path(), b, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".kestiro-tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := cloudclient.ReplaceFile(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func samePath(a, b string) bool {
	ca, _ := filepath.Abs(a)
	cb, _ := filepath.Abs(b)
	return strings.EqualFold(filepath.Clean(ca), filepath.Clean(cb))
}

// Swap backs up path and writes content in its place.
func (j *Journal) Swap(path string, content []byte) (*SwapEntry, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Write through symbolic links (settings kept in a dotfiles folder), so
	// the swap and the restore change the real file and keep the link.
	if real, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		abs = real
	}
	var entry *SwapEntry
	err = j.lock(func() error {
		es, err := j.read()
		if err != nil {
			return err
		}
		for _, e := range es {
			if samePath(e.Path, abs) && j.alive(e.PID) && e.PID != j.pid() {
				return fmt.Errorf("another kestiro guard run (process %d) is using %s. Wait for it to finish, or pass the config with {mcp_config} instead", e.PID, abs)
			}
		}
		orig, err := os.ReadFile(abs)
		if err != nil {
			return fmt.Errorf("read %s: %w", abs, err)
		}
		st, err := os.Stat(abs)
		if err != nil {
			return err
		}
		id := time.Now().UTC().Format("20060102T150405") + "-" + sum([]byte(abs))[:8]
		e := SwapEntry{ID: id, Path: abs, Backup: filepath.Join(j.Dir, "backups", id+".orig"),
			Wrote: filepath.Join(j.Dir, "backups", id+".wrote"), WroteSH: sum(content), PID: j.pid(), Started: time.Now().UTC()}
		if err := os.WriteFile(e.Backup, orig, 0o600); err != nil {
			return fmt.Errorf("back up %s: %w", abs, err)
		}
		if err := os.WriteFile(e.Wrote, content, 0o600); err != nil {
			return fmt.Errorf("back up %s: %w", abs, err)
		}
		if err := j.write(append(es, e)); err != nil {
			return err
		}
		if err := writeFileAtomic(abs, content, st.Mode().Perm()); err != nil {
			return err
		}
		entry = &e
		return nil
	})
	return entry, err
}

// Restore puts one swapped file back and removes it from the journal.
func (j *Journal) Restore(e *SwapEntry) (RestoreResult, error) {
	var res RestoreResult
	err := j.lock(func() error {
		es, err := j.read()
		if err != nil {
			return err
		}
		res = j.restoreOne(*e)
		var keep []SwapEntry
		for _, x := range es {
			if x.ID != e.ID {
				keep = append(keep, x)
			}
		}
		return j.write(keep)
	})
	return res, err
}

func (j *Journal) restoreOne(e SwapEntry) RestoreResult {
	res := RestoreResult{Path: e.Path}
	orig, err := os.ReadFile(e.Backup)
	if err != nil {
		res.Problem = "the backup is missing: " + err.Error()
		return res
	}
	mode := os.FileMode(0o600)
	cur, err := os.ReadFile(e.Path)
	if st, serr := os.Stat(e.Path); serr == nil {
		mode = st.Mode().Perm()
	}
	if err != nil || sum(cur) == e.WroteSH {
		// Unchanged since Kestiro wrote it (or deleted): put back the bytes.
		if werr := writeFileAtomic(e.Path, orig, mode); werr != nil {
			res.Problem = werr.Error()
			return res
		}
		res.Exact = true
		os.Remove(e.Backup)
		os.Remove(e.Wrote)
		return res
	}
	// Changed during the run: revert only the entries Kestiro routed.
	wrote, _ := os.ReadFile(e.Wrote)
	merged, err := revertRouted(orig, wrote, cur)
	kept := filepath.Join(j.Dir, "backups", e.ID+".during-run")
	_ = os.WriteFile(kept, cur, 0o600)
	res.KeptCopy = kept
	if err != nil {
		res.Problem = "the file changed during the run and could not be merged (" + err.Error() + "); the original is in " + e.Backup
		return res
	}
	if werr := writeFileAtomic(e.Path, merged, mode); werr != nil {
		res.Problem = werr.Error()
		return res
	}
	res.Merged = true
	if bytes.Equal(merged, orig) {
		res.Exact, res.Merged = true, false
	}
	os.Remove(e.Wrote)
	return res
}

// revertRouted gives back, in cur, the original entry of every server
// whose entry is still exactly what Kestiro wrote.
func revertRouted(orig, wrote, cur []byte) ([]byte, error) {
	od, err := parseConfigDoc(orig)
	if err != nil {
		return nil, err
	}
	wd, err := parseConfigDoc(wrote)
	if err != nil {
		return nil, err
	}
	cd, err := parseConfigDoc(cur)
	if err != nil {
		return nil, err
	}
	for name, we := range wd.entries {
		ce, ok := cd.entries[name]
		oe, had := od.entries[name]
		if !ok || !had {
			continue
		}
		wb, _ := json.Marshal(we)
		cb, _ := json.Marshal(ce)
		if bytes.Equal(canonicalJSON(wb), canonicalJSON(cb)) {
			cd.entries[name] = oe
		}
	}
	return cd.encode()
}

// RecoverStale restores files left swapped by runs that are no longer
// running.
func (j *Journal) RecoverStale() ([]RestoreResult, error) {
	var out []RestoreResult
	err := j.lock(func() error {
		es, err := j.read()
		if err != nil {
			return err
		}
		var keep []SwapEntry
		for _, e := range es {
			if e.PID == j.pid() || j.alive(e.PID) {
				keep = append(keep, e)
				continue
			}
			out = append(out, j.restoreOne(e))
		}
		return j.write(keep)
	})
	return out, err
}
