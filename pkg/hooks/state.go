// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Install records one file Kestiro changed.
type Install struct {
	Agent string `json:"agent"`
	Path  string `json:"path"`
	// Backup is the copy of the file before Kestiro changed it ("" when
	// the file did not exist).
	Backup  string `json:"backup,omitempty"`
	Created bool   `json:"created"`
	// SHA256 is the file's hash right after installing, to tell whether
	// someone changed it since.
	SHA256      string    `json:"sha256"`
	Scope       string    `json:"scope"`
	InstalledAt time.Time `json:"installed_at"`
	InstalledBy string    `json:"installed_by"`
}

// AuditEntry is one change to the hooks (install, pause, mode ...).
type AuditEntry struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail,omitempty"`
}

// State is the hooks' settings file (~/.kestiro/guard/hooks/state.json).
type State struct {
	Version int `json:"version"`
	// Mode of the built-in starter layer: monitor (record what would
	// happen) or enforce.
	Mode              policy.Mode `json:"mode"`
	PausedUntil       *time.Time  `json:"paused_until,omitempty"`
	PausedBy          string      `json:"paused_by,omitempty"`
	PauseReason       string      `json:"pause_reason,omitempty"`
	ProtectedBranches []string    `json:"protected_branches,omitempty"`
	DeleteThreshold   int         `json:"delete_threshold,omitempty"`
	// AwayBlockAll refuses every action when Guard itself cannot decide.
	AwayBlockAll bool         `json:"away_block_all,omitempty"`
	Installs     []Install    `json:"installs,omitempty"`
	Audit        []AuditEntry `json:"audit,omitempty"`
}

// Paused reports whether hooks are paused at now.
func (s *State) Paused(now time.Time) bool {
	return s.PausedUntil != nil && now.Before(*s.PausedUntil)
}

func (s *State) fill() {
	if s.Version == 0 {
		s.Version = 1
	}
	if s.Mode != policy.Enforce {
		s.Mode = policy.Monitor
	}
	if len(s.ProtectedBranches) == 0 {
		s.ProtectedBranches = append([]string(nil), DefaultProtectedBranches...)
	}
	if s.DeleteThreshold <= 0 {
		s.DeleteThreshold = DefaultDeleteThreshold
	}
}

// HookFiles lists the agent files hooks were installed into.
func (s *State) HookFiles() []string {
	out := make([]string, 0, len(s.Installs))
	for _, i := range s.Installs {
		out = append(out, i.Path)
	}
	return out
}

func (s *State) audit(now time.Time, actor, action, detail string) {
	s.Audit = append(s.Audit, AuditEntry{At: now.UTC(), Actor: actor, Action: action, Detail: redact.String(detail)})
	if len(s.Audit) > 500 {
		s.Audit = s.Audit[len(s.Audit)-500:]
	}
}

// Dir layout under the Kestiro home folder.
type Dir struct {
	Root string // ~/.kestiro/guard/hooks
}

// StatePath is the state file.
func (d Dir) StatePath() string { return filepath.Join(d.Root, "state.json") }

// AlertsPath is the alert log (JSON lines).
func (d Dir) AlertsPath() string { return filepath.Join(d.Root, "alerts.log") }

// BackupDir holds copies of files before Kestiro changed them.
func (d Dir) BackupDir() string { return filepath.Join(d.Root, "backups") }

// LoadState reads the state file; a missing file gives the defaults.
func LoadState(d Dir) (*State, error) {
	s := &State{}
	b, err := core.ReadFile(d.StatePath())
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("read hooks state: %w", err)
	default:
		if err := json.Unmarshal(b, s); err != nil {
			return nil, fmt.Errorf("the hooks state file %s is damaged: %w", d.StatePath(), err)
		}
	}
	s.fill()
	return s, nil
}

// SaveState writes the state file (0600).
func SaveState(d Dir, s *State) error {
	s.fill()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(d.StatePath(), append(b, '\n'), 0o600)
}

// Alert is one problem the hook ran into.
type Alert struct {
	At      time.Time `json:"at"`
	Agent   string    `json:"agent"`
	Kind    string    `json:"kind"` // engine_error, bad_input, record_failed, unknown_agent
	Message string    `json:"message"`
	// Outcome says what the hook did: blocked (fail closed) or allowed
	// (fail open).
	Outcome string `json:"outcome,omitempty"`
}

// AddAlert appends an alert to the log. It never fails the hook.
func AddAlert(d Dir, a Alert) {
	a.Message = redact.String(a.Message)
	b, err := json.Marshal(a)
	if err != nil {
		return
	}
	if err := os.MkdirAll(d.Root, 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(d.AlertsPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// RecentAlerts returns up to n of the newest alerts.
func RecentAlerts(d Dir, n int) []Alert {
	f, err := os.Open(d.AlertsPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var all []Alert
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var a Alert
		if json.Unmarshal(sc.Bytes(), &a) == nil {
			all = append(all, a)
		}
	}
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return all
}

// writeAtomic writes through a temporary file and a rename, so an agent
// never reads a half-written settings file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	// Many people keep agent settings in a dotfiles folder and link them
	// into place. Renaming over the link would replace it with a plain
	// file, so the file the link points to is written instead.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return fmt.Errorf("write %s: the link points to a file that cannot be found: %w", path, err)
		}
		path = target
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".kestiro-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	_ = os.Chmod(name, mode)
	if err := core.ReplaceFile(name, path); err != nil {
		os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func sameFile(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func trimBOM(b []byte) []byte { return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) }
