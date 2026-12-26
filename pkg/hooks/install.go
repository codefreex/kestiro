// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Manager installs, removes and reports on hooks.
type Manager struct {
	Dir Dir
	// Discovery finds agents (Home, GOOS, Getenv ...).
	Discovery agents.Options
	// Project is the project folder for project-level hooks.
	Project string
	// Exe is the kestiro program the hooks run.
	Exe   string
	Now   func() time.Time
	Actor string
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// InstallOptions select what to install.
type InstallOptions struct {
	// Agents to install for; empty means every detected agent that
	// supports hooks.
	Agents []string
	// ProjectScope installs into the project's settings instead of the
	// user's.
	ProjectScope bool
	// Force installs even for agents that do not look installed.
	Force bool
	// Mode, when set, switches the starter policy's mode.
	Mode              policy.Mode
	ProtectedBranches []string
	DeleteThreshold   int
	// DryRun reports what would change without writing.
	DryRun bool
}

// Result is the outcome for one agent.
type Result struct {
	Agent   string `json:"agent"`
	Name    string `json:"name"`
	Path    string `json:"path,omitempty"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Backup  string `json:"backup,omitempty"`
}

// Status values.
const (
	StInstalled    = "installed"
	StUpdated      = "updated"
	StAlready      = "already_installed"
	StWouldInstall = "would_install"
	StSkipped      = "skipped"
	StUnsupported  = "not_supported"
	StFailed       = "failed"
	StRestored     = "restored"
	StRemoved      = "removed"
	StNotInstalled = "not_installed"
)

func fileHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Install writes the hooks.
func (m *Manager) Install(o InstallOptions) ([]Result, error) {
	st, err := LoadState(m.Dir)
	if err != nil {
		return nil, err
	}
	if o.Mode != "" {
		st.Mode = o.Mode
	}
	if len(o.ProtectedBranches) > 0 {
		st.ProtectedBranches = o.ProtectedBranches
	}
	if o.DeleteThreshold > 0 {
		st.DeleteThreshold = o.DeleteThreshold
	}
	inv, err := agents.Discover(m.Discovery)
	if err != nil {
		return nil, err
	}
	ids, explicit, err := pickAgents(o.Agents)
	if err != nil {
		return nil, err
	}
	ads := Adapters()
	var out []Result
	for _, id := range ids {
		ad := ads[id]
		a, _ := inv.Agent(id)
		r := Result{Agent: id, Name: agents.Name(id)}
		if !a.Installed && !explicit[id] && !o.Force {
			continue
		}
		if !a.Installed && explicit[id] && !o.Force {
			r.Status, r.Message = StSkipped, agents.Name(id)+" was not found on this machine. Use --force to install the hook anyway."
			out = append(out, r)
			continue
		}
		if ad.Support == SupportNone {
			r.Status, r.Message = StUnsupported, ad.Why
			out = append(out, r)
			continue
		}
		r.Path = ad.Path(m.Discovery, m.Project, o.ProjectScope)
		if r.Path == "" {
			r.Status, r.Message = StSkipped, agents.Name(id)+" reads hooks from a project folder; run this inside the project (or pass --project)."
			out = append(out, r)
			continue
		}
		res := m.installOne(st, ad, r, o)
		out = append(out, res)
	}
	if !o.DryRun {
		st.audit(m.now(), m.Actor, "install", fmt.Sprintf("mode %s; %s", st.Mode, summarize(out)))
		if err := SaveState(m.Dir, st); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (m *Manager) installOne(st *State, ad *Adapter, r Result, o InstallOptions) Result {
	cmd := HookCommand(m.Exe, ad.ID)
	old, err := os.ReadFile(r.Path)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.Status, r.Message = StFailed, "Could not read "+r.Path+": "+err.Error()
		return r
	}
	var next []byte
	if ad.OwnFile {
		next = ad.content(m.Exe)
		if exists && bytes.Equal(old, next) {
			r.Status, r.Message = StAlready, "The hook is already installed."
			m.track(st, ad.ID, r.Path, "", false, old, next, o)
			return r
		}
	} else {
		if exists && agents.HasComments(old) {
			r.Status = StFailed
			r.Message = fmt.Sprintf("%s has comments or trailing commas, which Kestiro will not rewrite. Add this hook to it by hand: %s", r.Path, manualSnippet(ad, cmd))
			return r
		}
		doc, err := parseOrdered(trimBOM(old))
		if err != nil {
			r.Status, r.Message = StFailed, r.Path+" is not valid JSON, so Kestiro left it alone. Fix the file, then run the install again."
			return r
		}
		if !ad.edit(doc, cmd) && exists {
			r.Status, r.Message = StAlready, "The hook is already installed."
			m.track(st, ad.ID, r.Path, "", false, old, old, o)
			return r
		}
		next = encode(doc)
	}
	if o.DryRun {
		r.Status, r.Message = StWouldInstall, "Would add the Kestiro hook to "+r.Path+"."
		return r
	}
	backup := ""
	if exists && !m.tracked(st, r.Path) {
		backup = filepath.Join(m.Dir.BackupDir(), fmt.Sprintf("%s-%s-%s", ad.ID, m.now().UTC().Format("20060102T150405.000000000"), filepath.Base(r.Path)))
		if err := writeAtomic(backup, old, 0o600); err != nil {
			r.Status, r.Message = StFailed, "Could not back up "+r.Path+" first, so nothing was changed: "+err.Error()
			return r
		}
	}
	if err := writeAtomic(r.Path, next, 0o600); err != nil {
		r.Status, r.Message = StFailed, err.Error()
		return r
	}
	r.Backup = backup
	if exists {
		r.Status, r.Message = StUpdated, "Added the Kestiro hook to "+r.Path+"."
		if backup != "" {
			r.Message += " The original is saved at " + backup + "."
		}
	} else {
		r.Status, r.Message = StInstalled, "Created "+r.Path+" with the Kestiro hook."
	}
	var before []byte
	if exists {
		before = old
	}
	m.track(st, ad.ID, r.Path, backup, !exists, before, next, o)
	return r
}

func (m *Manager) tracked(st *State, path string) bool {
	for _, i := range st.Installs {
		if sameFile(i.Path, path) {
			return true
		}
	}
	return false
}

// track records an install, keeping the first backup (the true original).
// before is the file as it was just before this install (nil when it did
// not exist) and content is what it holds now.
func (m *Manager) track(st *State, agent, path, backup string, created bool, before, content []byte, o InstallOptions) {
	if o.DryRun {
		return
	}
	scope := "user"
	if o.ProjectScope || strings.HasPrefix(strings.ToLower(path), strings.ToLower(filepath.Clean(m.Project)+string(filepath.Separator))) && m.Project != "" {
		scope = "project"
	}
	for i := range st.Installs {
		if sameFile(st.Installs[i].Path, path) {
			in := &st.Installs[i]
			switch {
			case before == nil:
				// The file was deleted since and Kestiro created it again:
				// the old backup must not bring back a file someone removed.
				in.Backup, in.Created = "", true
			case fileHash(before) != in.SHA256:
				// Someone changed the file since Kestiro last wrote it. The
				// backup no longer matches what uninstall would have to
				// undo, and the file is no longer Kestiro's alone: uninstall
				// must take out only the hook and keep those changes,
				// instead of restoring the old copy or deleting the file.
				in.Backup, in.Created = "", false
			}
			in.SHA256 = fileHash(content)
			return
		}
	}
	st.Installs = append(st.Installs, Install{Agent: agent, Path: path, Backup: backup, Created: created, SHA256: fileHash(content),
		Scope: scope, InstalledAt: m.now().UTC(), InstalledBy: m.Actor})
}

// manualSnippet is what to add by hand when Kestiro will not edit a file.
func manualSnippet(ad *Adapter, cmd string) string {
	doc := newObject()
	ad.edit(doc, cmd)
	return strings.Join(strings.Fields(string(encode(doc))), " ")
}

// Uninstall removes the hooks for the given agents (empty = all) and
// restores the original files where nobody changed them since.
func (m *Manager) Uninstall(only []string) ([]Result, error) {
	st, err := LoadState(m.Dir)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, a := range only {
		if !agents.Known(a) {
			return nil, fmt.Errorf("unknown agent %q (known: %s)", a, strings.Join(agents.IDs(), ", "))
		}
		want[a] = true
	}
	ads := Adapters()
	var out []Result
	var keep []Install
	done := map[string]bool{}
	for _, in := range st.Installs {
		if len(want) > 0 && !want[in.Agent] {
			keep = append(keep, in)
			continue
		}
		done[strings.ToLower(filepath.Clean(in.Path))] = true
		r := m.uninstallOne(ads[in.Agent], in)
		if r.Status == StFailed {
			keep = append(keep, in)
		}
		out = append(out, r)
	}
	// Hooks Kestiro finds without a record (for example after the state
	// file was deleted) are removed too.
	for _, id := range agents.IDs() {
		ad := ads[id]
		if ad == nil || ad.Support == SupportNone || (len(want) > 0 && !want[id]) {
			continue
		}
		for _, ps := range []bool{false, true} {
			p := ad.Path(m.Discovery, m.Project, ps)
			if p == "" || done[strings.ToLower(filepath.Clean(p))] {
				continue
			}
			done[strings.ToLower(filepath.Clean(p))] = true
			if present, _ := m.present(ad, p); present {
				out = append(out, m.uninstallOne(ad, Install{Agent: id, Path: p}))
			}
		}
	}
	st.Installs = keep
	st.audit(m.now(), m.Actor, "uninstall", summarize(out))
	if err := SaveState(m.Dir, st); err != nil {
		return out, err
	}
	return out, nil
}

func (m *Manager) uninstallOne(ad *Adapter, in Install) Result {
	r := Result{Agent: in.Agent, Name: agents.Name(in.Agent), Path: in.Path}
	cur, err := os.ReadFile(in.Path)
	if errors.Is(err, fs.ErrNotExist) {
		r.Status, r.Message = StRemoved, "The file is already gone."
		return r
	}
	if err != nil {
		r.Status, r.Message = StFailed, "Could not read "+in.Path+": "+err.Error()
		return r
	}
	if in.SHA256 != "" && fileHash(cur) == in.SHA256 {
		if in.Created {
			if err := os.Remove(in.Path); err != nil {
				r.Status, r.Message = StFailed, "Could not remove "+in.Path+": "+err.Error()
				return r
			}
			r.Status, r.Message = StRestored, "Removed "+in.Path+" (Kestiro created it)."
			return r
		}
		if in.Backup != "" {
			b, err := os.ReadFile(in.Backup)
			if err == nil {
				if err := writeAtomic(in.Path, b, 0o600); err != nil {
					r.Status, r.Message = StFailed, err.Error()
					return r
				}
				_ = os.Remove(in.Backup)
				r.Status, r.Message = StRestored, "Restored the original "+in.Path+"."
				return r
			}
		}
	}
	// The file changed since install (agents rewrite their own settings),
	// so only Kestiro's hook is taken out and every other change is kept.
	if ad == nil {
		r.Status, r.Message = StFailed, "Kestiro does not know how to edit this file; remove its hook by hand."
		return r
	}
	if ad.OwnFile {
		if !agents.IsKestiroHook(string(cur)) {
			r.Status, r.Message = StSkipped, in.Path+" no longer holds the Kestiro hook, so it was left alone."
			return r
		}
		if err := os.Remove(in.Path); err != nil {
			r.Status, r.Message = StFailed, "Could not remove "+in.Path+": "+err.Error()
			return r
		}
		r.Status, r.Message = StRemoved, "Removed "+in.Path+"."
		return r
	}
	if agents.HasComments(cur) {
		r.Status, r.Message = StFailed, in.Path+" now has comments, which Kestiro will not rewrite. Remove the entry that runs \"guard hook\" by hand."
		return r
	}
	doc, err := parseOrdered(trimBOM(cur))
	if err != nil {
		r.Status, r.Message = StFailed, in.Path+" is not valid JSON any more. Remove the entry that runs \"guard hook\" by hand."
		return r
	}
	if !ad.remove(doc) {
		r.Status, r.Message = StRemoved, "The hook was already gone from "+in.Path+"."
		return r
	}
	if err := writeAtomic(in.Path, encode(doc), 0o600); err != nil {
		r.Status, r.Message = StFailed, err.Error()
		return r
	}
	if in.Backup != "" {
		_ = os.Remove(in.Backup)
	}
	r.Status, r.Message = StRemoved, "Removed the Kestiro hook from "+in.Path+" and kept the other changes made since it was installed."
	return r
}

// present reports whether the Kestiro hook is in the file.
func (m *Manager) present(ad *Adapter, path string) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if ad.OwnFile {
		return agents.IsKestiroHook(string(b)), nil
	}
	doc, err := parseOrdered(trimBOM(agents.StripJSONC(b)))
	if err != nil {
		return false, err
	}
	return ad.present(doc), nil
}

// AgentStatus describes one agent's hook.
type AgentStatus struct {
	Agent     string     `json:"agent"`
	Name      string     `json:"name"`
	Detected  bool       `json:"detected"`
	Support   Support    `json:"support"`
	Note      string     `json:"note,omitempty"`
	Path      string     `json:"path,omitempty"`
	Installed bool       `json:"installed"`
	Changed   bool       `json:"changed_since_install"`
	LastCall  *time.Time `json:"last_call,omitempty"`
}

// StatusReport is the whole picture.
type StatusReport struct {
	Mode              policy.Mode   `json:"mode"`
	ModeLabel         string        `json:"mode_label"`
	Paused            bool          `json:"paused"`
	PausedUntil       *time.Time    `json:"paused_until,omitempty"`
	ProtectedBranches []string      `json:"protected_branches"`
	DeleteThreshold   int           `json:"delete_threshold"`
	Agents            []AgentStatus `json:"agents"`
	Alerts            []Alert       `json:"recent_alerts,omitempty"`
}

// Status reports every agent's hook. lastCall, when set, gives the time of
// each agent's last hook call (from the recorded sessions).
func (m *Manager) Status(lastCall map[string]time.Time) (*StatusReport, error) {
	st, err := LoadState(m.Dir)
	if err != nil {
		return nil, err
	}
	inv, err := agents.Discover(m.Discovery)
	if err != nil {
		return nil, err
	}
	rep := &StatusReport{Mode: st.Mode, ModeLabel: st.Mode.Label(), ProtectedBranches: st.ProtectedBranches,
		DeleteThreshold: st.DeleteThreshold, Alerts: RecentAlerts(m.Dir, 5)}
	if st.Paused(m.now()) {
		rep.Paused, rep.PausedUntil = true, st.PausedUntil
	}
	ads := Adapters()
	for _, id := range agents.IDs() {
		ad := ads[id]
		a, _ := inv.Agent(id)
		s := AgentStatus{Agent: id, Name: agents.Name(id), Detected: a.Installed, Support: ad.Support}
		if ad.Support == SupportNone {
			s.Note = ad.Why
			if a.Installed {
				rep.Agents = append(rep.Agents, s)
			}
			continue
		}
		var paths []string
		for _, in := range st.Installs {
			if in.Agent == id {
				paths = append(paths, in.Path)
				if b, err := os.ReadFile(in.Path); err == nil && fileHash(b) != in.SHA256 {
					s.Changed = true
				}
			}
		}
		if len(paths) == 0 {
			if p := ad.Path(m.Discovery, m.Project, false); p != "" {
				paths = append(paths, p)
			}
			if p := ad.Path(m.Discovery, m.Project, true); p != "" && (len(paths) == 0 || !sameFile(p, paths[0])) {
				paths = append(paths, p)
			}
		}
		for _, p := range paths {
			if ok, _ := m.present(ad, p); ok {
				s.Installed, s.Path = true, p
				break
			}
		}
		if s.Path == "" && len(paths) > 0 {
			s.Path = paths[0]
		}
		if t, ok := lastCall[id]; ok {
			tt := t
			s.LastCall = &tt
		}
		if !a.Installed && !s.Installed {
			continue
		}
		if ad.Support == SupportProject && !s.Installed {
			s.Note = "Installed per project: run kestiro guard hooks install inside each project."
		}
		rep.Agents = append(rep.Agents, s)
	}
	return rep, nil
}

// Pause stops checking until the time is up (at most 24 hours). The kill
// switch still applies while paused.
func (m *Manager) Pause(d time.Duration, reason string) (*State, error) {
	if d <= 0 || d > 24*time.Hour {
		return nil, errors.New("pause for between 1 minute and 24 hours (for example --for 1h)")
	}
	if len(strings.TrimSpace(reason)) < 4 {
		return nil, errors.New("say why you are pausing Guard (--reason, at least 4 characters)")
	}
	st, err := LoadState(m.Dir)
	if err != nil {
		return nil, err
	}
	until := m.now().Add(d).UTC()
	st.PausedUntil, st.PausedBy, st.PauseReason = &until, m.Actor, reason
	st.audit(m.now(), m.Actor, "pause", "until "+until.Format(time.RFC3339)+": "+reason)
	return st, SaveState(m.Dir, st)
}

// Resume ends a pause.
func (m *Manager) Resume() (*State, error) {
	st, err := LoadState(m.Dir)
	if err != nil {
		return nil, err
	}
	st.PausedUntil, st.PausedBy, st.PauseReason = nil, "", ""
	st.audit(m.now(), m.Actor, "resume", "")
	return st, SaveState(m.Dir, st)
}

// SetMode switches the starter policy between monitor and enforce.
func (m *Manager) SetMode(mode policy.Mode) (*State, error) {
	if mode != policy.Monitor && mode != policy.Enforce {
		return nil, errors.New("the mode is monitor or enforce")
	}
	st, err := LoadState(m.Dir)
	if err != nil {
		return nil, err
	}
	st.Mode = mode
	st.audit(m.now(), m.Actor, "mode", string(mode))
	return st, SaveState(m.Dir, st)
}

func pickAgents(list []string) ([]string, map[string]bool, error) {
	explicit := map[string]bool{}
	if len(list) == 0 {
		return agents.IDs(), explicit, nil
	}
	var ids []string
	for _, a := range list {
		a = strings.TrimSpace(strings.ToLower(a))
		if !agents.Known(a) {
			return nil, nil, fmt.Errorf("unknown agent %q (known: %s)", a, strings.Join(agents.IDs(), ", "))
		}
		if !explicit[a] {
			ids = append(ids, a)
		}
		explicit[a] = true
	}
	sort.SliceStable(ids, func(i, j int) bool { return indexOf(ids[i]) < indexOf(ids[j]) })
	return ids, explicit, nil
}

func indexOf(id string) int {
	for i, x := range agents.IDs() {
		if x == id {
			return i
		}
	}
	return 99
}

func summarize(rs []Result) string {
	var parts []string
	for _, r := range rs {
		parts = append(parts, r.Agent+":"+r.Status)
	}
	return strings.Join(parts, ", ")
}
