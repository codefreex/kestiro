// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package extensions adds tools to Kestiro's agent: an extension is a folder
// with a kestiro-extension.json manifest that declares MCP servers and the
// tools they offer. Extensions are untrusted. They install from a pinned
// commit or a local folder, start disabled and unreviewed, and are used only
// after a person approves the exact tools (by their hashes). When a server
// later lists a tool whose definition differs from the approved one, the
// extension is blocked until a person approves again. Every call an
// extension's tool makes goes through Guard (package gateway), so policies,
// approvals, the kill switch and the session record apply to it.
package extensions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/extensions/pinned"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("extensions", 1, `
CREATE TABLE extensions(
	id              TEXT PRIMARY KEY,
	enabled         INTEGER NOT NULL DEFAULT 0,
	source          TEXT NOT NULL,
	manifest        TEXT NOT NULL,
	files           TEXT NOT NULL DEFAULT '[]',
	dir             TEXT NOT NULL,
	approved_hashes TEXT NOT NULL DEFAULT '{}',
	seen_hashes     TEXT NOT NULL DEFAULT '{}',
	approved_by     TEXT NOT NULL DEFAULT '',
	approved_at     TEXT NOT NULL DEFAULT '',
	installed_at    TEXT NOT NULL,
	updated_at      TEXT NOT NULL
);`)
}

// Errors, for errors.Is.
var (
	ErrNotFound      = errors.New("no such extension")
	ErrInvalid       = errors.New("invalid extension")
	ErrExists        = errors.New("an extension with this name is already installed")
	ErrNeedsApproval = errors.New("the extension's tools are not approved")
	ErrPlanChanged   = errors.New("the tools changed since you looked")
	ErrDisabled      = errors.New("the extension is turned off")
	ErrChanged       = errors.New("a tool changed since it was approved")
	ErrNotGit        = errors.New("only an extension installed from git can be updated to another commit")
)

// Review states.
const (
	ReviewUnreviewed = "unreviewed"
	ReviewApproved   = "approved"
	ReviewChanged    = "changed"
)

// Tool states.
const (
	ToolApproved = "approved"
	ToolNew      = "new"
	ToolChanged  = "changed"
)

// Source is where an extension came from.
type Source struct {
	Kind   string `json:"kind"` // git or path
	Git    string `json:"git,omitempty"`
	Commit string `json:"commit,omitempty"`
	Subdir string `json:"subdir,omitempty"`
	Path   string `json:"path,omitempty"`
}

// ToolView is a tool with its review state.
type ToolView struct {
	Server      string         `json:"server"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
	Hash        string         `json:"hash"`
	State       string         `json:"state"`
}

// Extension is one installed extension.
type Extension struct {
	ID          string    `json:"id"`
	Manifest    Manifest  `json:"manifest"`
	Enabled     bool      `json:"enabled"`
	Source      Source    `json:"source"`
	Files       []string  `json:"files"`
	ApprovedBy  string    `json:"approved_by,omitempty"`
	ApprovedAt  time.Time `json:"approved_at,omitempty"`
	InstalledAt time.Time `json:"installed_at"`
	UpdatedAt   time.Time `json:"updated_at"`

	approved map[string]string // server/tool -> hash a person approved
	seen     map[string]string // server/tool -> hash a running server listed
	dir      string
}

// Dir is the folder holding the extension's files.
func (e Extension) Dir() string { return e.dir }

// Version is the commit for git, else the manifest's version.
func (e Extension) Version() string {
	if e.Source.Commit != "" {
		return e.Source.Commit
	}
	return e.Manifest.Version
}

// current is the tool hashes in force: the declared ones, overridden by
// whatever a running server listed.
func (e Extension) current() map[string]string {
	out := e.Manifest.Hashes()
	for k, h := range e.seen {
		out[k] = h
	}
	return out
}

// Digest of the current tool hashes; a person sends it back to approve.
func (e Extension) Digest() string { return Digest(e.current()) }

// ApprovedDigest is the digest of the approved hashes ("" if none).
func (e Extension) ApprovedDigest() string {
	if len(e.approved) == 0 {
		return ""
	}
	return Digest(e.approved)
}

// Review is unreviewed, approved or changed.
func (e Extension) Review() string {
	if len(e.approved) == 0 {
		return ReviewUnreviewed
	}
	cur := e.current()
	if len(cur) != len(e.approved) {
		return ReviewChanged
	}
	for k, h := range cur {
		if e.approved[k] != h {
			return ReviewChanged
		}
	}
	return ReviewApproved
}

// Usable reports whether tools of this extension may run now.
func (e Extension) Usable() error {
	switch {
	case !e.Enabled:
		return fmt.Errorf("%w: %s", ErrDisabled, e.Manifest.Name)
	case e.Review() == ReviewChanged:
		return fmt.Errorf("%w: %s is blocked until someone approves it again", ErrChanged, e.Manifest.Name)
	case e.Review() != ReviewApproved:
		return fmt.Errorf("%w: %s", ErrNeedsApproval, e.Manifest.Name)
	}
	return nil
}

// Tools lists the declared tools (and any a running server added) with
// their state.
func (e Extension) Tools() []ToolView {
	cur := e.current()
	declared := map[string]Tool{}
	for _, t := range e.Manifest.Tools {
		declared[t.Server+"/"+t.Name] = t
	}
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]ToolView, 0, len(keys))
	for _, k := range keys {
		server, name, _ := strings.Cut(k, "/")
		t := declared[k]
		v := ToolView{Server: server, Name: name, Description: t.Description, InputSchema: t.InputSchema, Hash: cur[k]}
		switch a, ok := e.approved[k]; {
		case !ok:
			v.State = ToolNew
		case a != cur[k]:
			v.State = ToolChanged
		default:
			v.State = ToolApproved
		}
		out = append(out, v)
	}
	return out
}

// Store keeps installed extensions.
type Store struct {
	DB   *store.DB
	Home string
	Now  func() time.Time
	// Fetch tunes pinned sources (tests allow file:// repositories).
	Fetch pinned.Options
	// Pins, when set, receives approved tool definitions so Guard's own
	// pin check agrees with the approval.
	Pins *pins.Store
}

// New returns a store.
func New(db *store.DB, home string) *Store { return &Store{DB: db, Home: home, Now: time.Now} }

func (st *Store) now() time.Time {
	if st.Now != nil {
		return st.Now().UTC()
	}
	return time.Now().UTC()
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// Slug turns an extension name into its id.
func Slug(name string) string {
	s := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-"), "-")
	if len(s) > 40 {
		s = strings.Trim(s[:40], "-")
	}
	return s
}

const cols = `id, enabled, source, manifest, files, dir, approved_hashes, seen_hashes, approved_by, approved_at, installed_at, updated_at`

func scan(row interface{ Scan(...any) error }) (Extension, error) {
	var e Extension
	var enabled int
	var src, man, files, appr, seen, apprAt, inst, upd string
	if err := row.Scan(&e.ID, &enabled, &src, &man, &files, &e.dir, &appr, &seen, &e.ApprovedBy, &apprAt, &inst, &upd); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return e, ErrNotFound
		}
		return e, err
	}
	e.Enabled = enabled == 1
	_ = json.Unmarshal([]byte(src), &e.Source)
	_ = json.Unmarshal([]byte(man), &e.Manifest)
	_ = json.Unmarshal([]byte(files), &e.Files)
	_ = json.Unmarshal([]byte(appr), &e.approved)
	_ = json.Unmarshal([]byte(seen), &e.seen)
	if e.Files == nil {
		e.Files = []string{}
	}
	e.ApprovedAt, _ = time.Parse(time.RFC3339Nano, apprAt)
	e.InstalledAt, _ = time.Parse(time.RFC3339Nano, inst)
	e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, upd)
	return e, nil
}

// List returns every extension by name.
func (st *Store) List(ctx context.Context) ([]Extension, error) {
	rows, err := st.DB.QueryContext(ctx, `SELECT `+cols+` FROM extensions`)
	if err != nil {
		return nil, fmt.Errorf("list extensions: %w", err)
	}
	defer rows.Close()
	out := []Extension{}
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Manifest.Name) < strings.ToLower(out[j].Manifest.Name)
	})
	return out, rows.Err()
}

// Get returns one extension.
func (st *Store) Get(ctx context.Context, id string) (Extension, error) {
	return scan(st.DB.QueryRowContext(ctx, `SELECT `+cols+` FROM extensions WHERE id=?`, id))
}

func (st *Store) fetch(ctx context.Context, src pinned.Source) (string, Manifest, []string, error) {
	tmp := filepath.Join(st.Home, "extensions", ".new-"+fmt.Sprint(st.now().UnixNano()))
	files, err := pinned.Fetch(ctx, src, tmp, st.Fetch)
	if err != nil {
		return "", Manifest{}, nil, err
	}
	b, err := os.ReadFile(filepath.Join(tmp, ManifestFile))
	if err != nil {
		_ = os.RemoveAll(tmp)
		return "", Manifest{}, nil, fmt.Errorf("%w: there is no %s at the top of the folder", ErrInvalid, ManifestFile)
	}
	m, err := ParseManifest(b)
	if err != nil {
		_ = os.RemoveAll(tmp)
		return "", Manifest{}, nil, err
	}
	for _, s := range m.Servers {
		if c := s.Command; strings.HasPrefix(c, "./") || strings.HasPrefix(c, `.\`) {
			if st, err := os.Stat(filepath.Join(tmp, filepath.FromSlash(strings.ReplaceAll(c, `\`, "/")))); err != nil || st.IsDir() {
				_ = os.RemoveAll(tmp)
				return "", Manifest{}, nil, fmt.Errorf("%w: server %q runs %s, which is not in the folder", ErrInvalid, s.Name, c)
			}
		}
	}
	return tmp, m, files, nil
}

func sourceOf(src pinned.Source) Source {
	s := Source{Kind: src.Kind(), Git: src.Git, Commit: src.Commit, Subdir: src.Subdir}
	if src.Path != "" {
		s.Path, _ = filepath.Abs(src.Path)
	}
	return s
}

// Install fetches an extension. It starts disabled and unreviewed; nothing
// in it runs until a person approves its tools and turns it on.
func (st *Store) Install(ctx context.Context, src pinned.Source) (Extension, error) {
	if err := pinned.Validate(src, st.Fetch); err != nil {
		return Extension{}, err
	}
	tmp, m, files, err := st.fetch(ctx, src)
	if err != nil {
		return Extension{}, err
	}
	id := Slug(m.Name)
	if _, err := st.Get(ctx, id); err == nil {
		_ = os.RemoveAll(tmp)
		return Extension{}, fmt.Errorf("%w: %s (update or remove it first)", ErrExists, id)
	}
	dir := filepath.Join(st.Home, "extensions", id)
	_ = os.RemoveAll(dir)
	if err := os.Rename(tmp, dir); err != nil {
		_ = os.RemoveAll(tmp)
		return Extension{}, fmt.Errorf("move the extension into place: %w", err)
	}
	sj, _ := json.Marshal(sourceOf(src))
	mj, _ := json.Marshal(m)
	fj, _ := json.Marshal(files)
	now := st.now().Format(time.RFC3339Nano)
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO extensions(id, enabled, source, manifest, files, dir, installed_at, updated_at) VALUES(?,0,?,?,?,?,?,?)`,
		id, string(sj), string(mj), string(fj), dir, now, now); err != nil {
		_ = os.RemoveAll(dir)
		return Extension{}, fmt.Errorf("record the extension: %w", err)
	}
	return st.Get(ctx, id)
}

// Approve records that a person approved the extension's current tools.
// digest must be the Digest the person saw; a different one means a tool
// changed in between and nothing is approved.
func (st *Store) Approve(ctx context.Context, id, digest, by string) (Extension, error) {
	e, err := st.Get(ctx, id)
	if err != nil {
		return e, err
	}
	if digest != e.Digest() {
		return e, ErrPlanChanged
	}
	cur := e.current()
	aj, _ := json.Marshal(cur)
	if _, err := st.DB.ExecContext(ctx, `UPDATE extensions SET approved_hashes=?, approved_by=?, approved_at=?, updated_at=? WHERE id=?`,
		string(aj), by, st.now().Format(time.RFC3339Nano), st.now().Format(time.RFC3339Nano), id); err != nil {
		return e, fmt.Errorf("record the approval: %w", err)
	}
	if st.Pins != nil {
		var defs []pins.ToolDef
		for _, t := range e.Manifest.Tools {
			if cur[t.Server+"/"+t.Name] == t.Hash() {
				defs = append(defs, t.Def(id))
			}
		}
		if err := st.Pins.Approve(ctx, defs, by); err != nil {
			return e, fmt.Errorf("record the approval in Guard: %w", err)
		}
	}
	return st.Get(ctx, id)
}

// SetEnabled turns an extension on or off. Turning on needs a current
// approval.
func (st *Store) SetEnabled(ctx context.Context, id string, on bool) (Extension, error) {
	e, err := st.Get(ctx, id)
	if err != nil {
		return e, err
	}
	if on && e.Review() != ReviewApproved {
		if e.Review() == ReviewChanged {
			return e, fmt.Errorf("%w: approve the changed tools first", ErrChanged)
		}
		return e, ErrNeedsApproval
	}
	v := 0
	if on {
		v = 1
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE extensions SET enabled=?, updated_at=? WHERE id=?`, v, st.now().Format(time.RFC3339Nano), id); err != nil {
		return e, fmt.Errorf("update the extension: %w", err)
	}
	return st.Get(ctx, id)
}

// Observe records the tools a running server listed. A tool whose hash
// differs from the approved one (or a tool nobody approved) blocks the
// extension, and ErrChanged is returned.
func (st *Store) Observe(ctx context.Context, id, server string, listed map[string]string) (Extension, error) {
	e, err := st.Get(ctx, id)
	if err != nil {
		return e, err
	}
	seen := map[string]string{}
	for k, h := range e.seen {
		if !strings.HasPrefix(k, server+"/") {
			seen[k] = h
		}
	}
	for name, h := range listed {
		seen[server+"/"+name] = h
	}
	// A declared tool the server no longer lists is not an approval
	// problem; it just cannot be called.
	sj, _ := json.Marshal(seen)
	if _, err := st.DB.ExecContext(ctx, `UPDATE extensions SET seen_hashes=?, updated_at=? WHERE id=?`, string(sj), st.now().Format(time.RFC3339Nano), id); err != nil {
		return e, fmt.Errorf("record the tool list: %w", err)
	}
	e, err = st.Get(ctx, id)
	if err != nil {
		return e, err
	}
	for name, h := range listed {
		if e.approved[server+"/"+name] != h {
			return e, fmt.Errorf("%w: %s on %s", ErrChanged, name, e.Manifest.Name)
		}
	}
	return e, nil
}

// Diff is what an update changes.
type Diff struct {
	From           string   `json:"from"`
	To             string   `json:"to"`
	AddedTools     []string `json:"added_tools"`
	RemovedTools   []string `json:"removed_tools"`
	ChangedTools   []string `json:"changed_tools"`
	NewCredentials []string `json:"new_credentials"`
	NewNetwork     []string `json:"new_network"`
	NewCommands    []string `json:"new_commands"`
	Files          int      `json:"files"`
}

func diffSets(old, cur []string) []string {
	have := map[string]bool{}
	for _, o := range old {
		have[o] = true
	}
	out := []string{}
	for _, c := range cur {
		if !have[c] {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

// Update moves a git extension to another pinned commit. The new tools are
// not approved: if any hash differs, the extension is blocked until a person
// approves again.
func (st *Store) Update(ctx context.Context, id, commit string) (Extension, Diff, error) {
	e, err := st.Get(ctx, id)
	if err != nil {
		return e, Diff{}, err
	}
	if e.Source.Kind != "git" {
		return e, Diff{}, ErrNotGit
	}
	src := pinned.Source{Git: e.Source.Git, Commit: strings.TrimSpace(commit), Subdir: e.Source.Subdir}
	if err := pinned.Validate(src, st.Fetch); err != nil {
		return e, Diff{}, err
	}
	tmp, m, files, err := st.fetch(ctx, src)
	if err != nil {
		return e, Diff{}, err
	}
	if Slug(m.Name) != id {
		_ = os.RemoveAll(tmp)
		return e, Diff{}, fmt.Errorf("%w: the new commit renames the extension to %q; install it separately", ErrInvalid, m.Name)
	}
	oldH, newH := e.Manifest.Hashes(), m.Hashes()
	d := Diff{From: e.Source.Commit, To: src.Commit, AddedTools: []string{}, RemovedTools: []string{}, ChangedTools: []string{}, Files: len(files)}
	for k, h := range newH {
		if o, ok := oldH[k]; !ok {
			d.AddedTools = append(d.AddedTools, k)
		} else if o != h {
			d.ChangedTools = append(d.ChangedTools, k)
		}
	}
	for k := range oldH {
		if _, ok := newH[k]; !ok {
			d.RemovedTools = append(d.RemovedTools, k)
		}
	}
	sort.Strings(d.AddedTools)
	sort.Strings(d.RemovedTools)
	sort.Strings(d.ChangedTools)
	oc, nc := e.Manifest.Capabilities(), m.Capabilities()
	d.NewCredentials, d.NewNetwork, d.NewCommands = diffSets(oc.Credentials, nc.Credentials), diffSets(oc.Network, nc.Network),
		diffSets(append(oc.Commands, oc.Remote...), append(nc.Commands, nc.Remote...))
	old := e.dir + ".old"
	_ = os.RemoveAll(old)
	if err := os.Rename(e.dir, old); err != nil {
		_ = os.RemoveAll(tmp)
		return e, d, fmt.Errorf("replace the extension: %w", err)
	}
	if err := os.Rename(tmp, e.dir); err != nil {
		_ = os.Rename(old, e.dir)
		_ = os.RemoveAll(tmp)
		return e, d, fmt.Errorf("replace the extension: %w", err)
	}
	_ = os.RemoveAll(old)
	sj, _ := json.Marshal(sourceOf(src))
	mj, _ := json.Marshal(m)
	fj, _ := json.Marshal(files)
	// New capabilities (credentials, hosts, commands) need a fresh look
	// even when every tool hash stayed the same: drop the approval.
	clear := len(d.NewCredentials)+len(d.NewNetwork)+len(d.NewCommands) > 0
	q := `UPDATE extensions SET source=?, manifest=?, files=?, seen_hashes='{}', updated_at=? WHERE id=?`
	if clear {
		q = `UPDATE extensions SET source=?, manifest=?, files=?, seen_hashes='{}', approved_hashes='{"(capabilities changed)":"-"}', updated_at=? WHERE id=?`
	}
	if _, err := st.DB.ExecContext(ctx, q, string(sj), string(mj), string(fj), st.now().Format(time.RFC3339Nano), id); err != nil {
		return e, d, fmt.Errorf("record the update: %w", err)
	}
	e, err = st.Get(ctx, id)
	return e, d, err
}

// Remove deletes an extension and its files.
func (st *Store) Remove(ctx context.Context, id string) error {
	e, err := st.Get(ctx, id)
	if err != nil {
		return err
	}
	if _, err := st.DB.ExecContext(ctx, `DELETE FROM extensions WHERE id=?`, id); err != nil {
		return fmt.Errorf("remove the extension: %w", err)
	}
	if strings.HasPrefix(filepath.Clean(e.dir), filepath.Clean(filepath.Join(st.Home, "extensions"))) {
		_ = os.RemoveAll(e.dir)
	}
	return nil
}

// Resolved is an extension a task may use, at the version and approval it
// was pinned to.
type Resolved struct {
	ID             string
	Version        string
	ApprovedDigest string
}

// Resolve checks that every id names a usable extension.
func (st *Store) Resolve(ctx context.Context, ids []string) ([]Resolved, error) {
	out := make([]Resolved, 0, len(ids))
	for _, id := range ids {
		e, err := st.Get(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", err, id)
		}
		if err := e.Usable(); err != nil {
			return nil, err
		}
		out = append(out, Resolved{ID: e.ID, Version: e.Version(), ApprovedDigest: e.ApprovedDigest()})
	}
	return out, nil
}
