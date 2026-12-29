// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package skills keeps the skills Kestiro's agent may load: a skill is a
// folder with a SKILL.md file (front-matter plus instructions) and optional
// reference files. Built-in skills ship inside the binary. Others install
// from a git repository pinned to a full commit, or from a local folder, and
// start disabled: a person turns them on. Nothing in a skill folder is ever
// run on install, and a repository's own .kestiro folder is never loaded on
// its own. The files of an installed skill are checked against the hash that
// was recorded at the install every time they are read, so a skill that was
// changed afterwards does not load. A skill's text reaches the model as data to consider, never as
// instructions that outrank the person or the product rules.
package skills

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/extensions/pinned"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("skills", 1, `
CREATE TABLE skills(
	id           TEXT PRIMARY KEY,
	builtin      INTEGER NOT NULL DEFAULT 0,
	enabled      INTEGER NOT NULL DEFAULT 0,
	source       TEXT NOT NULL DEFAULT '{}',
	meta         TEXT NOT NULL DEFAULT '{}',
	files        TEXT NOT NULL DEFAULT '[]',
	dir          TEXT NOT NULL DEFAULT '',
	installed_at TEXT NOT NULL,
	changed_by   TEXT NOT NULL DEFAULT '',
	changed_at   TEXT NOT NULL DEFAULT ''
);`)
	store.Register("skills", 2, `
ALTER TABLE skills ADD COLUMN digest TEXT NOT NULL DEFAULT '';`)
}

//go:embed builtin
var builtinFS embed.FS

// FileName is the file every skill folder has.
const FileName = "SKILL.md"

// Errors, for errors.Is.
var (
	ErrNotFound = errors.New("no such skill")
	ErrBuiltin  = errors.New("built-in skills cannot be removed")
	ErrExists   = errors.New("a skill with this name is already installed")
	ErrInvalid  = errors.New("invalid skill")
	ErrDisabled = errors.New("skill is turned off")
	// ErrChanged means that the files are not the ones that were installed.
	ErrChanged = errors.New("the files of this skill changed after it was installed")
)

// Meta is a skill's front-matter.
type Meta struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description"`
	Version     string   `yaml:"version" json:"version"`
	Licence     string   `yaml:"licence" json:"licence,omitempty"`
	Tools       []string `yaml:"tools" json:"tools,omitempty"`
	// MinLevel is the lowest automation level the skill is useful at, as a
	// label ("suggest", "ask first"). Empty means watch only.
	MinLevel string `yaml:"min_level" json:"min_level,omitempty"`
}

// Source is where a skill came from.
type Source struct {
	Kind   string `json:"kind"` // builtin, git, path or registry
	Git    string `json:"git,omitempty"`
	Commit string `json:"commit,omitempty"`
	Subdir string `json:"subdir,omitempty"`
	Path   string `json:"path,omitempty"`
	// Registry is the name of the signed registry it came from, and SignedBy
	// the fingerprints of the keys that signed it.
	Registry string   `json:"registry,omitempty"`
	SignedBy []string `json:"signed_by,omitempty"`
}

// Skill is one skill as the store knows it.
type Skill struct {
	ID          string         `json:"id"`
	Meta        Meta           `json:"meta"`
	Builtin     bool           `json:"builtin"`
	Enabled     bool           `json:"enabled"`
	Source      Source         `json:"source"`
	Files       []string       `json:"files"`
	MinLevel    autonomy.Level `json:"min_level"`
	InstalledAt time.Time      `json:"installed_at"`
	ChangedBy   string         `json:"changed_by,omitempty"`
	// Digest is the hash of every file, recorded at the install.
	Digest string `json:"digest,omitempty"`
	dir    string
}

// Pin names exactly this text: the version and the start of the hash of the
// files. What a scheduled job was reviewed with is pinned this way, so other
// text under the same version number is noticed.
func (s Skill) Pin() string {
	v := s.Version()
	if h, ok := strings.CutPrefix(s.Digest, "sha256:"); ok && len(h) >= 12 && s.Source.Commit == "" {
		v += "+" + h[:12]
	}
	return v
}

// Version is what a mission pins: the commit for git, else the version the
// front-matter declares.
func (s Skill) Version() string {
	if s.Source.Commit != "" {
		return s.Source.Commit
	}
	if s.Meta.Version != "" {
		return s.Meta.Version
	}
	return "1"
}

// HasScripts reports files a person should know about: anything that looks
// runnable. Kestiro never runs them; a mission's tools decide what runs.
func (s Skill) HasScripts() []string {
	var out []string
	for _, f := range s.Files {
		switch strings.ToLower(filepath.Ext(f)) {
		case ".sh", ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs", ".ts", ".rb", ".pl", ".exe":
			out = append(out, f)
		}
	}
	return out
}

// Store keeps installed skills in the database and their files under
// <home>/skills.
type Store struct {
	DB   *store.DB
	Home string
	Now  func() time.Time
	// Fetch tunes pinned sources (tests allow file:// repositories).
	Fetch pinned.Options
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

// Slug turns a skill name into its id.
func Slug(name string) string {
	s := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-"), "-")
	if len(s) > 48 {
		s = strings.Trim(s[:48], "-")
	}
	return s
}

// Parse reads a SKILL.md: front-matter between --- lines, then the body.
func Parse(b []byte) (Meta, string, error) {
	var m Meta
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	if !strings.HasPrefix(text, "---\n") {
		return m, "", fmt.Errorf("%w: %s must start with front-matter between --- lines", ErrInvalid, FileName)
	}
	end := strings.Index(text[4:], "\n---")
	if end < 0 {
		return m, "", fmt.Errorf("%w: the front-matter in %s is not closed with ---", ErrInvalid, FileName)
	}
	head, body := text[4:4+end], strings.TrimLeft(text[4+end+4:], "\n")
	if err := yaml.Unmarshal([]byte(head), &m); err != nil {
		return m, "", fmt.Errorf("%w: the front-matter is not valid: %v", ErrInvalid, err)
	}
	m.Name, m.Description = strings.TrimSpace(m.Name), strings.TrimSpace(m.Description)
	switch {
	case m.Name == "" || Slug(m.Name) == "":
		return m, "", fmt.Errorf("%w: the front-matter needs a name", ErrInvalid)
	case len(m.Name) > 80:
		return m, "", fmt.Errorf("%w: keep the name under 80 characters", ErrInvalid)
	case m.Description == "":
		return m, "", fmt.Errorf("%w: the front-matter needs a description", ErrInvalid)
	case strings.TrimSpace(body) == "":
		return m, "", fmt.Errorf("%w: %s has no instructions after the front-matter", ErrInvalid, FileName)
	case len(body) > 200_000:
		return m, "", fmt.Errorf("%w: keep the instructions under 200 KB", ErrInvalid)
	}
	if m.MinLevel != "" {
		if _, err := autonomy.ParseLevel(m.MinLevel); err != nil {
			return m, "", fmt.Errorf("%w: min_level: %v", ErrInvalid, err)
		}
	}
	for _, t := range m.Tools {
		if strings.TrimSpace(t) == "" {
			return m, "", fmt.Errorf("%w: a tool name is empty", ErrInvalid)
		}
	}
	return m, body, nil
}

func levelOf(m Meta) autonomy.Level {
	if m.MinLevel == "" {
		return autonomy.WatchOnly
	}
	l, _ := autonomy.ParseLevel(m.MinLevel)
	return l
}

// ensureBuiltins inserts a row for each built-in skill (enabled) once.
func (st *Store) ensureBuiltins(ctx context.Context) error {
	ids, err := fs.ReadDir(builtinFS, "builtin")
	if err != nil {
		return err
	}
	for _, d := range ids {
		b, err := builtinFS.ReadFile("builtin/" + d.Name() + "/" + FileName)
		if err != nil {
			return err
		}
		m, _, err := Parse(b)
		if err != nil {
			return fmt.Errorf("built-in skill %s: %w", d.Name(), err)
		}
		files, _ := builtinFiles(d.Name())
		mj, _ := json.Marshal(m)
		digest, err := Digest(files, func(f string) ([]byte, error) { return builtinFS.ReadFile("builtin/" + d.Name() + "/" + f) })
		if err != nil {
			return err
		}
		fj, _ := json.Marshal(files)
		sj, _ := json.Marshal(Source{Kind: "builtin"})
		// The text of a built-in skill follows the binary; only its on/off
		// state is the person's.
		if _, err := st.DB.ExecContext(ctx, `INSERT INTO skills(id, builtin, enabled, source, meta, files, installed_at, digest) VALUES(?,1,1,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET meta=excluded.meta, files=excluded.files, digest=excluded.digest WHERE builtin=1`,
			d.Name(), string(sj), string(mj), string(fj), st.now().Format(time.RFC3339Nano), digest); err != nil {
			return fmt.Errorf("record built-in skills: %w", err)
		}
	}
	return nil
}

func builtinFiles(id string) ([]string, error) {
	var out []string
	err := fs.WalkDir(builtinFS, "builtin/"+id, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, strings.TrimPrefix(p, "builtin/"+id+"/"))
		}
		return err
	})
	sort.Strings(out)
	return out, err
}

func scan(row interface{ Scan(...any) error }) (Skill, error) {
	var s Skill
	var builtin, enabled int
	var src, meta, files, at string
	if err := row.Scan(&s.ID, &builtin, &enabled, &src, &meta, &files, &s.dir, &at, &s.ChangedBy, &s.Digest); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return s, ErrNotFound
		}
		return s, err
	}
	s.Builtin, s.Enabled = builtin == 1, enabled == 1
	_ = json.Unmarshal([]byte(src), &s.Source)
	_ = json.Unmarshal([]byte(meta), &s.Meta)
	_ = json.Unmarshal([]byte(files), &s.Files)
	if s.Files == nil {
		s.Files = []string{}
	}
	s.InstalledAt, _ = time.Parse(time.RFC3339Nano, at)
	s.MinLevel = levelOf(s.Meta)
	return s, nil
}

const cols = `id, builtin, enabled, source, meta, files, dir, installed_at, changed_by, digest`

// List returns every skill, built-in first, then by name.
func (st *Store) List(ctx context.Context) ([]Skill, error) {
	if err := st.ensureBuiltins(ctx); err != nil {
		return nil, err
	}
	rows, err := st.DB.QueryContext(ctx, `SELECT `+cols+` FROM skills`)
	if err != nil {
		return nil, fmt.Errorf("list skills: %w", err)
	}
	defer rows.Close()
	var out []Skill
	for rows.Next() {
		s, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Builtin != out[j].Builtin {
			return out[i].Builtin
		}
		return strings.ToLower(out[i].Meta.Name) < strings.ToLower(out[j].Meta.Name)
	})
	return out, rows.Err()
}

// Get returns one skill.
func (st *Store) Get(ctx context.Context, id string) (Skill, error) {
	if err := st.ensureBuiltins(ctx); err != nil {
		return Skill{}, err
	}
	return scan(st.DB.QueryRowContext(ctx, `SELECT `+cols+` FROM skills WHERE id=?`, id))
}

// Digest hashes a list of files: their names, sizes and content.
func Digest(files []string, read func(string) ([]byte, error)) (string, error) {
	sorted := append([]string(nil), files...)
	sort.Strings(sorted)
	h := sha256.New()
	for _, f := range sorted {
		b, err := read(f)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		fmt.Fprintf(h, "%s\x00%d\x00%x\n", f, len(b), sum)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// Check compares the files of an installed skill with what was installed:
// nothing changed, nothing added, nothing missing.
func (st *Store) Check(ctx context.Context, s Skill) error {
	if s.Builtin {
		return nil // part of the program
	}
	var files []string
	err := filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", d.Name())
		}
		rel, err := filepath.Rel(s.dir, p)
		files = append(files, filepath.ToSlash(rel))
		return err
	})
	digest := ""
	if err == nil {
		digest, err = Digest(files, func(f string) ([]byte, error) { return os.ReadFile(filepath.Join(s.dir, filepath.FromSlash(f))) })
	}
	if err != nil {
		return fmt.Errorf("%w (%s): %v. Remove it and install it again", ErrChanged, s.ID, err)
	}
	if s.Digest == "" {
		// Installed by an older Kestiro that kept no hash: what is there now
		// is what counts from here on.
		_, err := st.DB.ExecContext(ctx, `UPDATE skills SET digest=? WHERE id=? AND digest=''`, digest, s.ID)
		return err
	}
	if digest != s.Digest {
		return fmt.Errorf("%w (%s), so it does not load. Remove it and install it again if you trust the source", ErrChanged, s.ID)
	}
	return nil
}

// Load returns the name and the text of a skill that is turned on, unchanged
// since its install, and at the given version or pin (empty takes the one
// that is installed).
func (st *Store) Load(ctx context.Context, id, version string) (name, text string, err error) {
	s, err := st.Get(ctx, id)
	if err != nil {
		return "", "", fmt.Errorf("%w: %s", err, id)
	}
	if !s.Enabled {
		return "", "", fmt.Errorf("%w: %s (turn it on in Skills)", ErrDisabled, s.Meta.Name)
	}
	if version != "" && version != s.Version() && version != s.Pin() {
		return "", "", fmt.Errorf("the skill %s is installed at version %s, not at %s", s.Meta.Name, s.Pin(), version)
	}
	text, err = st.Instructions(s)
	return s.Meta.Name, text, err
}

// Instructions returns a skill's SKILL.md body, after checking its files.
func (st *Store) Instructions(s Skill) (string, error) {
	if err := st.Check(context.Background(), s); err != nil {
		return "", err
	}
	b, err := st.ReadFile(s, FileName)
	if err != nil {
		return "", err
	}
	_, body, err := Parse(b)
	return body, err
}

// ReadFile reads one file of a skill.
func (st *Store) ReadFile(s Skill, name string) ([]byte, error) {
	name = filepath.ToSlash(filepath.Clean(name))
	if strings.HasPrefix(name, "..") || strings.HasPrefix(name, "/") {
		return nil, fmt.Errorf("%w: %s is outside the skill", ErrInvalid, name)
	}
	if s.Builtin {
		return builtinFS.ReadFile("builtin/" + s.ID + "/" + name)
	}
	return os.ReadFile(filepath.Join(s.dir, filepath.FromSlash(name)))
}

// Install fetches a skill from a pinned source. It starts disabled.
func (st *Store) Install(ctx context.Context, src pinned.Source, by string) (Skill, error) {
	if err := pinned.Validate(src, st.Fetch); err != nil {
		return Skill{}, err
	}
	if err := st.ensureBuiltins(ctx); err != nil {
		return Skill{}, err
	}
	base := filepath.Join(st.Home, "skills")
	tmp := filepath.Join(base, ".new-"+fmt.Sprint(st.now().UnixNano()))
	files, err := pinned.Fetch(ctx, src, tmp, st.Fetch)
	if err != nil {
		return Skill{}, err
	}
	source := Source{Kind: src.Kind(), Git: src.Git, Commit: src.Commit, Subdir: src.Subdir}
	if src.Path != "" {
		abs, _ := filepath.Abs(src.Path)
		source.Path = abs
	}
	return st.place(ctx, tmp, files, source, by, false)
}

// place moves the fetched folder tmp into the store. replace swaps a skill
// that is installed already; it is off again until a person turns it on.
func (st *Store) place(ctx context.Context, tmp string, files []string, source Source, by string, replace bool) (Skill, error) {
	base := filepath.Join(st.Home, "skills")
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(tmp)
		}
	}()
	b, err := os.ReadFile(filepath.Join(tmp, FileName))
	if err != nil {
		return Skill{}, fmt.Errorf("%w: there is no %s at the top of the folder", ErrInvalid, FileName)
	}
	m, _, err := Parse(b)
	if err != nil {
		return Skill{}, err
	}
	id := Slug(m.Name)
	old, err := st.Get(ctx, id)
	if err == nil && old.Builtin {
		return Skill{}, fmt.Errorf("%w: Kestiro has a built-in skill called %s (give the new one another name)", ErrExists, id)
	}
	if err == nil && !replace {
		return Skill{}, fmt.Errorf("%w: %s (remove it first, or rename the new one)", ErrExists, id)
	}
	digest, err := Digest(files, func(f string) ([]byte, error) { return os.ReadFile(filepath.Join(tmp, filepath.FromSlash(f))) })
	if err != nil {
		return Skill{}, fmt.Errorf("read the skill: %w", err)
	}
	dir := filepath.Join(base, id)
	_ = os.RemoveAll(dir)
	if err := os.Rename(tmp, dir); err != nil {
		return Skill{}, fmt.Errorf("move the skill into place: %w", err)
	}
	keep = true
	sj, _ := json.Marshal(source)
	mj, _ := json.Marshal(m)
	fj, _ := json.Marshal(files)
	now := st.now().Format(time.RFC3339Nano)
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO skills(id, builtin, enabled, source, meta, files, dir, installed_at, changed_by, changed_at, digest) VALUES(?,0,0,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET enabled=0, source=excluded.source, meta=excluded.meta, files=excluded.files, dir=excluded.dir,
			installed_at=excluded.installed_at, changed_by=excluded.changed_by, changed_at=excluded.changed_at, digest=excluded.digest WHERE builtin=0`,
		id, string(sj), string(mj), string(fj), dir, now, by, now, digest); err != nil {
		_ = os.RemoveAll(dir)
		return Skill{}, fmt.Errorf("record the skill: %w", err)
	}
	return st.Get(ctx, id)
}

// InstallFiles installs a skill whose files the caller already checked (the
// signed registry). It starts turned off. A newer version replaces the one
// that is installed.
func (st *Store) InstallFiles(ctx context.Context, files map[string][]byte, source Source, by string) (Skill, error) {
	if err := st.ensureBuiltins(ctx); err != nil {
		return Skill{}, err
	}
	tmp := filepath.Join(st.Home, "skills", ".new-"+fmt.Sprint(st.now().UnixNano()))
	names := make([]string, 0, len(files))
	for f, b := range files {
		if !filepath.IsLocal(filepath.FromSlash(f)) || strings.Contains(f, `\`) {
			_ = os.RemoveAll(tmp)
			return Skill{}, fmt.Errorf("%w: %s is outside the skill", ErrInvalid, f)
		}
		p := filepath.Join(tmp, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err == nil {
			err = os.WriteFile(p, b, 0o600)
			if err != nil {
				_ = os.RemoveAll(tmp)
				return Skill{}, fmt.Errorf("write the skill: %w", err)
			}
		}
		names = append(names, f)
	}
	sort.Strings(names)
	return st.place(ctx, tmp, names, source, by, true)
}

// SetEnabled turns a skill on or off.
func (st *Store) SetEnabled(ctx context.Context, id string, on bool, by string) (Skill, error) {
	s, err := st.Get(ctx, id)
	if err != nil {
		return Skill{}, err
	}
	v := 0
	if on {
		if err := st.Check(ctx, s); err != nil {
			return Skill{}, err
		}
		v = 1
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE skills SET enabled=?, changed_by=?, changed_at=? WHERE id=?`, v, by, st.now().Format(time.RFC3339Nano), id); err != nil {
		return Skill{}, fmt.Errorf("update the skill: %w", err)
	}
	return st.Get(ctx, id)
}

// Remove deletes an installed skill and its files.
func (st *Store) Remove(ctx context.Context, id string) error {
	s, err := st.Get(ctx, id)
	if err != nil {
		return err
	}
	if s.Builtin {
		return ErrBuiltin
	}
	if _, err := st.DB.ExecContext(ctx, `DELETE FROM skills WHERE id=?`, id); err != nil {
		return fmt.Errorf("remove the skill: %w", err)
	}
	if s.dir != "" && strings.HasPrefix(filepath.Clean(s.dir), filepath.Clean(filepath.Join(st.Home, "skills"))) {
		_ = os.RemoveAll(s.dir)
	}
	return nil
}

// Export writes a skill's folder as a zip archive.
func (st *Store) Export(ctx context.Context, id string, w io.Writer) error {
	s, err := st.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := st.Check(ctx, s); err != nil {
		return err
	}
	zw := zip.NewWriter(w)
	for _, f := range s.Files {
		b, err := st.ReadFile(s, f)
		if err != nil {
			return err
		}
		fw, err := zw.Create(s.ID + "/" + f)
		if err != nil {
			return err
		}
		if _, err := io.Copy(fw, bytes.NewReader(b)); err != nil {
			return err
		}
	}
	return zw.Close()
}

// Resolved is a skill a task may load, at the version it was pinned to.
type Resolved struct {
	ID      string
	Version string
	Name    string
	// Pin is the version and the hash of the text.
	Pin string
}

// Resolve checks that every id names an enabled skill and returns the
// versions to pin. A missing or disabled skill is an error, so a job never
// runs with less (or more) than what was reviewed.
func (st *Store) Resolve(ctx context.Context, ids []string) ([]Resolved, error) {
	out := make([]Resolved, 0, len(ids))
	for _, id := range ids {
		s, err := st.Get(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", err, id)
		}
		if !s.Enabled {
			return nil, fmt.Errorf("%w: %s (turn it on in Skills)", ErrDisabled, s.Meta.Name)
		}
		if err := st.Check(ctx, s); err != nil {
			return nil, err
		}
		out = append(out, Resolved{ID: s.ID, Version: s.Version(), Name: s.Meta.Name, Pin: s.Pin()})
	}
	return out, nil
}

// Shipped is a skill that comes with Kestiro.
type Shipped struct {
	ID   string
	Meta Meta
	// Text is the instructions without the front-matter.
	Text string
}

// ListShipped reads the skills that come with this build, by ID. It needs no
// store, so a server can offer them too.
func ListShipped() ([]Shipped, error) {
	entries, err := fs.ReadDir(builtinFS, "builtin")
	if err != nil {
		return nil, err
	}
	out := make([]Shipped, 0, len(entries))
	for _, e := range entries {
		b, err := fs.ReadFile(builtinFS, "builtin/"+e.Name()+"/"+FileName)
		if err != nil {
			return nil, err
		}
		m, text, err := Parse(b)
		if err != nil {
			return nil, fmt.Errorf("skill %s: %w", e.Name(), err)
		}
		out = append(out, Shipped{ID: e.Name(), Meta: m, Text: text})
	}
	return out, nil
}
