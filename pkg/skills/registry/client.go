// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/skills"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register("skill_registry", 1, `
CREATE TABLE skill_registries(
	name       TEXT PRIMARY KEY,
	location   TEXT NOT NULL,
	keys       TEXT NOT NULL,
	need       INTEGER NOT NULL,
	serial     INTEGER NOT NULL DEFAULT 0,
	index_hash TEXT NOT NULL DEFAULT '',
	checked_at TEXT NOT NULL DEFAULT '',
	added_at   TEXT NOT NULL,
	added_by   TEXT NOT NULL DEFAULT ''
);`)
}

// maintainers.pub has one base64 Ed25519 public key a line for the people who
// may publish to Kestiro's own registry. Lines that start with # are notes.
//
//go:embed maintainers.pub
var maintainers string

const (
	// Official is the name of Kestiro's own registry.
	Official = "kestiro"
	// OfficialURL is where it is published.
	OfficialURL = "https://registry.kestiro.io/v1"
	// OfficialNeed is how many maintainers have to sign it.
	OfficialNeed = 2
)

// ErrNoKeys means that this program knows no maintainer keys for Kestiro's
// own registry, because none were published when it was built.
var ErrNoKeys = errors.New("this version of Kestiro has no keys for Kestiro's own registry yet, so nothing can be installed from it")

// Registry is one place to install from.
type Registry struct {
	Name string `json:"name"`
	// Location is an https address or a folder.
	Location string `json:"location"`
	// Keys are the fingerprints of the maintainers you trust.
	Keys []string `json:"keys"`
	// Need is how many of them have to sign.
	Need int `json:"need"`
	// Serial is the newest index seen.
	Serial    int64     `json:"serial,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
	Official  bool      `json:"official"`

	keys []ed25519.PublicKey
	hash string
}

// ParseKey reads a base64 Ed25519 public key.
func ParseKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("this is not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

func officialKeys() []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, l := range strings.Split(maintainers, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, err := ParseKey(l); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// Client installs from registries.
type Client struct {
	DB     *store.DB
	Skills *skills.Store
	// Policies keeps Guard policies that were installed. Nil refuses them.
	Policies func(id string, raw []byte) error
	HTTP     *http.Client
	Now      func() time.Time
	// Offline refuses registries on the web.
	Offline bool
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// List returns Kestiro's own registry and those a person added.
func (c *Client) List(ctx context.Context) ([]Registry, error) {
	rows, err := c.DB.QueryContext(ctx, `SELECT name, location, keys, need, serial, index_hash, checked_at FROM skill_registries ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list registries: %w", err)
	}
	defer rows.Close()
	out := []Registry{{Name: Official, Location: OfficialURL, Need: OfficialNeed, Official: true, keys: officialKeys()}}
	for rows.Next() {
		var r Registry
		var keys, at string
		if err := rows.Scan(&r.Name, &r.Location, &keys, &r.Need, &r.Serial, &r.hash, &at); err != nil {
			return nil, err
		}
		r.CheckedAt, _ = time.Parse(time.RFC3339Nano, at)
		if r.Name == Official {
			out[0].Serial, out[0].hash, out[0].CheckedAt = r.Serial, r.hash, r.CheckedAt
			continue
		}
		var list []string
		_ = json.Unmarshal([]byte(keys), &list)
		for _, k := range list {
			if pk, err := ParseKey(k); err == nil {
				r.keys = append(r.keys, pk)
			}
		}
		out = append(out, r)
	}
	for i := range out {
		out[i].Keys = []string{}
		for _, k := range out[i].keys {
			out[i].Keys = append(out[i].Keys, pubkeys.Fingerprint(k))
		}
	}
	return out, rows.Err()
}

// Get returns one registry.
func (c *Client) Get(ctx context.Context, name string) (Registry, error) {
	all, err := c.List(ctx)
	if err != nil {
		return Registry{}, err
	}
	for _, r := range all {
		if r.Name == name {
			return r, nil
		}
	}
	return Registry{}, fmt.Errorf("there is no registry %q on this computer", name)
}

func checkLocation(loc string) error {
	if u, err := url.Parse(loc); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
		if u.Host == "" || u.User != nil || u.RawQuery != "" {
			return errors.New("give the plain address of the registry, without a user name, token or query")
		}
		if u.Scheme == "http" && !loopback(u.Hostname()) {
			return errors.New("the address of the registry must start with https")
		}
		return nil
	}
	st, err := os.Stat(loc)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("%s is neither an https address nor a folder on this computer", loc)
	}
	return nil
}

func loopback(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// Add keeps a registry with the keys a person trusts.
func (c *Client) Add(ctx context.Context, name, location string, keys []string, need int, by string) (Registry, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !idRe.MatchString(name) || name == Official {
		return Registry{}, errors.New("give the registry a name of its own, with small letters, digits and dashes")
	}
	location = strings.TrimRight(strings.TrimSpace(location), "/")
	if err := checkLocation(location); err != nil {
		return Registry{}, err
	}
	if !strings.Contains(location, "://") {
		if abs, err := filepath.Abs(location); err == nil {
			location = abs
		}
	}
	seen := map[string]bool{}
	var list []string
	for _, k := range keys {
		pk, err := ParseKey(k)
		if err != nil {
			return Registry{}, err
		}
		if fp := pubkeys.Fingerprint(pk); !seen[fp] {
			seen[fp] = true
			list = append(list, base64.StdEncoding.EncodeToString(pk))
		}
	}
	if len(list) == 0 {
		return Registry{}, errors.New("give at least one public key of a maintainer you trust")
	}
	if need == 0 {
		need = min(2, len(list))
	}
	if need < 1 || need > len(list) {
		return Registry{}, fmt.Errorf("%d signatures cannot come from %d keys", need, len(list))
	}
	b, _ := json.Marshal(list)
	res, err := c.DB.ExecContext(ctx, `INSERT OR IGNORE INTO skill_registries(name, location, keys, need, added_at, added_by) VALUES(?,?,?,?,?,?)`,
		name, location, string(b), need, c.now().Format(time.RFC3339Nano), by)
	if err != nil {
		return Registry{}, fmt.Errorf("save the registry: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Registry{}, fmt.Errorf("there is a registry %q already; remove it first", name)
	}
	return c.Get(ctx, name)
}

// Remove forgets a registry. What was installed from it stays.
func (c *Client) Remove(ctx context.Context, name string) error {
	if name == Official {
		return errors.New("Kestiro's own registry cannot be removed; nothing is installed from it unless you ask")
	}
	res, err := c.DB.ExecContext(ctx, `DELETE FROM skill_registries WHERE name=?`, name)
	if err != nil {
		return fmt.Errorf("remove the registry: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("there is no registry %q on this computer", name)
	}
	return nil
}

func (c *Client) read(ctx context.Context, r Registry, rel string, limit int64) ([]byte, error) {
	if !strings.Contains(r.Location, "://") {
		f, err := os.Open(filepath.Join(r.Location, filepath.FromSlash(rel)))
		if err != nil {
			return nil, fmt.Errorf("the registry has no %s", rel)
		}
		defer f.Close()
		return readUpTo(f, rel, limit)
	}
	if c.Offline {
		return nil, errors.New("this registry is on the web and Kestiro is offline")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Location+"/"+(&url.URL{Path: rel}).EscapedPath(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kestiro")
	hc := &http.Client{Timeout: 30 * time.Second}
	if c.HTTP != nil {
		hc = &http.Client{Transport: c.HTTP.Transport, Timeout: c.HTTP.Timeout}
	}
	// The content is signed, so another server cannot change it; this keeps
	// a registry from sending the computer to addresses inside its network.
	hc.CheckRedirect = func(q *http.Request, via []*http.Request) error {
		if len(via) > 3 || q.URL.Scheme != "https" || q.URL.Host != via[0].URL.Host {
			return errors.New("the registry sent Kestiro to another address")
		}
		return nil
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach the registry %s: %w", r.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the registry %s answered HTTP %d for %s", r.Name, resp.StatusCode, rel)
	}
	return readUpTo(resp.Body, rel, limit)
}

func readUpTo(rd io.Reader, name string, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(rd, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: %s is larger than it may be", ErrTampered, name)
	}
	return b, nil
}

// Open reads the index of a registry and checks who signed it, that it is not
// past its date and that it is not older than one this computer has seen.
func (c *Client) Open(ctx context.Context, name string) (*Index, []string, error) {
	r, err := c.Get(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	return c.open(ctx, r)
}

func (c *Client) open(ctx context.Context, r Registry) (*Index, []string, error) {
	if len(r.keys) < r.Need {
		if r.Official {
			return nil, nil, ErrNoKeys
		}
		return nil, nil, ErrUnsigned
	}
	raw, err := c.read(ctx, r, IndexFile, maxIndex)
	if err != nil {
		return nil, nil, err
	}
	sig, err := c.read(ctx, r, SignatureFile, 1<<20)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrUnsigned, err)
	}
	by, err := Verify(raw, sig, r.keys, r.Need)
	if err != nil {
		return nil, nil, err
	}
	ix, err := ParseIndex(raw)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	switch {
	case ix.Serial < r.Serial:
		return nil, nil, fmt.Errorf("%w: it shows index %d, and this computer has already seen %d. Someone may be hiding a newer one", ErrOld, ix.Serial, r.Serial)
	case ix.Serial == r.Serial && r.hash != "" && r.hash != hash:
		return nil, nil, fmt.Errorf("%w: index %d is not the one this computer saw before", ErrTampered, ix.Serial)
	case !c.now().Before(ix.ExpiresAt):
		return nil, nil, fmt.Errorf("%w: the maintainers have to renew it (it ended on %s)", ErrOld, ix.ExpiresAt.Format("2 January 2006"))
	}
	_, err = c.DB.ExecContext(ctx, `INSERT INTO skill_registries(name, location, keys, need, serial, index_hash, checked_at, added_at) VALUES(?,?,'[]',?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET serial=excluded.serial, index_hash=excluded.index_hash, checked_at=excluded.checked_at WHERE skill_registries.serial<=excluded.serial`,
		r.Name, r.Location, r.Need, ix.Serial, hash, c.now().Format(time.RFC3339Nano), c.now().Format(time.RFC3339Nano))
	if err != nil {
		return nil, nil, fmt.Errorf("remember the registry index: %w", err)
	}
	return ix, by, nil
}

func (ix *Index) revoked(it Item) (string, bool) {
	for _, r := range ix.Revoked {
		if r.Kind == it.Kind && r.ID == it.ID && (r.Digest == it.Digest || r.Digest == "") {
			return r.Reason, true
		}
	}
	return "", false
}

// Newest lists the newest version of every item that was not withdrawn.
func (ix *Index) Newest() []Item {
	best := map[string]Item{}
	for _, it := range ix.Items {
		if it.Kind != KindSkill && it.Kind != KindGuardPolicy {
			continue
		}
		if _, gone := ix.revoked(it); gone {
			continue
		}
		k := it.Kind + "/" + it.ID
		if b, ok := best[k]; !ok || newer(it.Version, b.Version) {
			best[k] = it
		}
	}
	out := make([]Item, 0, len(best))
	for _, it := range best {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind == KindSkill
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// newer compares versions part by part, numbers as numbers.
func newer(a, b string) bool {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' })
	}
	x, y := split(a), split(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] == y[i] {
			continue
		}
		l, r := strings.TrimLeft(x[i], "0"), strings.TrimLeft(y[i], "0")
		if digits(x[i]) && digits(y[i]) {
			if len(l) != len(r) {
				return len(l) > len(r)
			}
			return l > r
		}
		return x[i] > y[i]
	}
	return len(x) > len(y)
}

func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// Pick names what to install.
type Pick struct {
	Registry string
	// Kind is KindSkill or KindGuardPolicy.
	Kind string
	ID   string
	// Version empty takes the newest one.
	Version string
	// Digest, when set, is the content a person looked at. Anything else is
	// refused.
	Digest string
}

// FileChange is one file that an install adds, changes or removes.
type FileChange struct {
	Path string `json:"path"`
	// State is added, changed or removed.
	State string `json:"state"`
}

// Review is what a person looks at before an install: content that is
// checked already, and what changes.
type Review struct {
	Item     Item     `json:"item"`
	SignedBy []string `json:"signed_by"`
	// Text is the skill's or the policy's own text.
	Text string `json:"text"`
	// Scripts are files that look runnable. Kestiro never runs them.
	Scripts []string `json:"scripts"`
	// Installed is the version on this computer, or empty.
	Installed string `json:"installed,omitempty"`
	// Same means that exactly this content is installed.
	Same bool `json:"same"`
	// Blocked says why it cannot be installed here, or nothing.
	Blocked string `json:"blocked,omitempty"`
	// NewTools are the tools it asks for and the installed one does not.
	NewTools []string     `json:"new_tools"`
	Changes  []FileChange `json:"changes"`

	content map[string][]byte
}

// Installed is what Install did.
type Installed struct {
	Item     Item          `json:"item"`
	SignedBy []string      `json:"signed_by"`
	Skill    *skills.Skill `json:"skill,omitempty"`
}

// Review fetches one item, checks the signatures and every file, and says
// what installing it changes. It installs nothing.
func (c *Client) Review(ctx context.Context, p Pick) (*Review, error) {
	r, err := c.Get(ctx, p.Registry)
	if err != nil {
		return nil, err
	}
	ix, signed, err := c.open(ctx, r)
	if err != nil {
		return nil, err
	}
	it, err := ix.find(p.Kind, p.ID, p.Version)
	if err != nil {
		return nil, err
	}
	if p.Digest != "" && p.Digest != it.Digest {
		return nil, fmt.Errorf("%w since you looked at it: read %s again", ErrMoved, it.ID)
	}
	content := map[string][]byte{}
	for _, f := range it.Files {
		b, err := c.read(ctx, r, it.Path+"/"+f.Path, maxFile)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != f.SHA256 || int64(len(b)) != f.Size {
			return nil, fmt.Errorf("%w: %s of %s %s was changed, so nothing was installed", ErrTampered, f.Path, it.ID, it.Version)
		}
		content[f.Path] = b
	}
	if d, err := digestOf(content); err != nil || d != it.Digest {
		return nil, fmt.Errorf("%w: the files of %s %s do not match the index, so nothing was installed", ErrTampered, it.ID, it.Version)
	}
	// What the item says about itself must be what the index showed.
	said := Item{Kind: it.Kind, ID: it.ID, Version: it.Version}
	if err := describe(&said, content); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if said.Name != it.Name || said.Description != it.Description || strings.Join(said.Tools, ",") != strings.Join(it.Tools, ",") || said.MinLevel != it.MinLevel {
		return nil, fmt.Errorf("%w: %s says something else about itself than the index does", ErrTampered, it.ID)
	}
	out := &Review{Item: *it, SignedBy: signed, Scripts: []string{}, NewTools: append([]string{}, it.Tools...), Changes: []FileChange{}, content: content}
	names := make([]string, 0, len(content))
	for f := range content {
		names = append(names, f)
	}
	sort.Strings(names)
	if it.Kind == KindGuardPolicy {
		out.Text = string(content[PolicyFile])
		return out, nil
	}
	out.Text = string(content[skills.FileName])
	if s := (skills.Skill{Files: names}).HasScripts(); s != nil {
		out.Scripts = s
	}
	old, err := c.Skills.Get(ctx, it.ID)
	if err != nil {
		if !errors.Is(err, skills.ErrNotFound) {
			return nil, err
		}
		for _, f := range names {
			out.Changes = append(out.Changes, FileChange{Path: f, State: "added"})
		}
		return out, nil
	}
	if out.Blocked = Blocked(old); out.Blocked != "" {
		return out, nil
	}
	out.Installed, out.Same = old.Version(), old.Digest == it.Digest
	out.NewTools = []string{}
	for _, t := range it.Tools {
		if !slices.Contains(old.Meta.Tools, t) {
			out.NewTools = append(out.NewTools, t)
		}
	}
	for _, f := range names {
		was, err := c.Skills.ReadFile(old, f)
		switch {
		case err != nil:
			out.Changes = append(out.Changes, FileChange{Path: f, State: "added"})
		case !bytes.Equal(was, content[f]):
			out.Changes = append(out.Changes, FileChange{Path: f, State: "changed"})
		}
	}
	for _, f := range old.Files {
		if _, ok := content[f]; !ok {
			out.Changes = append(out.Changes, FileChange{Path: f, State: "removed"})
		}
	}
	return out, nil
}

// Blocked says why a registry cannot replace the skill old, or nothing: what
// is part of Kestiro is not replaced from outside.
func Blocked(old skills.Skill) string {
	if old.Builtin {
		return "Kestiro has a built-in skill with this name. The maintainers have to give this one another name."
	}
	return ""
}

// Install does what Review does and then installs the item. A skill starts
// turned off, also when it replaces an older version.
func (c *Client) Install(ctx context.Context, p Pick, by string) (*Installed, error) {
	rv, err := c.Review(ctx, p)
	if err != nil {
		return nil, err
	}
	out := &Installed{Item: rv.Item, SignedBy: rv.SignedBy}
	if rv.Item.Kind == KindGuardPolicy {
		if c.Policies == nil {
			return nil, errors.New("Guard policies cannot be installed here")
		}
		return out, c.Policies(rv.Item.ID, rv.content[PolicyFile])
	}
	sk, err := c.Skills.InstallFiles(ctx, rv.content, skills.Source{Kind: "registry", Registry: p.Registry, SignedBy: rv.SignedBy}, by)
	if err != nil {
		return nil, err
	}
	out.Skill = &sk
	return out, nil
}

func (ix *Index) find(kind, id, version string) (*Item, error) {
	var found *Item
	why := ""
	for _, it := range ix.Items {
		if it.ID != id || (kind != "" && it.Kind != kind) || (version != "" && it.Version != version) {
			continue
		}
		if reason, gone := ix.revoked(it); gone {
			why = reason
			continue
		}
		if found == nil || newer(it.Version, found.Version) {
			found = &it
		}
	}
	switch {
	case found != nil:
		return found, nil
	case why != "":
		return nil, fmt.Errorf("%w: %s", ErrRevoked, why)
	}
	return nil, fmt.Errorf("%w: %s", ErrNoItem, strings.TrimSpace(id+" "+version))
}

// Withdrawn turns off every installed skill whose version the maintainers
// withdrew, and returns their ids with the reason.
func (c *Client) Withdrawn(ctx context.Context, name string) (map[string]string, error) {
	ix, _, err := c.Open(ctx, name)
	if err != nil {
		return nil, err
	}
	all, err := c.Skills.List(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, s := range all {
		if s.Source.Registry != name {
			continue
		}
		if reason, gone := ix.revoked(Item{Kind: KindSkill, ID: s.ID, Digest: s.Digest}); gone {
			if s.Enabled {
				if _, err := c.Skills.SetEnabled(ctx, s.ID, false, "registry"); err != nil && !errors.Is(err, sql.ErrNoRows) {
					return out, err
				}
			}
			out[s.ID] = reason
		}
	}
	return out, nil
}
