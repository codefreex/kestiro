// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package registry reads and writes signed registries of Kestiro content:
// skills and Guard policies that people publish for others (INT-015).
//
// A registry is a folder, on a web server or on disk:
//
//	index.json       every item with its version and the hash of each file
//	index.json.sig   signatures of the maintainers over index.json
//	<item path>/...  the files
//
// Nothing is used before index.json carries valid signatures of enough
// different maintainers (two for Kestiro's own registry), and no file is used
// whose hash is not the one in the index. A registry cannot go back to an
// older index, and an index that is past its date installs nothing. Building
// the same folder twice gives the same index, so a second maintainer can
// check what the first one signs.
package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/skills"
)

const (
	// Format names the version of the index format.
	Format = "https://kestiro.io/content-registry/v1"
	// IndexFile and SignatureFile are the names inside a registry.
	IndexFile     = "index.json"
	SignatureFile = "index.json.sig"

	signedPrefix = "kestiro-content-registry-v1\n"
	maxIndex     = 8 << 20
	maxFile      = 2 << 20
	maxItemFiles = 200
	// DefaultLife is how long a new index installs content.
	DefaultLife = 90 * 24 * time.Hour
)

// Kinds of content.
const (
	KindSkill       = "skill"
	KindGuardPolicy = "guard_policy"
)

// Errors, for errors.Is.
var (
	// ErrUnsigned means that too few of the trusted maintainers signed.
	ErrUnsigned = errors.New("the registry is not signed by enough of the maintainers you trust")
	// ErrTampered means that content is not what was signed.
	ErrTampered = errors.New("the content is not what the maintainers signed")
	// ErrOld means that the index is past its date or older than one seen.
	ErrOld = errors.New("the registry is out of date")
	// ErrFormat means that the index cannot be read.
	ErrFormat = errors.New("the registry index is not valid")
	// ErrNoItem means that the registry has no such item.
	ErrNoItem = errors.New("the registry has no such item")
	// ErrRevoked means that the maintainers withdrew this version.
	ErrRevoked = errors.New("the maintainers withdrew this version")
	// ErrMoved means that the registry offers other content than a person
	// looked at.
	ErrMoved = errors.New("the content changed")
)

// File is one file of an item.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Item is one skill or Guard policy at one version.
type Item struct {
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Version     string `json:"version"`
	Licence     string `json:"licence,omitempty"`
	// Tools and MinLevel say what a skill asks for.
	Tools    []string `json:"tools,omitempty"`
	MinLevel string   `json:"min_level,omitempty"`
	// Path is the folder with the files, inside the registry.
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Files  []File `json:"files"`
}

// Revocation withdraws a version. Digest names exactly what is withdrawn.
type Revocation struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Digest string `json:"digest"`
	Reason string `json:"reason"`
}

// Index lists everything in a registry.
type Index struct {
	Format string `json:"format"`
	Name   string `json:"name"`
	// Serial goes up with every published index.
	Serial    int64        `json:"serial"`
	IssuedAt  time.Time    `json:"issued_at"`
	ExpiresAt time.Time    `json:"expires_at"`
	Items     []Item       `json:"items"`
	Revoked   []Revocation `json:"revoked"`
}

// Signature is one maintainer's signature.
type Signature struct {
	// Key is the fingerprint of the maintainer's public key.
	Key string `json:"key"`
	Sig string `json:"sig"`
}

type signatures struct {
	Signatures []Signature `json:"signatures"`
}

var (
	idRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,47}$`)
	verRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.\-]{0,31}$`)
	hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func localPath(p string) bool {
	return p != "" && !strings.Contains(p, `\`) && !strings.Contains(p, ":") && filepath.IsLocal(filepath.FromSlash(p)) && path.Clean(p) == p
}

// ParseIndex reads an index and checks its shape. It says nothing about who
// made it: use Verify first.
func ParseIndex(raw []byte) (*Index, error) {
	var ix Index
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := d.Decode(&ix); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if ix.Format != Format {
		return nil, fmt.Errorf("%w: it has the format %q and this Kestiro reads %s", ErrFormat, ix.Format, Format)
	}
	if ix.Serial <= 0 || ix.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("%w: it has no serial number or no end date", ErrFormat)
	}
	seen := map[string]bool{}
	for _, it := range ix.Items {
		key := it.Kind + "/" + it.ID + "@" + it.Version
		switch {
		case it.Kind != KindSkill && it.Kind != KindGuardPolicy:
			continue // from a newer Kestiro; not offered here
		case !idRe.MatchString(it.ID) || !verRe.MatchString(it.Version) || !localPath(it.Path):
			return nil, fmt.Errorf("%w: the item %q has a bad name, version or path", ErrFormat, it.ID)
		case seen[key]:
			return nil, fmt.Errorf("%w: %s is listed twice", ErrFormat, key)
		case len(it.Files) == 0 || len(it.Files) > maxItemFiles:
			return nil, fmt.Errorf("%w: %s has %d files", ErrFormat, key, len(it.Files))
		}
		seen[key] = true
		for _, f := range it.Files {
			if !localPath(f.Path) || !hexRe.MatchString(f.SHA256) || f.Size < 0 || f.Size > maxFile {
				return nil, fmt.Errorf("%w: the file %q of %s has a bad name, hash or size", ErrFormat, f.Path, key)
			}
		}
	}
	return &ix, nil
}

// Verify checks that at least need different trusted keys signed raw, and
// returns the fingerprints of those that did.
func Verify(raw, sig []byte, trusted []ed25519.PublicKey, need int) ([]string, error) {
	if need < 1 {
		need = 1
	}
	var s signatures
	if err := json.Unmarshal(sig, &s); err != nil {
		return nil, fmt.Errorf("%w: the signature file cannot be read", ErrUnsigned)
	}
	msg := append([]byte(signedPrefix), raw...)
	keys := map[string]ed25519.PublicKey{}
	for _, k := range trusted {
		keys[pubkeys.Fingerprint(k)] = k
	}
	good := map[string]bool{}
	bad := false
	for _, x := range s.Signatures {
		k, ok := keys[x.Key]
		if !ok {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(x.Sig)
		if err != nil || !ed25519.Verify(k, msg, b) {
			bad = true
			continue
		}
		good[x.Key] = true
	}
	var by []string
	for k := range good {
		by = append(by, k)
	}
	sort.Strings(by)
	switch {
	case len(by) >= need:
		return by, nil
	case bad:
		return nil, fmt.Errorf("%w: a signature does not match, so the index was changed after it was signed", ErrTampered)
	}
	return nil, fmt.Errorf("%w: %d of %d", ErrUnsigned, len(by), need)
}

// Sign adds one maintainer's signature to a signature file (nil starts a new
// one). Signing again with the same key replaces the old signature.
func Sign(raw, sig []byte, key ed25519.PrivateKey) ([]byte, error) {
	if _, err := ParseIndex(raw); err != nil {
		return nil, err
	}
	var s signatures
	if len(bytes.TrimSpace(sig)) > 0 {
		if err := json.Unmarshal(sig, &s); err != nil {
			return nil, fmt.Errorf("read the signature file: %w", err)
		}
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	me := pubkeys.Fingerprint(pub)
	msg := append([]byte(signedPrefix), raw...)
	keep := []Signature{}
	for _, x := range s.Signatures {
		if x.Key != me {
			keep = append(keep, x)
		}
	}
	keep = append(keep, Signature{Key: me, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))})
	sort.Slice(keep, func(i, j int) bool { return keep[i].Key < keep[j].Key })
	b, err := json.MarshalIndent(signatures{keep}, "", "  ")
	return append(b, '\n'), err
}

// BuildOptions describe a new index.
type BuildOptions struct {
	Name   string
	Serial int64
	// IssuedAt is given by the maintainer, so that both build the same bytes.
	IssuedAt time.Time
	Life     time.Duration
	Revoked  []Revocation
}

// Build reads the content below dir and returns its index. Skills are
// folders with a SKILL.md in dir/skills/<id>/<version>; Guard policies are
// dir/guard-policies/<id>/<version>/policy.yaml with a policy.json that has
// the name, the description and the licence.
func Build(dir string, o BuildOptions) ([]byte, error) {
	if strings.TrimSpace(o.Name) == "" || o.Serial <= 0 || o.IssuedAt.IsZero() {
		return nil, errors.New("give the registry a name, a serial number above 0 and a date")
	}
	if o.Life <= 0 {
		o.Life = DefaultLife
	}
	ix := Index{Format: Format, Name: o.Name, Serial: o.Serial, IssuedAt: o.IssuedAt.UTC().Truncate(time.Second), Items: []Item{}, Revoked: o.Revoked}
	ix.ExpiresAt = ix.IssuedAt.Add(o.Life)
	if ix.Revoked == nil {
		ix.Revoked = []Revocation{}
	}
	for _, k := range []struct{ folder, kind string }{{"skills", KindSkill}, {"guard-policies", KindGuardPolicy}} {
		ids, err := os.ReadDir(filepath.Join(dir, k.folder))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			vers, err := os.ReadDir(filepath.Join(dir, k.folder, id.Name()))
			if err != nil {
				return nil, fmt.Errorf("%s/%s must be a folder with one folder for each version: %w", k.folder, id.Name(), err)
			}
			for _, v := range vers {
				if !v.IsDir() {
					return nil, fmt.Errorf("%s/%s/%s: put the files of each version in a folder of its own, for example %s/%s/1.0.0/%s", k.folder, id.Name(), v.Name(), k.folder, id.Name(), v.Name())
				}
				it, err := buildItem(dir, path.Join(k.folder, id.Name(), v.Name()), k.kind, id.Name(), v.Name())
				if err != nil {
					return nil, fmt.Errorf("%s/%s/%s: %w", k.folder, id.Name(), v.Name(), err)
				}
				ix.Items = append(ix.Items, *it)
			}
		}
	}
	if len(ix.Items) == 0 {
		return nil, errors.New("there is no skill and no Guard policy in this folder")
	}
	b, err := json.MarshalIndent(ix, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if _, err := ParseIndex(b); err != nil {
		return nil, err
	}
	return b, nil
}

func buildItem(root, rel, kind, id, version string) (*Item, error) {
	it := &Item{Kind: kind, ID: id, Version: version, Path: rel}
	base := filepath.Join(root, filepath.FromSlash(rel))
	content := map[string][]byte{}
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", d.Name())
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		r, err := filepath.Rel(base, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		it.Files = append(it.Files, File{Path: filepath.ToSlash(r), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))})
		content[filepath.ToSlash(r)] = b
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(it.Files, func(i, j int) bool { return it.Files[i].Path < it.Files[j].Path })
	if err := describe(it, content); err != nil {
		return nil, err
	}
	it.Digest, err = digestOf(content)
	return it, err
}

func digestOf(content map[string][]byte) (string, error) {
	names := make([]string, 0, len(content))
	for n := range content {
		names = append(names, n)
	}
	return skills.Digest(names, func(f string) ([]byte, error) { return content[f], nil })
}

type policyInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Licence     string `json:"licence"`
}

// PolicyFile is the file with the rules of a Guard policy item.
const PolicyFile = "policy.yaml"

// describe fills in what an item says about itself, and refuses content that
// a Kestiro would not accept.
func describe(it *Item, content map[string][]byte) error {
	switch it.Kind {
	case KindSkill:
		m, _, err := skills.Parse(content[skills.FileName])
		if err != nil {
			return err
		}
		if skills.Slug(m.Name) != it.ID {
			return fmt.Errorf("the folder is called %s and the skill %s", it.ID, skills.Slug(m.Name))
		}
		if m.Version != it.Version {
			return fmt.Errorf("the folder says version %s and the skill says %s", it.Version, m.Version)
		}
		it.Name, it.Description, it.Licence, it.Tools, it.MinLevel = m.Name, m.Description, m.Licence, m.Tools, m.MinLevel
	case KindGuardPolicy:
		raw, ok := content[PolicyFile]
		if !ok {
			return fmt.Errorf("there is no %s", PolicyFile)
		}
		if issues := policy.Lint(raw); policy.HasErrors(issues) {
			return fmt.Errorf("the policy has problems: %v", issues[0])
		}
		var info policyInfo
		if err := json.Unmarshal(content["policy.json"], &info); err != nil || info.Name == "" || info.Description == "" {
			return errors.New("policy.json needs a name and a description")
		}
		it.Name, it.Description, it.Licence = info.Name, info.Description, info.Licence
	default:
		return fmt.Errorf("unknown kind %q", it.Kind)
	}
	return nil
}
