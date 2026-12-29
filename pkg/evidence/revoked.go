// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/codefreex/kestiro/pkg/core"
)

// KeyListFormat marks a published key list
// (/.well-known/kestiro-evidence-keys.json).
const KeyListFormat = "kestiro-evidence-keys-v1"

// Key states in a published list.
const (
	KeyActive  = "active"
	KeyRetired = "retired" // no longer signs; what it signed stays valid
	KeyRevoked = "revoked" // nothing it signed can be trusted
)

// PublishedKey is one key of a list.
type PublishedKey struct {
	KeyID     string     `json:"key_id"`
	Algorithm string     `json:"algorithm"`
	PublicKey string     `json:"public_key"`
	Use       string     `json:"use"` // evidence, release, licence, benchmark
	Status    string     `json:"status"`
	Since     *time.Time `json:"since,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

// KeyList is a published key list. Anyone can put one on their own site.
type KeyList struct {
	Format  string         `json:"format"`
	Owner   string         `json:"owner"`
	Updated time.Time      `json:"updated"`
	Keys    []PublishedKey `json:"keys"`
}

// Publish describes a key for a list.
func Publish(pub ed25519.PublicKey, use, status string) PublishedKey {
	return PublishedKey{KeyID: KeyID(pub), Algorithm: "ed25519", PublicKey: base64.StdEncoding.EncodeToString(pub), Use: use, Status: status}
}

var keyIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseKeyList reads and checks a list: every key id must be the digest of
// its key, so a list cannot revoke or name a key by mistake.
func ParseKeyList(b []byte) (*KeyList, error) {
	var l KeyList
	if err := json.Unmarshal(b, &l); err != nil || l.Format != KeyListFormat {
		return nil, errors.New("this is not a Kestiro key list")
	}
	for i, k := range l.Keys {
		pub, err := ParsePublicKey(k.PublicKey)
		if err != nil || k.Algorithm != "ed25519" {
			return nil, fmt.Errorf("key %d of the list is not an Ed25519 key", i+1)
		}
		if KeyID(pub) != k.KeyID {
			return nil, fmt.Errorf("key %d of the list has the wrong id", i+1)
		}
		switch k.Status {
		case KeyActive, KeyRetired, KeyRevoked:
		default:
			return nil, fmt.Errorf("key %d of the list has an unknown status %q", i+1, k.Status)
		}
	}
	return &l, nil
}

// Revocation says that nothing signed by a key can be trusted any more.
type Revocation struct {
	KeyID     string    `json:"key_id"`
	RevokedAt time.Time `json:"revoked_at"`
	Reason    string    `json:"reason"`
	// PublicKey is known for a key of this computer, so the revocation can
	// be published (OwnKeyList).
	PublicKey string `json:"public_key,omitempty"`
}

// builtIn are Kestiro's own revoked keys. Add one here (docs/runbooks,
// key rotation) when a published Kestiro key is compromised.
var builtIn []Revocation

var (
	revMu  sync.RWMutex
	revGet func() []string
)

// UseRevocations makes every Verify in this program also honour the
// revocations saved in the key folders dirs returns.
func UseRevocations(dirs func() []string) {
	revMu.Lock()
	defer revMu.Unlock()
	revGet = dirs
}

const revokedFile = "revoked.json"

// Revocations reads the revocations saved in a key folder.
func Revocations(dir string) ([]Revocation, error) {
	b, err := core.ReadFile(filepath.Join(dir, revokedFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Revocation
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", filepath.Join(dir, revokedFile), err)
	}
	return out, nil
}

// Revoke records revocations in a key folder. A revocation is never taken
// back: make a new key instead.
func Revoke(dir string, add ...Revocation) error {
	have, err := Revocations(dir)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, r := range have {
		known[r.KeyID] = true
	}
	for _, r := range add {
		if !keyIDRE.MatchString(r.KeyID) {
			return fmt.Errorf("%q is not a key id (64 characters, 0-9 and a-f)", r.KeyID)
		}
		if !known[r.KeyID] {
			have, known[r.KeyID] = append(have, r), true
		}
	}
	sort.Slice(have, func(i, j int) bool { return have[i].KeyID < have[j].KeyID })
	b, err := json.MarshalIndent(have, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, revokedFile+".new")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return core.ReplaceFile(tmp, filepath.Join(dir, revokedFile))
}

// retiredPrefix marks this computer's own earlier keys in the trusted folder;
// keys of other people have no prefix.
const retiredPrefix = "retired-"

// ownKeys returns the public keys this computer signs or signed with: the
// current one first (when there is one), then the retired ones.
func ownKeys(dir string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	if pub, err := LocalPublicKey(dir); err != nil {
		return nil, err
	} else if pub != nil {
		out = append(out, pub)
	}
	files, err := filepath.Glob(filepath.Join(dir, "trusted", retiredPrefix+"*.pub"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		k, err := ParsePublicKey(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s is damaged: %w", f, err)
		}
		out = append(out, k)
	}
	return out, nil
}

// OwnKeyList is the list to publish: the key this computer signs with, its
// retired keys, and its revoked keys, so that whoever imports the list also
// learns which proofs not to trust any more.
func OwnKeyList(dir, owner string, now time.Time) (*KeyList, error) {
	if pub, err := LocalPublicKey(dir); err != nil {
		return nil, err
	} else if pub == nil {
		if _, err := LoadOrCreateSigner(dir); err != nil {
			return nil, err
		}
	}
	l := &KeyList{Format: KeyListFormat, Owner: owner, Updated: now.UTC().Truncate(time.Second), Keys: []PublishedKey{}}
	revoked, err := Revocations(dir)
	if err != nil {
		return nil, err
	}
	bad := map[string]bool{}
	for _, r := range revoked {
		bad[r.KeyID] = true
	}
	own, err := ownKeys(dir)
	if err != nil {
		return nil, err
	}
	for i, k := range own {
		status := KeyRetired
		if i == 0 {
			status = KeyActive
		}
		if !bad[KeyID(k)] {
			l.Keys = append(l.Keys, Publish(k, "evidence", status))
		}
	}
	for _, r := range revoked {
		pub, err := ParsePublicKey(r.PublicKey)
		if err != nil {
			continue // someone else's key: that is theirs to publish
		}
		k, at := Publish(pub, "evidence", KeyRevoked), r.RevokedAt
		k.RevokedAt, k.Reason = &at, r.Reason
		l.Keys = append(l.Keys, k)
	}
	return l, nil
}

// ErrSigningKey is returned by RevokeKey for the key this computer signs with.
var ErrSigningKey = errors.New("this is the key this computer signs with")

// RevokeKey revokes one key by its id. The current signing key is refused:
// Rotate replaces and revokes it in one step, so nothing is ever signed with
// a revoked key.
func RevokeKey(dir, keyID, reason string, now time.Time) error {
	own, err := ownKeys(dir)
	if err != nil {
		return err
	}
	r := Revocation{KeyID: keyID, RevokedAt: now.UTC(), Reason: reason}
	_, err = os.Stat(filepath.Join(dir, privateKeyFile))
	signing := err == nil
	for i, k := range own {
		if KeyID(k) != keyID {
			continue
		}
		if signing && i == 0 {
			return ErrSigningKey
		}
		r.PublicKey = base64.StdEncoding.EncodeToString(k)
	}
	return Revoke(dir, r)
}

// Rotate replaces the signing key in dir with a new one. The old public key
// is kept in the trusted folder, so proofs it signed stay valid, unless it
// was compromised: then it is revoked. The old private half is deleted in both
// cases. The new key is kept where the old one was; when that was a keychain
// that cannot be used now, it goes to the file (KeyPlace tells).
//
// The old private key is not needed, so a computer that lost it can go on;
// old.Priv is empty then.
func Rotate(dir string, compromised bool, reason string, now time.Time) (old, fresh *Signer, err error) {
	was, err := readKeyFile(dir)
	if err != nil {
		return nil, nil, err
	}
	if was == nil { // nothing to replace yet: make the first key, then rotate it
		if _, err := LoadOrCreateSigner(dir); err != nil {
			return nil, nil, err
		}
		if was, err = readKeyFile(dir); err != nil {
			return nil, nil, err
		}
	}
	old = &Signer{Pub: was.pub}
	if s, err := was.open(); err == nil {
		old = s
	}
	fresh, err = NewSigner()
	if err != nil {
		return nil, nil, err
	}
	if compromised {
		if err := Revoke(dir, Revocation{KeyID: old.KeyID(), RevokedAt: now.UTC(), Reason: reason, PublicKey: base64.StdEncoding.EncodeToString(old.Pub)}); err != nil {
			return nil, nil, err
		}
	} else {
		trusted := filepath.Join(dir, "trusted")
		if err := os.MkdirAll(trusted, 0o700); err != nil {
			return nil, nil, err
		}
		name := retiredPrefix + old.KeyID()[:16] + ".pub"
		if err := os.WriteFile(filepath.Join(trusted, name), []byte(base64.StdEncoding.EncodeToString(old.Pub)+"\n"), 0o600); err != nil {
			return nil, nil, err
		}
	}
	if _, err := saveSigner(dir, fresh, was.place); err != nil {
		return nil, nil, err
	}
	if was.place == KeyInKeychain {
		if err := dropFromKeychain(was.name); err != nil && !errors.Is(err, ErrNoKeychain) {
			return nil, nil, fmt.Errorf("the new key is in use, but the old one could not be removed from the system keychain: %w", err)
		}
	}
	return old, fresh, nil
}

// revokedReason answers for one key id.
func revokedReason(keyID string) (Revocation, bool) {
	revMu.RLock()
	get := revGet
	revMu.RUnlock()
	var dirs []string
	if get != nil {
		dirs = get()
	}
	for _, r := range builtIn {
		if r.KeyID == keyID {
			return r, true
		}
	}
	for _, d := range dirs {
		list, err := Revocations(d)
		if err != nil {
			// A damaged list must not turn a revoked key back on.
			return Revocation{KeyID: keyID, Reason: "the list of revoked keys cannot be read: " + err.Error()}, true
		}
		for _, r := range list {
			if r.KeyID == keyID {
				return r, true
			}
		}
	}
	return Revocation{}, false
}

// ErrOwnKey is returned by Trust for a list that revokes a key of this computer.
var ErrOwnKey = errors.New("the list revokes your own key, so nothing was changed. If your key was copied, run: kestiro evidence keys rotate --compromised")

// Trust adds the active and retired evidence keys of a list to the trusted
// keys in dir, and records its revoked keys. A list that revokes one of this
// computer's own keys is refused as a whole: only its owner may do that.
func Trust(dir string, l *KeyList) error {
	own, err := ownKeys(dir)
	if err != nil {
		return err
	}
	for _, k := range l.Keys {
		for _, o := range own {
			if k.Status == KeyRevoked && k.KeyID == KeyID(o) {
				return ErrOwnKey
			}
		}
	}
	trusted := filepath.Join(dir, "trusted")
	if err := os.MkdirAll(trusted, 0o700); err != nil {
		return err
	}
	for _, k := range l.Keys {
		p := filepath.Join(trusted, k.KeyID[:16]+".pub")
		if k.Status == KeyRevoked {
			at := l.Updated
			if k.RevokedAt != nil {
				at = *k.RevokedAt
			}
			if err := Revoke(dir, Revocation{KeyID: k.KeyID, RevokedAt: at, Reason: oneLine(k.Reason)}); err != nil {
				return err
			}
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			continue
		}
		if k.Use != "evidence" {
			continue
		}
		if err := os.WriteFile(p, []byte(k.PublicKey+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// oneLine keeps text from someone else's list from moving the cursor or
// filling the screen.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return strings.TrimSpace(s)
}
