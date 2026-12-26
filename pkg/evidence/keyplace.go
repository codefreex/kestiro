// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// The private evidence key is kept in one of two places: in a file in the key
// folder that only this user can read, or in the system keychain. In the
// second case the key file holds one line that names the keychain entry and
// the public key, so checking proof never has to open the keychain, and a
// program that does not know this line refuses instead of making a new key.
const (
	KeyInFile     = "file"
	KeyInKeychain = "keychain"

	keychainMark = "kestiro-keychain-v1"
)

// ErrNoKeychain means this computer has no keychain that can be used now.
var ErrNoKeychain = errors.New("the system keychain is not available")

// Keychain stores a secret under a name. pkg/keys has the system's one.
type Keychain interface {
	Get(name string) (string, error)
	Set(name, secret string) error
	// Delete removes an entry; one that is already gone is not an error.
	Delete(name string) error
}

var (
	keychainMu   sync.RWMutex
	openKeychain func() (Keychain, error)
	newInChain   func() bool
)

// UseKeychain lets this program keep the evidence key in the system keychain.
// open is called only when it is needed; forNewKeys says whether a first key
// goes there (otherwise it goes to the file until the person moves it).
func UseKeychain(open func() (Keychain, error), forNewKeys func() bool) {
	keychainMu.Lock()
	defer keychainMu.Unlock()
	openKeychain, newInChain = open, forNewKeys
}

func keychain() (Keychain, error) {
	keychainMu.RLock()
	open := openKeychain
	keychainMu.RUnlock()
	if open == nil {
		return nil, ErrNoKeychain
	}
	k, err := open()
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrNoKeychain, err)
	}
	return k, nil
}

// storedKey is what the key file says.
type storedKey struct {
	place string
	name  string // keychain entry
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey // only for KeyInFile
}

// readKeyFile returns nil when there is no key yet.
func readKeyFile(dir string) (*storedKey, error) {
	kp := filepath.Join(dir, privateKeyFile)
	b, err := os.ReadFile(kp)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read evidence key: %w", err)
	}
	text := strings.TrimSpace(string(b))
	if f := strings.Fields(text); len(f) > 0 && f[0] == keychainMark {
		if len(f) != 3 {
			return nil, fmt.Errorf("evidence key at %s is damaged", kp)
		}
		pub, err := ParsePublicKey(f[2])
		if err != nil || f[1] != entryName(pub) {
			return nil, fmt.Errorf("evidence key at %s is damaged", kp)
		}
		return &storedKey{place: KeyInKeychain, name: f[1], pub: pub}, nil
	}
	priv, err := parsePrivate(text)
	if err != nil {
		return nil, fmt.Errorf("evidence key at %s is damaged", kp)
	}
	return &storedKey{place: KeyInFile, priv: priv, pub: priv.Public().(ed25519.PublicKey)}, nil
}

func parsePrivate(b64 string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("not an Ed25519 private key")
	}
	priv := ed25519.PrivateKey(raw)
	// The last 32 bytes are the public key; make sure they belong together.
	if !ed25519.NewKeyFromSeed(priv.Seed()).Equal(priv) {
		return nil, errors.New("not an Ed25519 private key")
	}
	return priv, nil
}

func entryName(pub ed25519.PublicKey) string { return "evidence/" + KeyID(pub)[:16] }

// open returns the signer, reading the keychain when the key is there.
func (k *storedKey) open() (*Signer, error) {
	if k.place == KeyInFile {
		return &Signer{Priv: k.priv, Pub: k.pub}, nil
	}
	const help = "To go on with a new key, run: kestiro evidence keys rotate"
	c, err := keychain()
	if err != nil {
		return nil, fmt.Errorf("the key that signs proof is in the system keychain: %w. %s", err, help)
	}
	secret, err := c.Get(k.name)
	if err != nil {
		return nil, fmt.Errorf("the key that signs proof should be in the system keychain, but it could not be read (%v). It does not move with the Kestiro folder to another computer. %s", err, help)
	}
	priv, err := parsePrivate(secret)
	if err != nil || !k.pub.Equal(priv.Public()) {
		return nil, fmt.Errorf("the key in the system keychain is not the one this computer signs proof with. %s", help)
	}
	return &Signer{Priv: priv, Pub: k.pub}, nil
}

// LocalPublicKey is the public half of the key this computer signs with, or
// nil when it has none yet. It never opens the keychain.
func LocalPublicKey(dir string) (ed25519.PublicKey, error) {
	k, err := readKeyFile(dir)
	if err != nil || k == nil {
		return nil, err
	}
	return k.pub, nil
}

// KeyPlace says where the private key is: KeyInFile, KeyInKeychain, or "" when
// there is none yet.
func KeyPlace(dir string) (string, error) {
	k, err := readKeyFile(dir)
	if err != nil || k == nil {
		return "", err
	}
	return k.place, nil
}

// saveSigner writes the key to place and returns where it went: when there
// is no usable keychain it goes to the file.
func saveSigner(dir string, s *Signer, place string) (string, error) {
	if place == KeyInKeychain {
		c, err := keychain()
		if err == nil {
			if err = putInKeychain(c, s); err != nil {
				return "", err
			}
			line := strings.Join([]string{keychainMark, entryName(s.Pub), base64.StdEncoding.EncodeToString(s.Pub)}, " ")
			return KeyInKeychain, writeKeyFiles(dir, line, s.Pub)
		}
		if !errors.Is(err, ErrNoKeychain) {
			return "", err
		}
	}
	return KeyInFile, writeKeyFiles(dir, base64.StdEncoding.EncodeToString(s.Priv), s.Pub)
}

// putInKeychain stores the key and reads it back: a keychain that says yes
// and keeps nothing must not cost the only copy.
func putInKeychain(c Keychain, s *Signer) error {
	secret := base64.StdEncoding.EncodeToString(s.Priv)
	if err := c.Set(entryName(s.Pub), secret); err != nil {
		return fmt.Errorf("store the evidence key in the system keychain: %w", err)
	}
	if got, err := c.Get(entryName(s.Pub)); err != nil || got != secret {
		return fmt.Errorf("the system keychain did not keep the evidence key (%v), so nothing was changed", err)
	}
	return nil
}

func writeKeyFiles(dir, private string, pub ed25519.PublicKey) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []struct{ name, body string }{{privateKeyFile, private}, {publicKeyFile, base64.StdEncoding.EncodeToString(pub)}} {
		tmp := filepath.Join(dir, f.name+".new")
		if err := os.WriteFile(tmp, []byte(f.body), 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(dir, f.name)); err != nil {
			return err
		}
	}
	return nil
}

// dropFromKeychain removes an entry that is not used any more.
func dropFromKeychain(name string) error {
	c, err := keychain()
	if err != nil {
		return err
	}
	return c.Delete(name)
}

// MoveKey moves the private key to place (KeyInFile or KeyInKeychain). The key
// itself does not change, so all proof stays valid. moved is false when it was
// there already.
func MoveKey(dir, place string) (moved bool, err error) {
	if place != KeyInFile && place != KeyInKeychain {
		return false, fmt.Errorf("the place must be %s or %s, not %q", KeyInKeychain, KeyInFile, place)
	}
	k, err := readKeyFile(dir)
	if err != nil {
		return false, err
	}
	if k == nil {
		s, err := NewSigner()
		if err != nil {
			return false, err
		}
		if place == KeyInKeychain {
			if _, err := keychain(); err != nil {
				return false, err
			}
		}
		_, err = saveSigner(dir, s, place)
		return err == nil, err
	}
	if k.place == place {
		return false, nil
	}
	s, err := k.open()
	if err != nil {
		return false, err
	}
	if place == KeyInKeychain {
		if _, err := keychain(); err != nil { // a move never falls back
			return false, err
		}
	}
	if _, err := saveSigner(dir, s, place); err != nil {
		return false, err
	}
	if place == KeyInFile {
		if err := dropFromKeychain(k.name); err != nil {
			return true, fmt.Errorf("the key is in the file now, but its copy could not be removed from the system keychain: %w", err)
		}
	}
	return true, nil
}
