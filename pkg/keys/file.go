// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/codefreex/kestiro/pkg/core"
)

// FileName is the encrypted key file inside the Kestiro home folder.
const FileName = "keys.enc"

// MinPassphrase is the shortest passphrase accepted for the key file.
const MinPassphrase = 12

const (
	fileFormat = "kestiro-keys/1"
	kdfName    = "pbkdf2-sha256"
	// kdfIterations follows current OWASP guidance for PBKDF2-HMAC-SHA256.
	kdfIterations = 600_000
	// maxIterations bounds the work a tampered file can demand before the
	// passphrase is even checked.
	maxIterations = 10_000_000
	saltLen       = 16
)

// fileEnvelope is the on-disk format. Only ciphertext is stored.
type fileEnvelope struct {
	Format     string `json:"format"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Data       []byte `json:"data"`
}

// fileBackend keeps every key in one AES-256-GCM encrypted file.
type fileBackend struct {
	path string
	pass string
	mu   sync.Mutex
	// salt and key cache the derivation for this process. Every write uses a
	// fresh random nonce, so reusing the salt is safe.
	salt []byte
	iter int
	key  []byte
}

// keyFor derives (or reuses) the file key for salt.
func (f *fileBackend) keyFor(salt []byte, iter int) ([]byte, error) {
	if f.key != nil && f.iter == iter && string(f.salt) == string(salt) {
		return f.key, nil
	}
	k, err := deriveKey(f.pass, salt, iter)
	if err != nil {
		return nil, err
	}
	f.salt, f.iter, f.key = append([]byte(nil), salt...), iter, k
	return k, nil
}

func newFileBackend(path, pass string) (*fileBackend, error) {
	if pass == "" {
		return nil, core.Refused("the encrypted key file needs a passphrase: set %s (at least %d characters)", PassphraseEnv, MinPassphrase)
	}
	if len(pass) < MinPassphrase {
		return nil, core.Refused("%s is too short: use at least %d characters", PassphraseEnv, MinPassphrase)
	}
	fb := &fileBackend{path: path, pass: pass}
	// Unlock once now so a wrong passphrase is reported early.
	if _, err := fb.load(); err != nil {
		return nil, err
	}
	return fb, nil
}

func (f *fileBackend) Name() string { return "encrypted key file" }

func (f *fileBackend) Get(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return "", err
	}
	v, ok := m[name]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (f *fileBackend) Set(name, secret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return err
	}
	m[name] = secret
	return f.save(m)
}

func (f *fileBackend) Delete(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return err
	}
	if _, ok := m[name]; !ok {
		return ErrNotFound
	}
	delete(m, name)
	return f.save(m)
}

// Names lists stored entry names (not values).
func (f *fileBackend) Names() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func deriveKey(pass string, salt []byte, iter int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, pass, salt, iter, 32)
}

func (f *fileBackend) load() (map[string]string, error) {
	b, err := core.ReadFile(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	var env fileEnvelope
	if err := json.Unmarshal(b, &env); err != nil || env.Format != fileFormat {
		return nil, fmt.Errorf("key file %s is damaged or not a Kestiro key file", f.path)
	}
	if env.KDF != kdfName || env.Iterations < 100_000 || env.Iterations > maxIterations || len(env.Salt) < saltLen || len(env.Salt) > 64 {
		return nil, fmt.Errorf("key file %s uses settings this version does not accept", f.path)
	}
	key, err := f.keyFor(env.Salt, env.Iterations)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	// cipher.AEAD.Open panics on a nonce of the wrong length.
	if len(env.Nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("key file %s is damaged or not a Kestiro key file", f.path)
	}
	plain, err := gcm.Open(nil, env.Nonce, env.Data, []byte(fileFormat))
	if err != nil {
		return nil, core.Refused("could not unlock the key file: the passphrase in %s does not match the one used to create %s", PassphraseEnv, f.path)
	}
	defer clear(plain)
	m := map[string]string{}
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, fmt.Errorf("key file %s is damaged", f.path)
	}
	return m, nil
}

func (f *fileBackend) save(m map[string]string) error {
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	defer clear(plain)
	salt, iter := f.salt, f.iter
	if salt == nil || iter < kdfIterations {
		salt, iter = make([]byte, saltLen), kdfIterations
		if _, err := rand.Read(salt); err != nil {
			return err
		}
	}
	key, err := f.keyFor(salt, iter)
	if err != nil {
		return fmt.Errorf("derive key: %w", err)
	}
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	env := fileEnvelope{
		Format: fileFormat, KDF: kdfName, Iterations: iter,
		Salt: salt, Nonce: nonce, Data: gcm.Seal(nil, nonce, plain, []byte(fileFormat)),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(f.path, out)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cipher: %w", err)
	}
	return cipher.NewGCM(blk)
}

func atomicWrite(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".keys-*.tmp")
	if err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return fmt.Errorf("write key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("write key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	if err := core.ReplaceFile(name, path); err != nil {
		return fmt.Errorf("replace key file: %w", err)
	}
	_ = os.Chmod(path, 0o600)
	return nil
}
