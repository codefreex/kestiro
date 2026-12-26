// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package keys stores model provider keys (INT-002). Keys go to the OS
// keychain (Windows Credential Manager, macOS Keychain, Secret Service on
// Linux). Where no keychain exists (headless servers, CI), keys go to a file
// encrypted with a passphrase taken from KESTIRO_KEY_PASSPHRASE. Without
// either, Kestiro refuses to store a key: keys are never written in plain text.
//
// Keys can also be supplied read-only through the provider's usual
// environment variable (ANTHROPIC_API_KEY and so on); those are never stored.
package keys

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/codefreex/kestiro/pkg/core"
)

// Service is the keychain service name.
const Service = "kestiro"

// PassphraseEnv names the variable that unlocks the encrypted key file.
const PassphraseEnv = "KESTIRO_KEY_PASSPHRASE"

// ErrNotFound means no key is stored for that name.
var ErrNotFound = errors.New("no key stored")

// Backend names.
const (
	BackendKeychain = "keychain"
	BackendFile     = "file"
	BackendAuto     = "auto"
)

// Backend stores secrets by name.
type Backend interface {
	// Name is a user-facing description, e.g. "system keychain".
	Name() string
	Get(name string) (string, error)
	Set(name, secret string) error
	Delete(name string) error
}

// Options configure Open.
type Options struct {
	// Home is the Kestiro home folder (for the encrypted file).
	Home string
	// Mode is auto (default), keychain or file.
	Mode string
	// Getenv reads environment variables (os.Getenv when nil).
	Getenv func(string) string
}

// Store resolves keys from the environment or a backend.
type Store struct {
	backend Backend
	getenv  func(string) string
	// unavailable explains why no backend could be opened (reads still work from env).
	unavailable error
}

// Open picks a backend. It never fails for reads: if nothing can store keys,
// the Store still reads environment variables and explains the problem when
// asked to store.
func Open(ctx context.Context, o Options) (*Store, error) {
	getenv := o.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	s := &Store{getenv: getenv}
	mode := o.Mode
	if mode == "" {
		mode = BackendAuto
	}
	filePath := filepath.Join(o.Home, FileName)
	pass := getenv(PassphraseEnv)

	switch mode {
	case BackendKeychain:
		if err := KeychainAvailable(); err != nil {
			s.unavailable = keychainError(err)
			return s, nil
		}
		s.backend = keychain{}
	case BackendFile:
		fb, err := newFileBackend(filePath, pass)
		if err != nil {
			s.unavailable = err
			return s, nil
		}
		s.backend = fb
	case BackendAuto:
		// An existing encrypted file with its passphrase wins, so a headless
		// setup keeps working if a keychain appears later.
		if _, statErr := os.Stat(filePath); statErr == nil && pass != "" {
			fb, err := newFileBackend(filePath, pass)
			if err != nil {
				s.unavailable = err
				return s, nil
			}
			s.backend = fb
			return s, nil
		}
		kerr := KeychainAvailable()
		if kerr == nil {
			s.backend = keychain{}
			return s, nil
		}
		if pass != "" {
			fb, err := newFileBackend(filePath, pass)
			if err != nil {
				s.unavailable = err
				return s, nil
			}
			s.backend = fb
			return s, nil
		}
		s.unavailable = noStorageError(kerr)
	default:
		return nil, core.Usage("keys.backend must be auto, keychain or file, not %q", mode)
	}
	return s, nil
}

func keychainError(err error) error {
	return core.Refused("the system keychain is not available (%v). Set keys.backend to file and %s to keep keys in an encrypted file", err, PassphraseEnv)
}

func noStorageError(kerr error) error {
	return core.Refused("no safe place to store keys: the system keychain is not available (%v) and %s is not set. "+
		"Kestiro never writes keys in plain text. Either set %s to a passphrase of at least %d characters to use an encrypted key file, "+
		"or provide the key through the provider's environment variable for this session", kerr, PassphraseEnv, PassphraseEnv, MinPassphrase)
}

// Backend returns the active backend name, or "" if none.
func (s *Store) Backend() string {
	if s.backend == nil {
		return ""
	}
	return s.backend.Name()
}

// Unavailable explains why keys cannot be stored, or nil.
func (s *Store) Unavailable() error { return s.unavailable }

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_\-]{0,63}$`)

func account(provider string) string { return "model/" + provider }

// Set stores the key for a provider.
func (s *Store) Set(provider, secret string) error {
	if !nameRe.MatchString(provider) {
		return core.Usage("provider name %q may use only lowercase letters, digits, - and _", provider)
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return core.Usage("the key is empty")
	}
	if strings.ContainsAny(secret, "\r\n\t ") {
		return core.Usage("the key contains spaces or line breaks; paste only the key")
	}
	if len(secret) > 4096 {
		return core.Usage("the key is too long")
	}
	if s.backend == nil {
		return s.unavailable
	}
	if err := s.backend.Set(account(provider), secret); err != nil {
		return fmt.Errorf("store key in %s: %w", s.backend.Name(), err)
	}
	return nil
}

// Delete removes the stored key. Missing keys are not an error.
func (s *Store) Delete(provider string) error {
	if s.backend == nil {
		return s.unavailable
	}
	err := s.backend.Delete(account(provider))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("remove key from %s: %w", s.backend.Name(), err)
	}
	return nil
}

// Lookup returns the key for provider and where it came from. Environment
// variables (envNames, checked in order) win over the stored key, so CI can
// inject keys without storing them.
func (s *Store) Lookup(provider string, envNames ...string) (secret, source string, err error) {
	for _, e := range envNames {
		if e == "" {
			continue
		}
		if v := strings.TrimSpace(s.getenv(e)); v != "" {
			return v, "environment variable " + e, nil
		}
	}
	if s.backend == nil {
		return "", "", ErrNotFound
	}
	v, err := s.backend.Get(account(provider))
	if err != nil {
		return "", "", err
	}
	return v, s.backend.Name(), nil
}

// keychain uses the OS keychain through go-keyring.
type keychain struct{}

func (keychain) Name() string { return "system keychain" }

func (keychain) Get(name string) (string, error) {
	v, err := keyring.Get(Service, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return v, err
}

func (keychain) Set(name, secret string) error { return keyring.Set(Service, name, secret) }

func (keychain) Delete(name string) error {
	err := keyring.Delete(Service, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// keyringGet and probeTimeout are replaceable in tests.
var (
	keyringGet   = keyring.Get
	probeTimeout = 5 * time.Second
)

// KeychainAvailable checks the OS keychain by reading an entry that does not
// exist. "Not found" means the keychain answered. The check gives up after a
// few seconds: on a headless Linux machine with a locked Secret Service the
// read waits for an unlock prompt nobody can answer, and Kestiro must fall
// back to the encrypted file (or explain) instead of hanging.
func KeychainAvailable() error {
	done := make(chan error, 1)
	go func() {
		_, err := keyringGet(Service, "kestiro-availability-check")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || errors.Is(err, keyring.ErrNotFound) {
			return nil
		}
		return err
	case <-time.After(probeTimeout):
		return fmt.Errorf("the keychain did not answer within %s (it may be locked and waiting for a password prompt)", probeTimeout)
	}
}

// SystemKeychain opens the OS keychain itself, for secrets that are not model
// keys and have their own fallback. It fails when there is none to use.
func SystemKeychain() (Backend, error) {
	if err := KeychainAvailable(); err != nil {
		return nil, err
	}
	return keychain{}, nil
}
