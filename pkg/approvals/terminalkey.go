// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Terminal keys: the device confirmation for people who work in a terminal
// or on a server without a browser. The key is on disk, but only opens
// with a passphrase the person types; it is never a flag, an environment
// variable or a setting, so a program running as the same person cannot
// use it.

// MinPassphrase is the fewest characters a passphrase has.
const MinPassphrase = 10

// PassphraseRounds is how much work one guess takes. Tests lower it.
var PassphraseRounds = 600_000

// ErrPassphrase means the passphrase does not open the key.
var ErrPassphrase = errors.New("that passphrase does not match")

// ErrNoTerminalKey means no terminal key was set up on this computer.
var ErrNoTerminalKey = errors.New("no passphrase is set up on this computer")

type terminalKeyFile struct {
	Version int    `json:"version"`
	KeyID   string `json:"key_id"`
	Public  []byte `json:"public_key"`
	Rounds  int    `json:"rounds"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Sealed  []byte `json:"sealed_key"`
}

// TerminalKeyPath is where the sealed key of this computer is kept.
func TerminalKeyPath(home string) string { return filepath.Join(home, "keys", "confirm-device.json") }

func passphraseSeal(pass string, salt []byte, rounds int) (cipher.AEAD, error) {
	k, err := pbkdf2.Key(sha256.New, pass, salt, rounds, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// NewTerminalKey makes a key that only pass opens. Save writes it.
func NewTerminalKey(pass string) (ed25519.PublicKey, func(home string) error, error) {
	if len([]rune(strings.TrimSpace(pass))) < MinPassphrase {
		return nil, nil, fmt.Errorf("choose a passphrase of at least %d characters", MinPassphrase)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("make a key: %w", err)
	}
	f := terminalKeyFile{Version: 1, KeyID: DeviceKeyID(pub), Public: pub, Rounds: PassphraseRounds, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	_, _ = rand.Read(f.Salt)
	_, _ = rand.Read(f.Nonce)
	seal, err := passphraseSeal(pass, f.Salt, f.Rounds)
	if err != nil {
		return nil, nil, fmt.Errorf("seal the key: %w", err)
	}
	f.Sealed = seal.Seal(nil, f.Nonce, priv.Seed(), pub)
	return pub, func(home string) error {
		b, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			return err
		}
		p := TerminalKeyPath(home)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return fmt.Errorf("save the key: %w", err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return fmt.Errorf("save the key: %w", err)
		}
		return nil
	}, nil
}

func readTerminalKey(home string) (*terminalKeyFile, error) {
	b, err := os.ReadFile(TerminalKeyPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoTerminalKey
	}
	if err != nil {
		return nil, fmt.Errorf("read the key: %w", err)
	}
	var f terminalKeyFile
	if err := json.Unmarshal(b, &f); err != nil || len(f.Public) != ed25519.PublicKeySize || f.Rounds < 1 || len(f.Nonce) != 12 {
		return nil, errors.New("the key file " + TerminalKeyPath(home) + " is damaged")
	}
	return &f, nil
}

// TerminalKeyID is the device id of this computer's terminal key.
func TerminalKeyID(home string) (string, error) {
	f, err := readTerminalKey(home)
	if err != nil {
		return "", err
	}
	return f.KeyID, nil
}

// ConfirmWithPassphrase signs the approval of r with the terminal key.
func ConfirmWithPassphrase(home, pass string, r Record) (*Presence, error) {
	f, err := readTerminalKey(home)
	if err != nil {
		return nil, err
	}
	seal, err := passphraseSeal(pass, f.Salt, f.Rounds)
	if err != nil {
		return nil, fmt.Errorf("open the key: %w", err)
	}
	seed, err := seal.Open(nil, f.Nonce, f.Sealed, f.Public)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrPassphrase
	}
	return &Presence{KeyID: f.KeyID, Signature: ed25519.Sign(ed25519.NewKeyFromSeed(seed), PresenceMessage(r, true))}, nil
}
