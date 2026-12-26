// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package keys

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/codefreex/kestiro/pkg/core"
)

const secret = "sk-ant-api03-TESTONLYxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// assertNoPlainText walks dir and fails if any file contains needle.
func assertNoPlainText(t *testing.T, dir, needle string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), needle) {
			t.Errorf("key written in plain text to %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestREQ_INT002_KeysNeverWrittenInPlainText stores a key through every
// backend and checks no file under the Kestiro home holds it in clear.
func TestREQ_INT002_KeysNeverWrittenInPlainText(t *testing.T) {
	cases := []struct {
		name        string
		keychainErr error
		mode        string
		env         map[string]string
		wantBackend string
	}{
		{"keychain", nil, BackendAuto, nil, "system keychain"},
		{"no keychain, passphrase set", errors.New("no secret service on this host"), BackendAuto, map[string]string{PassphraseEnv: "correct horse battery staple"}, "encrypted key file"},
		{"file chosen explicitly", nil, BackendFile, map[string]string{PassphraseEnv: "correct horse battery staple"}, "encrypted key file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.keychainErr != nil {
				keyring.MockInitWithError(c.keychainErr)
			} else {
				keyring.MockInit()
			}
			home := t.TempDir()
			s, err := Open(context.Background(), Options{Home: home, Mode: c.mode, Getenv: env(c.env)})
			if err != nil {
				t.Fatal(err)
			}
			if s.Backend() != c.wantBackend {
				t.Fatalf("backend = %q, want %q", s.Backend(), c.wantBackend)
			}
			if err := s.Set("anthropic", secret); err != nil {
				t.Fatalf("Set: %v", err)
			}
			got, src, err := s.Lookup("anthropic")
			if err != nil || got != secret || src != c.wantBackend {
				t.Fatalf("Lookup = %q, %q, %v", got, src, err)
			}
			assertNoPlainText(t, home, secret)
			assertNoPlainText(t, home, "TESTONLY")
			if c.wantBackend == "encrypted key file" {
				st, err := os.Stat(filepath.Join(home, FileName))
				if err != nil {
					t.Fatal(err)
				}
				if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
					t.Errorf("key file mode = %v, want 0600", st.Mode().Perm())
				}
				// A second process with the same passphrase reads it back.
				s2, err := Open(context.Background(), Options{Home: home, Mode: c.mode, Getenv: env(c.env)})
				if err != nil {
					t.Fatal(err)
				}
				if v, _, err := s2.Lookup("anthropic"); err != nil || v != secret {
					t.Fatalf("reopen: %q %v", v, err)
				}
			}
			if err := s.Delete("anthropic"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.Lookup("anthropic"); !errors.Is(err, ErrNotFound) {
				t.Errorf("after delete: %v", err)
			}
		})
	}
}

// TestREQ_INT002_HeadlessWithoutPassphraseRefuses checks that Kestiro refuses
// to store a key when there is neither a keychain nor a passphrase.
func TestREQ_INT002_HeadlessWithoutPassphraseRefuses(t *testing.T) {
	keyring.MockInitWithError(errors.New("no secret service on this host"))
	home := t.TempDir()
	s, err := Open(context.Background(), Options{Home: home, Getenv: env(nil)})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Set("openai", secret)
	if core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("err = %v (code %d), want refusal", err, core.CodeOf(err))
	}
	for _, want := range []string{PassphraseEnv, "never writes keys in plain text"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message %q lacks %q", err.Error(), want)
		}
	}
	entries, _ := os.ReadDir(home)
	if len(entries) != 0 {
		t.Errorf("files were written: %v", entries)
	}
	// Environment variables still work for this session, without storing.
	s, _ = Open(context.Background(), Options{Home: home, Getenv: env(map[string]string{"OPENAI_API_KEY": secret})})
	if v, src, err := s.Lookup("openai", "OPENAI_API_KEY"); err != nil || v != secret || src != "environment variable OPENAI_API_KEY" {
		t.Fatalf("env lookup = %q %q %v", v, src, err)
	}
}

func TestFilePassphraseRules(t *testing.T) {
	keyring.MockInitWithError(errors.New("no keychain"))
	home := t.TempDir()
	_, err := Open(context.Background(), Options{Home: home, Mode: BackendFile, Getenv: env(map[string]string{PassphraseEnv: "short"})})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := Open(context.Background(), Options{Home: home, Mode: BackendFile, Getenv: env(map[string]string{PassphraseEnv: "short"})})
	if err := s.Set("x", "abc"); core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "too short") {
		t.Errorf("short passphrase: %v", err)
	}

	good := env(map[string]string{PassphraseEnv: "a long enough passphrase"})
	s, _ = Open(context.Background(), Options{Home: home, Mode: BackendFile, Getenv: good})
	if err := s.Set("mistral", "abcDEF123456"); err != nil {
		t.Fatal(err)
	}
	wrong := env(map[string]string{PassphraseEnv: "not the same passphrase"})
	s, _ = Open(context.Background(), Options{Home: home, Mode: BackendFile, Getenv: wrong})
	if s.Backend() != "" || !strings.Contains(s.Unavailable().Error(), "does not match") {
		t.Errorf("wrong passphrase: backend=%q err=%v", s.Backend(), s.Unavailable())
	}
	// Tampering is detected.
	p := filepath.Join(home, FileName)
	b, _ := os.ReadFile(p)
	b[len(b)-10] ^= 1
	os.WriteFile(p, b, 0o600)
	s, _ = Open(context.Background(), Options{Home: home, Mode: BackendFile, Getenv: good})
	if s.Backend() != "" {
		t.Error("a tampered key file was accepted")
	}
}

func TestSetValidatesInput(t *testing.T) {
	keyring.MockInit()
	s, _ := Open(context.Background(), Options{Home: t.TempDir(), Getenv: env(nil)})
	cases := []struct{ provider, key string }{
		{"Anthropic!", "abc"},
		{"openai", ""},
		{"openai", "two words"},
		{"openai", strings.Repeat("a", 5000)},
	}
	for _, c := range cases {
		if err := s.Set(c.provider, c.key); core.CodeOf(err) != core.ExitUsage {
			t.Errorf("Set(%q, %d chars) = %v, want usage error", c.provider, len(c.key), err)
		}
	}
}

func TestEnvWinsOverStoredKey(t *testing.T) {
	keyring.MockInit()
	s, _ := Open(context.Background(), Options{Home: t.TempDir(), Getenv: env(map[string]string{"MISTRAL_API_KEY": "from-env"})})
	if err := s.Set("mistral", "stored-key"); err != nil {
		t.Fatal(err)
	}
	if v, src, _ := s.Lookup("mistral", "MISTRAL_API_KEY"); v != "from-env" || !strings.HasPrefix(src, "environment") {
		t.Errorf("got %q from %q", v, src)
	}
	if v, src, _ := s.Lookup("mistral"); v != "stored-key" || src != "system keychain" {
		t.Errorf("got %q from %q", v, src)
	}
}

// TestDamagedKeyFileIsRefusedNotPanic: a key file with a wrong-length nonce
// used to panic inside cipher.AEAD.Open; a huge iteration count could stall
// the process. Both must be clear errors.
func TestDamagedKeyFileIsRefusedNotPanic(t *testing.T) {
	const pass = "correct horse battery staple"
	cases := []struct {
		name   string
		mutate func(e *fileEnvelope)
	}{
		{"short nonce", func(e *fileEnvelope) { e.Nonce = e.Nonce[:4] }},
		{"empty nonce", func(e *fileEnvelope) { e.Nonce = nil }},
		{"long nonce", func(e *fileEnvelope) { e.Nonce = append(e.Nonce, e.Nonce...) }},
		{"huge iteration count", func(e *fileEnvelope) { e.Iterations = 2_000_000_000 }},
		{"huge salt", func(e *fileEnvelope) { e.Salt = make([]byte, 1<<20) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), FileName)
			fb, err := newFileBackend(path, pass)
			if err != nil {
				t.Fatal(err)
			}
			if err := fb.Set("model/openai", secret); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var env fileEnvelope
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatal(err)
			}
			c.mutate(&env)
			raw, _ = json.Marshal(env)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked on a damaged key file: %v", r)
				}
			}()
			if _, err := newFileBackend(path, pass); err == nil {
				t.Fatal("a damaged key file was accepted")
			}
		})
	}
}

// TestKeychainProbeGivesUp: a keychain that never answers (a locked Secret
// Service waiting for an unlock prompt on a headless machine) must not hang
// Kestiro. The probe gives up, and with a passphrase set the encrypted file
// is used instead.
func TestKeychainProbeGivesUp(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	oldGet, oldTimeout := keyringGet, probeTimeout
	keyringGet = func(service, user string) (string, error) { <-block; return "", nil }
	probeTimeout = 50 * time.Millisecond
	defer func() { keyringGet, probeTimeout = oldGet, oldTimeout }()

	start := time.Now()
	err := KeychainAvailable()
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("err = %v, want a timeout explanation", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("probe took %s", d)
	}

	home := t.TempDir()
	s, err := Open(context.Background(), Options{Home: home, Getenv: env(map[string]string{PassphraseEnv: "correct horse battery staple"})})
	if err != nil {
		t.Fatal(err)
	}
	if s.Backend() != "encrypted key file" {
		t.Fatalf("backend = %q, want the encrypted key file when the keychain hangs", s.Backend())
	}
	if err := s.Set("openai", secret); err != nil {
		t.Fatal(err)
	}
	assertNoPlainText(t, home, secret)
}
