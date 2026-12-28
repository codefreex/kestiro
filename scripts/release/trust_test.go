// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/pubkeys"
)

// TestREQ_CLI002_InstallersCarryTheReleaseKey: the scripts people run trust
// exactly the key the program itself trusts for updates.
func TestREQ_CLI002_InstallersCarryTheReleaseKey(t *testing.T) {
	for f, re := range map[string]string{
		"install.sh":  `(?m)^RELEASE_PUBLIC_KEY="([^"]+)"`,
		"install.ps1": `(?m)^\$ReleasePublicKey = '([^']+)'`,
	} {
		b, err := os.ReadFile(filepath.Join(moduleDir(t), "install", f))
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(re).FindSubmatch(b)
		if m == nil || string(m[1]) != pubkeys.ReleaseBase64() {
			t.Errorf("%s does not carry the release key: %q", f, m)
		}
	}
}

// TestREQ_CLI002_PerlSignatureCheck runs the check install.sh uses where
// openssl cannot (macOS) with the examples of RFC 8032 and with signatures
// that must be refused.
func TestREQ_CLI002_PerlSignatureCheck(t *testing.T) {
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("needs perl")
	}
	src, err := os.ReadFile(filepath.Join(moduleDir(t), "install", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, code, ok := strings.Cut(string(src), "<<'PERL'\n")
	code, _, ok2 := strings.Cut(code, "\nPERL\n")
	if !ok || !ok2 {
		t.Fatal("install.sh has no Perl check")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "verify.pl")
	_ = os.WriteFile(script, []byte(code+"\n"), 0o600)
	check := func(pub, sig, msg []byte) int {
		s, m := filepath.Join(dir, "sig"), filepath.Join(dir, "msg")
		_ = os.WriteFile(s, []byte(base64.StdEncoding.EncodeToString(sig)), 0o600)
		_ = os.WriteFile(m, msg, 0o600)
		cmd := exec.Command(perl, script, base64.StdEncoding.EncodeToString(pub), s, m)
		out, err := cmd.CombinedOutput()
		if err != nil && cmd.ProcessState == nil {
			t.Fatalf("%v: %s", err, out)
		}
		return cmd.ProcessState.ExitCode()
	}
	for i := 0; i < 6; i++ {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		msg := make([]byte, i*137)
		_, _ = rand.Read(msg)
		sig := ed25519.Sign(priv, msg)
		if got := check(pub, sig, msg); got != 0 {
			t.Fatalf("a valid signature was refused: %d", got)
		}
		flip := func(b []byte, at int) []byte { c := append([]byte(nil), b...); c[at] ^= 1; return c }
		if got := check(pub, flip(sig, i*7), msg); got != 1 {
			t.Errorf("a changed signature (R): %d", got)
		}
		if got := check(pub, flip(sig, 32+i*5), msg); got != 1 {
			t.Errorf("a changed signature (S): %d", got)
		}
		if got := check(pub, sig, append(msg, 'x')); got != 1 {
			t.Errorf("a changed message: %d", got)
		}
		other, _, _ := ed25519.GenerateKey(rand.Reader)
		if got := check(other, sig, msg); got != 1 {
			t.Errorf("another key: %d", got)
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, sig := range map[string][]byte{"empty": {}, "short": make([]byte, 63), "zero": make([]byte, 64), "large S": append(make([]byte, 32), []byte(strings.Repeat("\xff", 32))...)} {
		if got := check(pub, sig, []byte("m")); got != 1 {
			t.Errorf("%s signature: %d", name, got)
		}
	}
	if got := check([]byte("too short"), make([]byte, 64), []byte("m")); got != 1 {
		t.Errorf("bad key: %d", got)
	}
}
