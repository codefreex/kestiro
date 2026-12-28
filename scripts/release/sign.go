// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/update"
)

// KeyPlaceholder is replaced by the release public key in the installers.
const KeyPlaceholder = "__KESTIRO_RELEASE_PUBLIC_KEY__"

func cmdKeygen(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	out := fs.String("out", "", "file for the private key (base64, mode 0600); required")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *out == "" {
		return usageError{"-out is required"}
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite a signing key", *out)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "private key written to %s (keep it secret; store it as the KESTIRO_RELEASE_SIGNING_KEY CI secret)\n", *out)
	fmt.Fprintf(stdout, "public key (KESTIRO_RELEASE_PUBLIC_KEY): %s\n", update.EncodePublicKey(pub))
	return nil
}

// loadPrivateKey reads a base64 Ed25519 private key (64 bytes) or seed (32).
func loadPrivateKey(keyFile, keyEnv string) (ed25519.PrivateKey, error) {
	var raw string
	switch {
	case keyFile != "" && keyEnv != "":
		return nil, usageError{"use -key-file or -key-env, not both"}
	case keyFile != "":
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, err
		}
		raw = string(b)
	case keyEnv != "":
		raw = os.Getenv(keyEnv)
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("environment variable %s is empty", keyEnv)
		}
	default:
		return nil, usageError{"-key-file or -key-env is required"}
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("signing key is not base64")
	}
	switch len(b) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	}
	return nil, errors.New("signing key is not an Ed25519 key")
}

func cmdSign(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	keyFile := fs.String("key-file", "", "file holding the base64 private key")
	keyEnv := fs.String("key-env", "", "environment variable holding the base64 private key")
	in := fs.String("in", "", "checksums.txt to sign (required)")
	out := fs.String("out", "", "signature file (default: <in>.sig)")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *in == "" {
		return usageError{"-in is required"}
	}
	if *out == "" {
		*out = *in + ".sig"
	}
	priv, err := loadPrivateKey(*keyFile, *keyEnv)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	if _, err := update.ParseChecksums(data); err != nil {
		return fmt.Errorf("refusing to sign: %w", err)
	}
	sig := update.SignChecksums(priv, data)
	// Check our own work before publishing it.
	if err := update.VerifySignature(data, sig, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}); err != nil {
		return err
	}
	if err := os.WriteFile(*out, sig, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed %s -> %s (key %s)\n", *in, *out, update.EncodePublicKey(priv.Public().(ed25519.PublicKey)))
	return nil
}

func cmdVerify(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	pub := fs.String("pub", os.Getenv("KESTIRO_RELEASE_PUBLIC_KEY"), "base64 public key")
	in := fs.String("in", "", "checksums.txt (required)")
	sigPath := fs.String("sig", "", "signature file (default: <in>.sig)")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *in == "" || *pub == "" {
		return usageError{"-in and -pub are required"}
	}
	if *sigPath == "" {
		*sigPath = *in + ".sig"
	}
	k, err := update.ParsePublicKey(*pub)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(*sigPath)
	if err != nil {
		return err
	}
	if err := update.VerifySignature(data, sig, []ed25519.PublicKey{k}); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "signature OK")
	return nil
}

var b64Key = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// Stamp puts a release public key into an installer. It replaces the key
// placeholder, or the published key the committed installers already hold
// (tests and trial releases use a throwaway key).
func Stamp(script []byte, pub string) ([]byte, error) {
	if !b64Key.MatchString(pub) {
		return nil, errors.New("public key must be 44 base64 characters")
	}
	if _, err := update.ParsePublicKey(pub); err != nil {
		return nil, err
	}
	for _, old := range []string{KeyPlaceholder, pubkeys.ReleaseBase64()} {
		if bytes.Contains(script, []byte(old)) {
			return bytes.ReplaceAll(script, []byte(old), []byte(pub)), nil
		}
	}
	return nil, errors.New("the script has no key placeholder (already stamped?)")
}

func cmdStamp(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	pub := fs.String("pub", os.Getenv("KESTIRO_RELEASE_PUBLIC_KEY"), "base64 public key")
	in := fs.String("in", "", "installer template (required)")
	out := fs.String("out", "", "stamped installer (required)")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *in == "" || *out == "" || *pub == "" {
		return usageError{"-in, -out and -pub are required"}
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	stamped, err := Stamp(data, *pub)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, stamped, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "stamped %s -> %s\n", *in, *out)
	return nil
}
