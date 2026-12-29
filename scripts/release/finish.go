// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/update"
)

// finish makes and signs everything that needs the private key: provenance,
// checksums, the npm packages and the package-manager files. Then it checks
// the result the way a customer would.
func finish(moduleDir, root string, info releaseInfo, priv ed25519.PrivateKey, log io.Writer) error {
	pub := priv.Public().(ed25519.PublicKey)
	assets := filepath.Join(root, assetsDir)
	if err := signable(root, info, pub); err != nil {
		return err
	}
	names, err := sortedAssets(root)
	if err != nil {
		return err
	}
	prov := "kestiro_" + info.Version + ".provenance.dsse.json"
	sums := map[string]string{}
	var subjects []evidence.Subject
	for _, n := range names {
		if n == prov {
			continue // made below
		}
		d, err := hashFile(filepath.Join(assets, n))
		if err != nil {
			return err
		}
		sums[n] = d
		subjects = append(subjects, evidence.Subject{Name: n, Digest: map[string]string{"sha256": d}})
	}
	fmt.Fprintln(log, "writing signed build provenance")
	b, err := provenance(info, subjects, priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(assets, prov), b, 0o644); err != nil {
		return err
	}
	sums[prov] = update.SHA256Hex(b)

	list := update.FormatChecksums(sums)
	sig := update.SignChecksums(priv, list)
	if err := os.WriteFile(filepath.Join(assets, update.ChecksumsFile), list, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(assets, update.SignatureFile), sig, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(log, "signed %s for %d files\n", update.ChecksumsFile, len(sums))

	if err := npmPackages(moduleDir, root, info, priv, log); err != nil {
		return err
	}
	if err := channelFiles(moduleDir, root, info, sums); err != nil {
		return err
	}
	if err := verifyRelease(root, pub); err != nil {
		return fmt.Errorf("the finished release does not check out: %w", err)
	}
	if info.PublicKey != releasedKey() {
		if err := os.WriteFile(filepath.Join(root, testKeyFile), []byte("This release was signed with a throwaway key. Do not publish it.\n"), 0o644); err != nil {
			return err
		}
	} else if err := os.WriteFile(filepath.Join(root, publishFile), publishGuide(info, len(sums)+2), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(log, "\nrelease %s is complete in %s. Nothing has been published.\n", info.Version, root)
	return nil
}

// signable says why a release cannot be signed with this key at all.
func signable(root string, info releaseInfo, pub ed25519.PublicKey) error {
	if info.PublicKey == releasedKey() {
		notes, _ := os.ReadFile(filepath.Join(root, notesFile))
		if err := publishable(info.SourceCommit, notes, info.Version); err != nil {
			return fmt.Errorf("this release cannot be signed: %w", err)
		}
	}
	if info.PublicKey != update.EncodePublicKey(pub) {
		return errors.New("these programs were built with another public key, so they would refuse updates signed with this one. Build them again")
	}
	return nil
}

// provenance is an in-toto SLSA v1 build statement over every asset, in a
// DSSE envelope signed with the release key.
func provenance(info releaseInfo, subjects []evidence.Subject, priv ed25519.PrivateKey) ([]byte, error) {
	internal := map[string]any{
		"go":     info.GoVersion,
		"flags":  []string{"-trimpath", "-buildvcs=false", "CGO_ENABLED=0", "GOWORK=off"},
		"date":   info.Date.Format(time.RFC3339),
		"commit": info.Commit,
	}
	// Only a commit that people can look up is named as the source. A trial
	// that was built from anything else names none.
	source := []map[string]any{}
	if info.SourceCommit != "" {
		source = append(source, map[string]any{
			"uri":    "git+" + repoURL + "@refs/tags/v" + info.Version,
			"digest": map[string]string{"gitCommit": info.SourceCommit},
		})
	}
	st := map[string]any{
		"_type":         evidence.StatementType,
		"subject":       subjects,
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": "https://github.com/codefreex/kestiro/blob/main/docs/release.md#build",
				"externalParameters": map[string]any{
					"version": info.Version,
					"targets": info.Targets,
					"source":  "https://github.com/codefreex/kestiro",
				},
				"internalParameters":   internal,
				"resolvedDependencies": source,
			},
			"runDetails": map[string]any{
				"builder":  map[string]string{"id": "https://github.com/codefreex/kestiro/tree/main/scripts/release"},
				"metadata": map[string]string{"invocationId": "v" + info.Version, "startedOn": info.Date.Format(time.RFC3339)},
			},
		},
	}
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	env := evidence.Envelope{
		PayloadType: evidence.PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []evidence.Signature{{
			KeyID: evidence.KeyID(pub),
			Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, evidence.PAE(evidence.PayloadType, payload))),
		}},
	}
	b, err := json.MarshalIndent(env, "", "  ")
	return append(b, '\n'), err
}

// verifyRelease checks the signature, every checksum, the provenance and
// that no file is missing from the list.
func verifyRelease(root string, pub ed25519.PublicKey) error {
	assets := filepath.Join(root, assetsDir)
	list, err := os.ReadFile(filepath.Join(assets, update.ChecksumsFile))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(assets, update.SignatureFile))
	if err != nil {
		return err
	}
	if err := update.VerifySignature(list, sig, []ed25519.PublicKey{pub}); err != nil {
		return err
	}
	table, err := update.ParseChecksums(list)
	if err != nil {
		return err
	}
	names, err := sortedAssets(root)
	if err != nil {
		return err
	}
	if len(names) != len(table) {
		return fmt.Errorf("%d files but %d checksums", len(names), len(table))
	}
	for _, n := range names {
		d, err := hashFile(filepath.Join(assets, n))
		if err != nil {
			return err
		}
		if table[n] != d {
			return fmt.Errorf("%s does not match its checksum", n)
		}
		if filepath.Ext(n) == ".json" && len(n) > 21 && n[len(n)-21:] == ".provenance.dsse.json" {
			if err := verifyProvenance(filepath.Join(assets, n), table, pub); err != nil {
				return err
			}
		}
	}
	return nil
}

func verifyProvenance(path string, table map[string]string, pub ed25519.PublicKey) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var env evidence.Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return err
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || len(env.Signatures) == 0 {
		return fmt.Errorf("the provenance envelope is damaged")
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil || !ed25519.Verify(pub, evidence.PAE(env.PayloadType, payload), sig) {
		return fmt.Errorf("the provenance signature does not match the release key")
	}
	var st struct {
		Subject []evidence.Subject `json:"subject"`
	}
	if err := json.Unmarshal(payload, &st); err != nil {
		return err
	}
	for _, s := range st.Subject {
		if table[s.Name] != s.Digest["sha256"] {
			return fmt.Errorf("the provenance names another %s", s.Name)
		}
	}
	return nil
}

func hashFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return update.SHA256Hex(b), nil
}
