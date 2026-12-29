// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/sbom"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/update"
)

const someCommit = "0123456789abcdef0123456789abcdef01234567"

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// The program and the provenance name a commit that people can look up in the
// public repository. A folder inside another repository has another history.
func TestPublicCommitIsOnlyThatOfACleanPublicCheckout(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	// The public repository names its commits with SHA-256.
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) { publicCommitIn(t, format) })
	}
}

func publicCommitIn(t *testing.T, format string) {
	repo := t.TempDir()
	module := filepath.Join(repo, "cli")
	if got := publicCommit(repo); got != "" {
		t.Errorf("a folder without git: %q", got)
	}
	gitIn(t, repo, "init", "-q", "--object-format="+format)
	_ = os.MkdirAll(module, 0o755)
	_ = os.WriteFile(filepath.Join(module, "a"), []byte("a"), 0o644)
	gitIn(t, repo, "add", "-A")
	gitIn(t, repo, "commit", "-q", "-m", "one")
	head := gitIn(t, repo, "rev-parse", "HEAD")
	if got := publicCommit(repo); got != head {
		t.Errorf("the top of a repository: %q, want %q", got, head)
	}
	if got := publicCommit(module); got != "" {
		t.Errorf("a folder inside another repository: %q", got)
	}
	_ = os.WriteFile(filepath.Join(module, "a"), []byte("changed"), 0o644)
	if got := publicCommit(repo); got != "" {
		t.Errorf("a checkout with changes: %q", got)
	}
}

// fakeRelease is a release folder with small stand-ins for the programs.
func fakeRelease(t *testing.T, source, pub string) (string, releaseInfo) {
	t.Helper()
	root := t.TempDir()
	cfg := buildConfig{Version: "9.9.9", Commit: "0123456789ab", Date: time.Unix(1_800_000_000, 0).UTC(), PublicKey: pub,
		ModuleDir: moduleDir(t), OutDir: filepath.Join(root, assetsDir), Extra: archiveExtras, GoBuild: fakeBuild}
	info := releaseInfo{Version: cfg.Version, Commit: cfg.Commit, SourceCommit: source, Date: cfg.Date, PublicKey: pub, DownloadBase: defaultDownloadBase, GoVersion: "go1"}
	for _, tg := range update.Targets {
		cfg.Targets = append(cfg.Targets, tg)
		info.Targets = append(info.Targets, tg.String())
		if err := fakeBuild(cfg, tg, binaryPath(root, tg)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := build(cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, assetsDir, update.ChecksumsFile)); err != nil {
		t.Fatal(err)
	}
	return root, info
}

func TestProvenanceNamesOnlyACommitPeopleCanLookUp(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, source := range []string{someCommit, ""} {
		root, info := fakeRelease(t, source, update.EncodePublicKey(pub))
		if err := finish(moduleDir(t), root, info, priv, io.Discard); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(root, assetsDir, "kestiro_9.9.9.provenance.dsse.json"))
		if err != nil {
			t.Fatal(err)
		}
		var env evidence.Envelope
		if err := json.Unmarshal(b, &env); err != nil {
			t.Fatal(err)
		}
		payload, _ := base64.StdEncoding.DecodeString(env.Payload)
		var st struct {
			Subject   []evidence.Subject
			Predicate struct {
				BuildDefinition struct {
					ResolvedDependencies []struct {
						URI    string
						Digest map[string]string
					}
				}
			}
		}
		if err := json.Unmarshal(payload, &st); err != nil {
			t.Fatal(err)
		}
		if len(st.Subject) != len(update.Targets) {
			t.Errorf("it is about %d files, want %d", len(st.Subject), len(update.Targets))
		}
		deps := st.Predicate.BuildDefinition.ResolvedDependencies
		if source == "" {
			if len(deps) != 0 {
				t.Errorf("a trial names a source: %+v", deps)
			}
			continue
		}
		if len(deps) != 1 || deps[0].Digest["gitCommit"] != source || deps[0].URI != "git+https://github.com/codefreex/kestiro@refs/tags/v9.9.9" {
			t.Errorf("source: %+v", deps)
		}
	}
}

func TestAReleaseWithoutItsSourceOrNotesIsNotSigned(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for name, tc := range map[string]struct{ source, notes, want string }{
		"no public commit":    {"", "text", "commit of https://github.com/codefreex/kestiro"},
		"a shortened commit":  {someCommit[:12], "text", "commit of https://github.com/codefreex/kestiro"},
		"no notes":            {someCommit, "", "docs/releases/9.9.9.md"},
		"both, but wrong key": {someCommit, "text", "built with another public key"},
	} {
		t.Run(name, func(t *testing.T) {
			root, info := fakeRelease(t, tc.source, pubkeys.ReleaseBase64())
			if tc.notes != "" {
				_ = os.WriteFile(filepath.Join(root, notesFile), []byte(tc.notes), 0o644)
			}
			err := finish(moduleDir(t), root, info, priv, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(filepath.Join(root, publishFile)); err == nil {
				t.Error("it has steps to publish it")
			}
		})
	}
}

// The release on GitHub is complete without a name at any other company.
func TestPublishGuideKeepsOtherPlacesApart(t *testing.T) {
	info := releaseInfo{Version: "9.9.9", Commit: someCommit[:12], SourceCommit: someCommit, Targets: []string{"linux/amd64", "windows/arm64"}}
	guide := string(publishGuide(info, 17))
	first, second, ok := strings.Cut(guide, "\n## Part 2")
	if !ok {
		t.Fatalf("no second part:\n%s", guide)
	}
	for _, want := range []string{"--target " + someCommit, "--draft", "--notes-file " + notesFile, "prints 17", "commits/v9.9.9 --jq .sha", "--draft=false --latest", "kestiro.io/$f", "assets/*"} {
		if !strings.Contains(first, want) {
			t.Errorf("part 1 does not say %q:\n%s", want, first)
		}
	}
	if m := regexp.MustCompile(`(?i)npm|homebrew|scoop|winget|\baur\b|ghcr|docker`).FindString(first); m != "" {
		t.Errorf("part 1 needs %s", m)
	}
	for _, want := range []string{"only when the name in it is ours", "kestiro-cli-win32-arm64-9.9.9.tgz", "kestiro-9.9.9.tgz", "ghcr.io/codefreex/kestiro:latest", "Homebrew", "Scoop", "winget", "AUR"} {
		if !strings.Contains(second, want) {
			t.Errorf("part 2 does not say %q", want)
		}
	}
	info.Version = "9.9.9-rc.1"
	if pre := string(publishGuide(info, 17)); !strings.Contains(pre, "--prerelease") || strings.Contains(pre, "--latest") || strings.Contains(pre, ":latest") || strings.Contains(pre, "--tag latest") {
		t.Errorf("a pre-release would become the newest:\n%s", pre)
	}
}

// The checks compare with copies that are not in git, so the script makes them
// first. Without that a release stopped on every fresh checkout.
func TestReleaseScriptMakesTheCopiesItChecks(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(moduleDir(t), "..", "scripts", "release"))
	if os.IsNotExist(err) {
		t.Skip("the script is not in this copy of the source")
	}
	if err != nil {
		t.Fatal(err)
	}
	copies, check := strings.Index(string(b), "sync-assets.mjs"), strings.Index(string(b), "/check-assets")
	if copies < 0 || check < 0 || copies > check {
		t.Fatalf("copies are made at %d, checked at %d", copies, check)
	}
}

// Every part of the program has a licence that readers of the list of parts
// understand. The three fonts had none.
func TestEveryShippedPartHasALicenceInTheSBOM(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(moduleDir(t), "THIRD_PARTY_LICENSES"))
	if err != nil {
		t.Fatal(err)
	}
	modules, web := parseNotices(string(b))
	parts := append([]deps.Package{}, web...)
	for name, licence := range modules {
		path, version, _ := strings.Cut(name, "@")
		parts = append(parts, deps.Package{Ecosystem: deps.Go, Name: path, Version: version, License: licence})
	}
	doc := sbom.New("kestiro", "9.9.9", parts, nil, "9.9.9", time.Unix(0, 0)).SPDX()
	if len(doc.Packages) < 50 {
		t.Fatalf("only %d parts", len(doc.Packages))
	}
	for _, p := range doc.Packages {
		if p.SPDXID != "SPDXRef-Package-root" && p.LicenseDeclared == "NOASSERTION" {
			t.Errorf("%s %s has no licence", p.Name, p.VersionInfo)
		}
	}
}
