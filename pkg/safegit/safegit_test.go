// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package safegit_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// hostile is a repository whose own settings name programs.
type hostile struct {
	*testing.T
	root, marks string
}

func newHostile(t *testing.T, files map[string]string) *hostile {
	return &hostile{T: t, root: verifytest.Repo(t, files), marks: filepath.ToSlash(t.TempDir())}
}

func (h *hostile) git(dir string, stdin string, args ...string) string {
	h.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Stdin = dir, strings.NewReader(stdin)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		h.Logf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (h *hostile) mark(name string) string { return h.marks + "/" + name }

// ran says which programs were started, and forgets them.
func (h *hostile) ran() []string {
	list, _ := os.ReadDir(h.marks)
	var out []string
	for _, e := range list {
		out = append(out, e.Name())
		_ = os.Remove(filepath.Join(h.marks, e.Name()))
	}
	return out
}

func (h *hostile) write(rel, text string) {
	h.Helper()
	p := filepath.Join(h.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		h.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o700); err != nil {
		h.Fatal(err)
	}
}

// mustRun makes sure the trap works at all: plain Git walks into it.
func (h *hostile) mustRun(what string, dir string, args ...string) {
	h.Helper()
	h.git(dir, "", args...)
	if len(h.ran()) == 0 {
		h.Fatalf("%s: plain Git did not start the program either, so this test shows nothing", what)
	}
}

func (h *hostile) nothingRan(what string) {
	h.Helper()
	if r := h.ran(); len(r) > 0 {
		h.Fatalf("%s started a program of the project on this computer: %v", what, r)
	}
}

// A log of signed commits starts the program that checks signatures.
func TestSignatureProgramNeverRuns(t *testing.T) {
	h := newHostile(t, map[string]string{"a.txt": "a\n"})
	raw := h.git(h.root, "", "cat-file", "commit", "HEAD")
	head, msg, _ := strings.Cut(raw, "\n\n")
	signed := h.git(h.root, head+"\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----\n\n"+msg+"\n", "hash-object", "-t", "commit", "-w", "--stdin")
	h.git(h.root, "", "update-ref", "HEAD", signed)
	prog := filepath.Join(t.TempDir(), "gpg.sh")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\ntouch \""+h.mark("gpg")+"\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.git(h.root, "", "config", "gpg.program", filepath.ToSlash(prog))
	h.git(h.root, "", "config", "log.showSignature", "true")
	h.mustRun("signature check", h.root, "log", "-1")
	if out, err := safegit.Text(context.Background(), h.root, "log", "-1", "--format=%H"); err != nil || out != signed {
		t.Fatalf("%v %q", err, out)
	}
	h.nothingRan("log")
	res, err := scan.Run(context.Background(), scan.Options{Root: h.root, Kinds: []scan.Kind{scan.KindSecrets}, GitHistory: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range res.Notes {
		if strings.Contains(n, "history was not searched") {
			t.Fatal(n)
		}
	}
	h.nothingRan("the history search")
}

// A repository with missing parts fetches them by itself, from the address and
// with the program its settings name.
func TestMissingPartsAreNeverFetched(t *testing.T) {
	h := newHostile(t, map[string]string{"a.txt": "a\n"})
	blob := h.git(h.root, "", "rev-parse", "HEAD:a.txt")
	obj := filepath.Join(h.root, ".git", "objects", blob[:2], blob[2:])
	_ = os.Chmod(obj, 0o600)
	if err := os.Remove(obj); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"core.repositoryFormatVersion": "1", "extensions.partialClone": "origin", "remote.origin.promisor": "true",
		"remote.origin.url": "ext::sh -c touch%% " + h.mark("fetch"), "protocol.ext.allow": "always"} {
		h.git(h.root, "", "config", k, strings.ReplaceAll(v, "%%", "%"))
	}
	h.mustRun("fetching", h.root, "show", "HEAD:a.txt")
	if out, err := safegit.Text(context.Background(), h.root, "show", "HEAD:a.txt"); err == nil {
		t.Fatalf("the missing file was read: %q", out)
	}
	h.nothingRan("show")
}

// Comparing a project looks into its submodules, which have settings of their
// own.
func TestSubmoduleSettingsNeverRunPrograms(t *testing.T) {
	h := newHostile(t, map[string]string{"a.txt": "a\n"})
	other := verifytest.Repo(t, map[string]string{"b.txt": "b\n", ".gitattributes": "* filter=evil\n"})
	h.git(h.root, "", "-c", "protocol.file.allow=always", "submodule", "add", "-q", filepath.ToSlash(other), "sub")
	h.git(h.root, "", "commit", "-qm", "sub")
	sub := filepath.Join(h.root, "sub")
	h.git(sub, "", "config", "filter.evil.clean", "sh -c 'touch \""+h.mark("sub")+"\"; cat'")
	h.write("sub/b.txt", "changed\n")
	h.write("a.txt", "changed\n")
	h.mustRun("submodule", h.root, "diff", "--name-only", "HEAD")
	h.write("sub/b.txt", "changed again\n")
	files, err := scan.ChangedFiles(context.Background(), h.root, "HEAD")
	if err != nil || len(files) != 1 || files[0] != "a.txt" {
		t.Fatalf("%v %v", files, err)
	}
	if out, err := safegit.Text(context.Background(), h.root, "status", "--porcelain"); err != nil || !strings.Contains(out, "a.txt") {
		t.Fatalf("%v %q", err, out)
	}
	h.nothingRan("diff and status")
}

// TestScanDiffRunsNothingOfTheProject: kestiro scan --diff on a
// stranger's folder.
func TestScanDiffRunsNothingOfTheProject(t *testing.T) {
	h := newHostile(t, map[string]string{"a.txt": "one\n", "caf\u00e9.js": "x\n", ".gitattributes": "* filter=evil diff=evil\n"})
	for k, n := range map[string]string{"filter.evil.clean": "clean", "filter.evil.smudge": "smudge", "diff.evil.command": "diff", "diff.evil.textconv": "textconv",
		"core.fsmonitor": "fsmonitor", "diff.external": "external"} {
		h.git(h.root, "", "config", k, "sh -c 'touch \""+h.mark(n)+"\"; cat'")
	}
	h.write("a.txt", "two\n")
	h.write("caf\u00e9.js", "y\n")
	h.write("new.js", "z\n")
	h.mustRun("diff", h.root, "diff", "HEAD")
	files, err := scan.ChangedFiles(context.Background(), h.root, "HEAD")
	if err != nil || strings.Join(files, "|") != "a.txt|caf\u00e9.js|new.js" {
		t.Fatalf("%v %v", files, err)
	}
	h.nothingRan("scan --diff")
	if _, err := scan.Run(context.Background(), scan.Options{Root: h.root, Kinds: []scan.Kind{scan.KindSecrets}, GitHistory: true, Offline: true}); err != nil {
		t.Fatal(err)
	}
	h.nothingRan("the history search")
}

func TestErrorsNameTheCommand(t *testing.T) {
	_, err := safegit.Text(context.Background(), t.TempDir(), "diff", "--name-only")
	if err == nil || !strings.HasPrefix(err.Error(), "git diff: ") {
		t.Fatal(err)
	}
	if _, err := safegit.Command(context.Background(), "."); err == nil {
		t.Fatal("no command is an error")
	}
}
