// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/update"
)

// standIn is a small real program: the list of parts is read from it, and it
// answers the commands that a release is tried with.
func standIn(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"go.mod":  "module example.com/standin\n\ngo 1.27\n",
		"main.go": "package main\n\nimport \"os\"\n\nfunc main() { os.Stdout.WriteString(`{\"findings\": []}`) }\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "standin.exe")
	cmd := exec.Command("go", "build", "-ldflags", "-s -w", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return out
}

// unsignedRelease is what `all -unsigned` leaves, without the Linux packages.
func unsignedRelease(t *testing.T, program, pub string, targets ...update.Target) string {
	t.Helper()
	root := t.TempDir()
	cfg := buildConfig{Version: "9.9.9", Commit: someCommit[:12], Date: time.Unix(1_800_000_000, 0).UTC(), PublicKey: pub,
		ModuleDir: moduleDir(t), OutDir: root, Targets: targets, Extra: archiveExtras,
		GoBuild: func(_ buildConfig, _ update.Target, out string) error { return copyFile(program, out, 0o755) }}
	if _, err := assemble(cfg, "", defaultDownloadBase, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	return root
}

func throwawayKey(t *testing.T) (file, pub string) {
	t.Helper()
	file = filepath.Join(t.TempDir(), "key.b64")
	var out bytes.Buffer
	if err := run([]string{"keygen", "-out", file}, &out, &out); err != nil {
		t.Fatal(err)
	}
	priv, err := loadPrivateKey(file, "")
	if err != nil {
		t.Fatal(err)
	}
	if pub, err = checkReleaseKey(priv, true); err != nil {
		t.Fatal(err)
	}
	return file, pub
}

// Regression: finish signed whatever lay in assets, also an archive with
// another file named kestiro and a file that nobody had built.
func TestFinishSignsOnlyWhatTheCheckoutAndTheProgramsGive(t *testing.T) {
	key, pub := throwawayKey(t)
	root := unsignedRelease(t, standIn(t), pub, update.Target{OS: "linux", Arch: "amd64"}, update.Target{OS: "windows", Arch: "arm64"})
	const linux = "kestiro_9.9.9_linux_amd64.tar.gz"
	finishIt := func() (string, error) {
		var out bytes.Buffer
		err := run([]string{"finish", "-dir", root, "-module", moduleDir(t), "-key-file", key, "-test-key"}, &out, &out)
		return out.String(), err
	}
	signature := filepath.Join(root, assetsDir, update.SignatureFile)
	refused := func(want ...string) {
		t.Helper()
		out, err := finishIt()
		if err == nil {
			t.Fatalf("it was signed:\n%s", out)
		}
		_, list, _ := strings.Cut(err.Error(), "\n")
		if got := strings.Split(strings.ReplaceAll(list, "  ", ""), "\n"); !slices.Equal(got, want) {
			t.Errorf("got  %q\nwant %q", got, want)
		}
		if _, err := os.Stat(signature); err == nil {
			t.Error("there is a signature")
		}
	}
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// An archive in the right form, with another program.
	fake := filepath.Join(t.TempDir(), "kestiro")
	if err := os.WriteFile(fake, []byte("not the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := []archiveFile{{Name: "kestiro", Path: fake, Mode: 0o755}}
	for _, x := range archiveExtras {
		files = append(files, archiveFile{Name: x, Path: filepath.Join(moduleDir(t), x), Mode: 0o644})
	}
	other, err := packArchive("linux", files, time.Unix(1_800_000_000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	built := read("assets/" + linux)
	write("assets/"+linux, string(other))
	refused("assets/" + linux + " is different")
	write("assets/"+linux, built)

	// As it was built, and a second time over its own files.
	for i := 0; i < 2; i++ {
		if out, err := finishIt(); err != nil {
			t.Fatalf("time %d: %v\n%s", i+1, err, out)
		}
	}

	// Everything else at once; each one is named.
	if err := os.Remove(signature); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, assetsDir, linux)); err != nil {
		t.Fatal(err)
	}
	write("assets/extra-file.txt", "x")
	write("assets/run/a.py", "x")
	for _, name := range []string{"assets/install.sh", "assets/install.ps1", "assets/kestiro_9.9.9.spdx.json", "binaries/windows_arm64/kestiro.exe", "docker/Dockerfile"} {
		write(name, read(name)+"\n")
	}
	write(notesFile, "other notes")
	refused("assets/extra-file.txt does not belong there",
		"assets/install.ps1 is different",
		"assets/install.sh is different",
		"assets/kestiro_9.9.9.spdx.json is different",
		"assets/"+linux+" is missing",
		"assets/kestiro_9.9.9_windows_arm64.zip is different",
		"assets/run/ does not belong there",
		"assets/run/a.py does not belong there",
		"docker/Dockerfile is different",
		"NOTES.md is not docs/releases/9.9.9.md")
}

// The files are compared with those of the source that the release names.
func TestARealReleaseIsSignedInACheckoutOfItsCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q")
	_ = os.WriteFile(filepath.Join(repo, "a"), []byte("a"), 0o644)
	gitIn(t, repo, "add", "-A")
	gitIn(t, repo, "commit", "-q", "-m", "one")
	if err := sameSource(repo, gitIn(t, repo, "rev-parse", "HEAD")); err != nil {
		t.Error(err)
	}
	if err := sameSource(repo, someCommit); err == nil || !strings.Contains(err.Error(), someCommit) {
		t.Errorf("another commit: %v", err)
	}
	_ = os.WriteFile(filepath.Join(repo, "a"), []byte("b"), 0o644)
	if err := sameSource(repo, gitIn(t, repo, "rev-parse", "HEAD")); err == nil {
		t.Error("a checkout with changes")
	}
}

// Regression: every rpm carried the name of the computer that built it.
func TestPackagesDoNotNameTheComputerThatBuiltThem(t *testing.T) {
	cfg, err := nfpmConfig(releaseInfo{Version: "9.9.9"}, "amd64", "kestiro", moduleDir(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rpm, _ := cfg["rpm"].(map[string]any); rpm["buildhost"] != "kestiro.io" {
		t.Errorf("rpm: %v", cfg["rpm"])
	}
}

// Regression: the job that runs the programs on Windows and macOS read
// checksums.txt from the unsigned folder. It is not there before the signature,
// so the job could never pass. This runs the two steps as they are written.
func TestReleaseWorkflowRunsTheUnsignedPrograms(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(moduleDir(t), "..", ".github", "workflows", "release-cli.yml"))
	if os.IsNotExist(err) {
		t.Skip("the workflow is not in this copy of the source")
	}
	if err != nil {
		t.Fatal(err)
	}
	files, tools := []string{"darwin_arm64.tar.gz"}, []string{"bash", "sha256sum"}
	if runtime.GOOS == "windows" { // only there the zip holds a program that starts
		files, tools = append(files, "windows_amd64.zip"), append(tools, "unzip")
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs " + tool)
		}
	}
	var wf struct {
		Jobs map[string]struct {
			Outputs map[string]string
			Steps   []struct {
				ID, Name, Run string
				Env           map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatal(err)
	}
	var list, try string
	for _, s := range wf.Jobs["build"].Steps {
		if s.ID == "sums" {
			list = s.Run
		}
	}
	for _, s := range wf.Jobs["windows-and-macos"].Steps {
		if s.Env["SUMS"] == "${{ needs.build.outputs.sums }}" {
			try = s.Run
		}
	}
	if list == "" || try == "" || wf.Jobs["build"].Outputs["sums"] != "${{ steps.sums.outputs.sums }}" {
		t.Fatal("the checksums do not go from the one job to the other")
	}
	bash := func(dir, script string, env ...string) (string, error) {
		cmd := exec.Command("bash", "-c", script)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	_, pub := throwawayKey(t)
	top := t.TempDir()
	if err := os.Rename(unsignedRelease(t, standIn(t), pub, update.Targets...), filepath.Join(top, "release")); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(top, "kestiro"), 0o755)
	outputs := filepath.Join(top, "outputs")
	if out, err := bash(filepath.Join(top, "kestiro"), list, "GITHUB_OUTPUT="+filepath.ToSlash(outputs)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	o, err := os.ReadFile(outputs)
	if err != nil {
		t.Fatal(err)
	}
	_, sums, _ := strings.Cut(string(o), "\n")
	sums, _, _ = strings.Cut(sums, "\nEOF")
	if n := len(strings.Split(sums, "\n")); n != len(update.Targets) {
		t.Fatalf("%d checksums:\n%s", n, o)
	}
	for _, file := range files {
		script := strings.ReplaceAll(try, "${{ matrix.file }}", file)
		if strings.Contains(script, "${{") {
			t.Fatalf("a value is not filled in:\n%s", script)
		}
		if out, err := bash(top, script, "SUMS="+sums); err != nil {
			t.Errorf("%s: %v\n%s", file, err, out)
		}
		assets := filepath.Join(top, "release", assetsDir)
		if err := os.RemoveAll(filepath.Join(assets, "run")); err != nil {
			t.Fatal(err)
		}
		if _, err := bash(top, script, "SUMS="+strings.ReplaceAll(sums, "kestiro_", "other_")); err == nil {
			t.Errorf("%s: it passed without a checksum", file)
		}
		archive := filepath.Join(assets, "kestiro_9.9.9_"+file)
		a, err := os.ReadFile(archive)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(archive, append(a, 0), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := bash(top, script, "SUMS="+sums); err == nil {
			t.Errorf("%s: it passed with another archive", file)
		}
	}
}
